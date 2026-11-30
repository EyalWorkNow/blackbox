package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"golang.org/x/oauth2"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/audit"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/dpop"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/errs"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/idp"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/profile"
)

type enrollResult struct {
	Result     string   `json:"result"` // "enrolled" or "deny"
	DeviceID   string   `json:"device_id,omitempty"`
	State      string   `json:"state,omitempty"`  // control-plane device state (pending|approved|...)
	Device     string   `json:"device,omitempty"` // full RFC 7638 key thumbprint (shown for out-of-band comparison)
	Tenant     string   `json:"tenant,omitempty"` // tenant the key was enrolled in
	ReasonCode string   `json:"reason_code,omitempty"`
	Session    *session `json:"session,omitempty"`
	// SessionRejected: as for open; the caller must delete its cached session.
	SessionRejected bool `json:"session_rejected,omitempty"`
}

// cmdEnroll registers this device's DPoP key (from the caller's session or key on stdin,
// else a new one returned in "session") as a device of the signed-in user in the tenant.
// The control plane records it as PENDING; an administrator approves or revokes it through
// the revocation ledger. Enrolling never grants access to anything by itself.
func cmdEnroll(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	tenant := fs.String("tenant", "", "tenant UUID")
	file := fs.String("file", "", ".blackbox file whose tenant to enroll in")
	sessIn := fs.Bool("session-stdin", false, "exchange the login session with the caller")
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	c, err := config()
	if err != nil {
		return err
	}
	if (*tenant == "") == (*file == "") {
		return usageError{"exactly one of --tenant or --file is required"}
	}
	if *file != "" {
		f, err := os.Open(*file)
		if err != nil {
			return usageError{"cannot read file"}
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			return usageError{"file must be a regular file"}
		}
		cont, err := profile.ValidateContainer(f, st.Size(), c.kasAllowlist)
		if err != nil {
			return usageError{"not a valid BLACKBOX file"}
		}
		*tenant = cont.Tenant
	}
	if !profile.ValidTenant(*tenant) {
		return usageError{"--tenant must be a lowercase UUID"}
	}
	sink, err := audit.NewJSONL(c.auditPath)
	if err != nil {
		return usageError{err.Error()}
	}

	var key jwk.Key
	var tok *oauth2.Token
	reused := false
	if *sessIn {
		key, tok, reused = readSession(stdin, time.Now())
	}
	res := enrollResult{}
	fresh := func() string {
		k, t, err := login(ctx, c, key)
		if errors.Is(err, idp.ErrRejected) {
			return errs.AuthRequired
		} else if err != nil {
			return errs.DependencyUnavailable
		}
		key, tok = k, t
		if *sessIn {
			res.Session = encodeSession(k, t)
		}
		return ""
	}
	code := ""
	if !reused {
		code = fresh()
	}
	if code == "" {
		res.DeviceID, res.State, code = postEnroll(ctx, c.kasURL, *tenant, key, tok)
		if code == errs.AuthRequired && reused {
			res.SessionRejected = true
			if code = fresh(); code == "" {
				res.DeviceID, res.State, code = postEnroll(ctx, c.kasURL, *tenant, key, tok)
			}
		}
	}
	actor := audit.Actor{Type: "user", ID: subject(tok)}
	target := audit.Target{Type: "tenant", ID: *tenant}
	if code != "" {
		res.Result, res.ReasonCode, res.DeviceID, res.State = "deny", code, "", ""
		if err := sink.Emit(audit.New(*tenant, actor, "device.enroll", target, "deny", code, audit.NewCorrelationID())); err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(res)
	}
	if err := sink.Emit(audit.New(*tenant, actor, "device.enroll", target, "allow", "", audit.NewCorrelationID())); err != nil {
		return err
	}
	res.Result, res.Tenant = "enrolled", *tenant
	if tp, err := dpop.Thumbprint(key); err == nil {
		res.Device = tp
	}
	return json.NewEncoder(stdout).Encode(res)
}

// postEnroll sends POST {kasURL}/bb/v1/device-enroll/{tenant} {"public_jwk"} with the
// user's token and a DPoP proof signed by the very key being enrolled.
func postEnroll(ctx context.Context, kasURL, tenant string, key jwk.Key, tok *oauth2.Token) (string, string, string) {
	u := kasURL + "/bb/v1/device-enroll/" + tenant
	pub, err := jwk.PublicKeyOf(key)
	if err != nil {
		return "", "", errs.Internal
	}
	body, err := json.Marshal(map[string]any{"public_jwk": pub})
	if err != nil {
		return "", "", errs.Internal
	}
	proof, err := dpop.Proof(key, http.MethodPost, u, tok.AccessToken)
	if err != nil {
		return "", "", errs.Internal
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(string(body)))
	if err != nil {
		return "", "", errs.Internal
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "DPoP "+tok.AccessToken)
	req.Header.Set("DPoP", proof)
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return "", "", transportCode(err)
	}
	defer resp.Body.Close()
	var out struct {
		DeviceID string `json:"device_id"`
		State    string `json:"state"`
		Reason   string `json:"reason"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&out)
	switch {
	case resp.StatusCode == http.StatusOK && profile.ValidTenant(out.DeviceID) && labelRe.MatchString(out.State):
		return out.DeviceID, out.State, ""
	case resp.StatusCode == http.StatusUnauthorized:
		return "", "", errs.AuthRequired
	case resp.StatusCode == http.StatusForbidden:
		switch out.Reason {
		case errs.DeviceLimit, errs.MembershipInactive:
			return "", "", out.Reason
		}
		return "", "", errs.AccessDenied
	default:
		return "", "", errs.DependencyUnavailable
	}
}
