// Command bbhelper protects and opens .blackbox files (profile bbx-tdf3-v1) using the
// official OpenTDF Go SDK. DEV SLICE: not legally cleared for commercial distribution (OPEN-008).
//
//	bbhelper protect --in <file> --out <file.blackbox> --tenant <uuid> --classification <level> --asset-id <uuid> [--version-id <uuid>]
//
// Login is OAuth authorization code + PKCE S256 with a loopback redirect: bbhelper prints
// one line "BB_LOGIN_URL <url>" on stderr and waits for the browser to come back. Every
// network hop is https and trusts only BB_CA_FILE.
//
//	bbhelper open --file <file.blackbox> [--session-stdin]
//	bbhelper enroll (--tenant <uuid> | --file <file.blackbox>) [--session-stdin]
//	        registers this device's DPoP key with the control plane (state pending until an
//	        administrator approves it); prints one JSON object, exit 0 for success and denial.
//
// open prints exactly one JSON object on stdout and exits 0 for allow and deny; exit 2 is a
// usage or configuration error. bbhelper never writes plaintext to disk and never modifies
// the input file. Configuration comes from the environment (see config()).
package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/opentdf/platform/sdk"
	"golang.org/x/oauth2"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/audit"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/devtls"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/dpop"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/errs"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/idp"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/profile"
)

// maxOpenBytes bounds plaintext returned inline by open (it is held in memory and
// base64-encoded onto stdout).
const maxOpenBytes = 64 << 20

type cfg struct {
	platformURL   string
	kasURL        string
	kasAllowlist  []string
	tokenEndpoint string
	authEndpoint  string
	clientID      string
	caFile        string
	auditPath     string
}

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func config() (cfg, error) {
	c := cfg{
		platformURL:   os.Getenv("BB_PLATFORM_URL"),
		tokenEndpoint: os.Getenv("BB_TOKEN_ENDPOINT"),
		authEndpoint:  os.Getenv("BB_AUTH_ENDPOINT"),
		clientID:      os.Getenv("BB_CLIENT_ID"),
		caFile:        os.Getenv("BB_CA_FILE"),
		auditPath:     os.Getenv("BB_AUDIT_LOG"),
	}
	c.kasURL = os.Getenv("BB_KAS_URL")
	if c.kasURL == "" {
		c.kasURL = c.platformURL
	}
	for _, s := range strings.Split(os.Getenv("BB_KAS_ALLOWLIST"), ",") {
		if s = strings.TrimSpace(s); s != "" {
			c.kasAllowlist = append(c.kasAllowlist, s)
		}
	}
	if len(c.kasAllowlist) == 0 && c.kasURL != "" {
		c.kasAllowlist = []string{c.kasURL}
	}
	var missing []string
	for k, v := range map[string]string{"BB_PLATFORM_URL": c.platformURL, "BB_TOKEN_ENDPOINT": c.tokenEndpoint, "BB_AUTH_ENDPOINT": c.authEndpoint, "BB_CLIENT_ID": c.clientID, "BB_CA_FILE": c.caFile, "BB_AUDIT_LOG": c.auditPath} {
		if v == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return c, usageError{"missing configuration: " + strings.Join(missing, ", ")}
	}
	for k, v := range map[string]string{"BB_PLATFORM_URL": c.platformURL, "BB_KAS_URL": c.kasURL, "BB_TOKEN_ENDPOINT": c.tokenEndpoint, "BB_AUTH_ENDPOINT": c.authEndpoint} {
		if err := devtls.RequireHTTPS(k, v); err != nil {
			return c, usageError{err.Error()}
		}
	}
	// The viewer passes the fingerprint of the CA the user confirmed; the file must still be
	// exactly that certificate on every run (a replaced CA file is never used).
	// The certificate that was checked is the one installed (no second read of the file).
	if want := os.Getenv("BB_CA_SHA256"); want != "" {
		got := checkCA(c.caFile, func(*x509.Certificate) bool { return false })
		if !got.OK || !strings.EqualFold(got.SHA256, want) {
			return c, usageError{"trust anchor changed since it was confirmed (BB_CA_SHA256 mismatch)"}
		}
		p := x509.NewCertPool()
		p.AddCert(got.cert)
		if err := devtls.InstallPool(p); err != nil {
			return c, usageError{"trust anchor: " + err.Error()}
		}
		return c, nil
	}
	if err := devtls.InstallDefault(c.caFile); err != nil {
		return c, usageError{"trust anchor: " + err.Error()}
	}
	return c, nil
}

func main() {
	if err := hardenProcess(); err != nil {
		fmt.Fprintln(os.Stderr, "bbhelper: process hardening failed")
		os.Exit(2)
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: bbhelper protect|open ...")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch args[0] {
	case "protect":
		err = cmdProtect(ctx, args[1:], stdout)
	case "open":
		err = cmdOpen(ctx, args[1:], stdout)
	case "enroll":
		err = cmdEnroll(ctx, args[1:], os.Stdin, stdout)
	case "catalog":
		err = cmdCatalog(ctx, args[1:], stdout)
	case "upload":
		err = cmdUpload(ctx, args[1:], stdout)
	case "ca-check":
		err = cmdCACheck(args[1:], stdout)
	default:
		err = usageError{"unknown command " + args[0]}
	}
	if err != nil {
		fmt.Fprintln(stderr, "bbhelper:", err)
		return 2
	}
	return 0
}

var mimeRe = regexp.MustCompile(`^[a-z]+/[a-z0-9.+-]{1,100}$`)

func mimeFor(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".pdf":
		return "application/pdf"
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".txt":
		return "text/plain"
	default:
		return "application/octet-stream"
	}
}

func cmdProtect(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("protect", flag.ContinueOnError)
	in := fs.String("in", "", "plaintext input file")
	out := fs.String("out", "", "output .blackbox file (must not exist)")
	tenant := fs.String("tenant", "", "tenant UUID")
	class := fs.String("classification", "", "public|internal|confidential|restricted")
	assetID := fs.String("asset-id", "", "control-plane asset UUID (registered in OpenTDF by bbent-admin)")
	versionID := fs.String("version-id", "", "asset version UUID (generated if empty)")
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if *versionID == "" {
		*versionID = audit.NewUUID()
	}
	switch {
	case *in == "" || *out == "":
		return usageError{"--in and --out are required"}
	case !profile.ValidTenant(*tenant):
		return usageError{"--tenant must be a lowercase UUID"}
	case !profile.ValidClassification(*class):
		return usageError{"--classification must be public|internal|confidential|restricted"}
	case !profile.ValidTenant(*assetID) || !profile.ValidTenant(*versionID):
		return usageError{"--asset-id/--version-id must be lowercase UUIDs"}
	}
	c, err := config()
	if err != nil {
		return err
	}
	sink, err := audit.NewJSONL(c.auditPath)
	if err != nil {
		return usageError{err.Error()}
	}
	absIn, _ := filepath.Abs(*in)
	absOut, _ := filepath.Abs(*out)
	if absIn == absOut {
		return usageError{"--out must differ from --in"}
	}
	src, err := os.Open(*in)
	if err != nil {
		return usageError{"cannot read input"}
	}
	defer src.Close()
	st, err := src.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return usageError{"input must be a regular file"}
	}
	if _, err := os.Lstat(*out); err == nil {
		return usageError{"output exists; refusing to overwrite"}
	}

	key, tok, err := login(ctx, c, nil)
	if err != nil {
		return err
	}
	s, err := newSDK(c, key, tok)
	if err != nil {
		return err
	}
	defer s.Close()

	// Ciphertext goes to a temp file next to the output and is linked into place only
	// after a complete, synced write; interruption leaves no file at --out.
	tmp, err := os.CreateTemp(filepath.Dir(absOut), ".bbhelper-partial-*")
	if err != nil {
		return usageError{"cannot create output"}
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	cleanup := make(chan struct{})
	defer close(cleanup)
	go func() {
		select {
		case <-ctx.Done():
			_ = os.Remove(tmpName)
		case <-cleanup:
		}
	}()

	meta, _ := json.Marshal(profile.Meta{Profile: profile.ProfileName, AssetID: *assetID, VersionID: *versionID})
	_, err = s.CreateTDFContext(ctx, tmp, src,
		sdk.WithAutoconfigure(false),
		sdk.WithKasInformation(sdk.KASInfo{URL: c.kasURL, Algorithm: "rsa:2048", Default: true}),
		sdk.WithDataAttributes(profile.TenantFQN(*tenant), profile.AssetFQN(*assetID), profile.ClassificationFQN(*class)),
		sdk.WithMimeType(mimeFor(*in)),
		sdk.WithInputSize(st.Size()),
		sdk.WithAssertions(sdk.AssertionConfig{
			ID: profile.MetaAssertionID, Type: sdk.BaseAssertion, Scope: sdk.PayloadScope, AppliesToState: sdk.Unencrypted,
			Statement: sdk.Statement{Format: "json", Schema: profile.ProfileName, Value: string(meta)},
		}),
	)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	actor := audit.Actor{Type: "user", ID: subject(tok)}
	target := audit.Target{Type: "asset_version", ID: *versionID}
	corr := audit.NewCorrelationID()
	if err != nil || ctx.Err() != nil {
		_ = sink.Emit(audit.New(*tenant, actor, "asset.protect", target, "deny", errs.DependencyUnavailable, corr))
		return fmt.Errorf("protect failed: %w", errors.Join(err, ctx.Err()))
	}
	if err := os.Link(tmpName, absOut); err != nil {
		return usageError{"cannot place output (exists?)"}
	}
	if err := sink.Emit(audit.New(*tenant, actor, "asset.protect", target, "allow", "", corr)); err != nil {
		_ = os.Remove(absOut)
		return fmt.Errorf("audit unavailable; output removed: %w", err)
	}
	return json.NewEncoder(stdout).Encode(map[string]string{"result": "protected", "asset_id": *assetID, "version_id": *versionID})
}

// login runs the PKCE login with key as the DPoP key (the device key); nil generates one.
func login(ctx context.Context, c cfg, key jwk.Key) (jwk.Key, *oauth2.Token, error) {
	if key == nil {
		var err error
		if key, err = idp.NewDPoPKey(); err != nil {
			return nil, nil, err
		}
	}
	tok, err := idp.PKCELogin(ctx, c.authEndpoint, c.tokenEndpoint, c.clientID, key, func(_ context.Context, u string) error {
		_, err := fmt.Fprintln(os.Stderr, loginLine(os.Getenv("BB_LOGIN_NONCE"), u))
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return key, tok, nil
}

var nonceRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// loginLine frames the authorization URL for the caller. With a valid per-run nonce from
// the desktop viewer (BB_LOGIN_NONCE) the line is "BB_LOGIN_URL <nonce> <url>"; the viewer
// opens only a line carrying its own nonce. Without one the legacy form is kept.
func loginLine(nonce, u string) string {
	if nonceRe.MatchString(nonce) {
		return "BB_LOGIN_URL " + nonce + " " + u
	}
	return "BB_LOGIN_URL " + u
}

func newSDK(c cfg, key jwk.Key, tok *oauth2.Token) (*sdk.SDK, error) {
	return sdk.New(c.platformURL,
		// Despite its name this option only selects http.DefaultTransport, which config()
		// pinned to the dev CA; the URL is required to be https (no plaintext, no skip-verify).
		sdk.WithInsecurePlaintextConn(),
		sdk.WithDPoPJWK(key),
		sdk.WithOAuthAccessTokenSource(oauth2.StaticTokenSource(tok)),
		// The token source is static; naming the IdP token endpoint stops the SDK from running
		// OIDC discovery on platform_issuer (the control plane, not reachable from clients).
		sdk.WithTokenEndpoint(c.tokenEndpoint),
	)
}

// subject returns the token's sub claim. Used only to label audit events; KAS
// validates the token itself.
func subject(tok *oauth2.Token) string {
	sub, _ := claimsOf(tok)
	return sub
}

// claimsOf returns the (unverified) sub and preferred_username claims. Labels only.
func claimsOf(tok *oauth2.Token) (sub, user string) {
	if tok == nil {
		return "", ""
	}
	parts := strings.Split(tok.AccessToken, ".")
	if len(parts) != 3 {
		return "", ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", ""
	}
	var cl struct {
		Sub  string `json:"sub"`
		User string `json:"preferred_username"`
	}
	_ = json.Unmarshal(raw, &cl)
	return cl.Sub, cl.User
}

var labelRe = regexp.MustCompile(`^[A-Za-z0-9._@+-]{1,64}$`)

// viewerLabel is what the desktop viewer stamps into its visible watermark: the signed-in
// user (preferred_username, else sub) and a short device id (the DPoP key thumbprint
// prefix, i.e. the enrolled device key). Values outside a small charset are dropped.
type viewerLabel struct {
	User   string `json:"user,omitempty"`
	Device string `json:"device,omitempty"`
}

func labelFor(key jwk.Key, tok *oauth2.Token) *viewerLabel {
	sub, user := claimsOf(tok)
	if !labelRe.MatchString(user) {
		user = sub
	}
	l := &viewerLabel{}
	if labelRe.MatchString(user) {
		l.User = user
	}
	if tp, err := dpop.Thumbprint(key); err == nil && len(tp) >= 16 {
		l.Device = tp[:16]
	}
	return l
}

type openResult struct {
	Decision   string   `json:"decision"`
	Mime       string   `json:"mime,omitempty"`
	ContentB64 string   `json:"content_b64,omitempty"`
	ReasonCode string   `json:"reason_code,omitempty"`
	Message    string   `json:"message,omitempty"`
	Session    *session `json:"session,omitempty"`
	// Viewer: watermark labels (allow only).
	Viewer *viewerLabel `json:"viewer,omitempty"`
	// SessionRejected: the caller's session was used and the server rejected it; the
	// caller must delete it whatever the final outcome.
	SessionRejected bool `json:"session_rejected,omitempty"`
}

func cmdOpen(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("open", flag.ContinueOnError)
	file := fs.String("file", "", ".blackbox file")
	rTenant := fs.String("tenant", "", "Data Pool: tenant UUID (with --asset)")
	rAsset := fs.String("asset", "", "Data Pool: open the latest version of this asset")
	sessIn := fs.Bool("session-stdin", false, "exchange the login session with the caller (stdin in, result field out)")
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	remote := *rAsset != ""
	if remote == (*file != "") {
		return usageError{"exactly one of --file or --tenant/--asset is required"}
	}
	if remote && (!uuidRe.MatchString(*rTenant) || !uuidRe.MatchString(*rAsset)) {
		return usageError{"--tenant and --asset must be lowercase UUIDs"}
	}
	c, err := config()
	if err != nil {
		return err
	}
	sink, err := audit.NewJSONL(c.auditPath)
	if err != nil {
		return usageError{err.Error()}
	}
	corr := audit.NewCorrelationID()
	// The container: a local file (read-only; never modified) or, for --asset, the latest
	// version downloaded from the Data Pool into memory after authentication.
	var f interface {
		io.ReaderAt
		io.ReadSeeker
	}
	var size int64
	var base string
	if remote {
		if base, err = controlAPI(); err != nil {
			return err
		}
	} else {
		lf, err := os.Open(*file)
		if err != nil {
			return usageError{"cannot read file"}
		}
		defer lf.Close()
		st, err := lf.Stat()
		if err != nil || !st.Mode().IsRegular() {
			return usageError{"file must be a regular file"}
		}
		f, size = lf, st.Size()
	}

	var actor audit.Actor
	var cont profile.Container
	var out *session // set only after a fresh login with --session-stdin
	rejected := false
	deny := func(code string) error {
		target := audit.Target{Type: "asset_version", ID: cont.VersionID}
		if err := sink.Emit(audit.New(cont.Tenant, actor, "asset.open", target, "deny", code, corr)); err != nil {
			return fmt.Errorf("audit unavailable: %w", err)
		}
		return json.NewEncoder(stdout).Encode(openResult{Decision: "deny", ReasonCode: code, Message: errs.Message(code), Session: out, SessionRejected: rejected})
	}

	// 1. Profile validation BEFORE any network call (local files; a Data Pool container is
	// validated the same way right after its download, before any key request).
	validate := func() string {
		cont, err = profile.ValidateContainer(f, size, c.kasAllowlist)
		if err != nil {
			if errors.Is(err, profile.ErrPolicy) {
				return errs.AccessDenied
			}
			return errs.UnsupportedFormat
		}
		if !mimeRe.MatchString(cont.MimeType) {
			return errs.UnsupportedFormat
		}
		return ""
	}
	if !remote {
		if code := validate(); code != "" {
			actor = audit.Actor{Type: "user"}
			return deny(code)
		}
	}

	// 2. Authenticate: reuse the caller's session if it is still valid, else log in.
	var key jwk.Key
	var tok *oauth2.Token
	reused := false
	if *sessIn {
		key, tok, reused = readSession(os.Stdin, time.Now())
	}
	fresh := func() string {
		k, t, err := login(ctx, c, key)
		actor = audit.Actor{Type: "user", ID: subject(t)}
		if errors.Is(err, idp.ErrRejected) {
			return errs.AuthRequired
		} else if err != nil {
			return errs.DependencyUnavailable
		}
		key, tok = k, t
		if *sessIn {
			out = encodeSession(k, t)
		}
		return ""
	}
	if reused {
		actor = audit.Actor{Type: "user", ID: subject(tok)}
	} else if code := fresh(); code != "" {
		return deny(code)
	}
	if remote {
		fetch := func() string {
			b, code := download(ctx, &apiClient{base: base, key: key, tok: tok, hc: noRedirectClient(60 * time.Second)}, *rTenant, *rAsset)
			if code == "" {
				f, size = bytes.NewReader(b), int64(len(b))
			}
			return code
		}
		code := fetch()
		if code == errs.AuthRequired && reused {
			rejected, reused = true, false
			if code = fresh(); code == "" {
				code = fetch()
			}
		}
		if code == "" {
			code = validate()
		}
		if code == "" && (cont.Tenant != *rTenant || cont.Asset != *rAsset) {
			code = errs.AccessDenied // the server handed out another tenant's or asset's container
		}
		if code != "" {
			return deny(code)
		}
	}

	// 3. Capability + key release (KAS rewrap via the BLACKBOX gateway) and authenticated decrypt.
	plain, code := decrypt(ctx, c, key, tok, cont, f)
	if code == errs.AuthRequired && reused {
		// The server no longer accepts the cached session: log in once and retry.
		rejected = true
		if code = fresh(); code == "" {
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return deny(errs.Internal)
			}
			plain, code = decrypt(ctx, c, key, tok, cont, f)
		}
	}
	if code != "" {
		return deny(code)
	}
	if err := sink.Emit(audit.New(cont.Tenant, actor, "asset.open", audit.Target{Type: "asset_version", ID: cont.VersionID}, "allow", "", corr)); err != nil {
		wipe(plain)
		return fmt.Errorf("audit unavailable: %w", err)
	}
	res := openResult{Decision: "allow", Mime: cont.MimeType, ContentB64: base64.StdEncoding.EncodeToString(plain), Session: out, SessionRejected: rejected, Viewer: labelFor(key, tok)}
	wipe(plain)
	return json.NewEncoder(stdout).Encode(res)
}

// decrypt obtains the key-release capability and releases the key through KAS, returning the
// plaintext or a contract code.
func decrypt(ctx context.Context, c cfg, key jwk.Key, tok *oauth2.Token, cont profile.Container, f io.ReadSeeker) ([]byte, string) {
	// Key-release capability (ADR-0011): the control plane verifies this user's own token
	// and DPoP proof for exactly this tenant and asset, then mints a KAS capability bound to
	// this process's DPoP key. The gateway only relays it.
	capTok, code := requestCapability(ctx, c.kasURL, cont.Tenant, cont.Asset, key, tok)
	if code != "" {
		return nil, code
	}
	s, err := newSDK(c, key, capTok)
	if err != nil {
		return nil, classify(err)
	}
	defer s.Close()
	// Key release (KAS rewrap via the BLACKBOX gateway) and authenticated decrypt.
	r, err := s.LoadTDF(f,
		sdk.WithKasAllowlist(c.kasAllowlist),
		sdk.WithIgnoreAllowlist(false),
		sdk.WithMaxManifestSize(profile.MaxManifestBytes),
		sdk.WithSchemaValidation(sdk.Strict),
	)
	if err != nil {
		return nil, classify(err)
	}
	if err := r.Init(ctx); err != nil {
		return nil, classify(err)
	}
	var buf bytes.Buffer
	if _, err := r.WriteTo(&limitWriter{w: &buf, n: maxOpenBytes}); err != nil {
		wipe(buf.Bytes())
		if errors.Is(err, errTooLarge) {
			return nil, errs.UnsupportedFormat
		}
		return nil, classify(err)
	}
	return buf.Bytes(), ""
}

// requestCapability POSTs {kasURL}/bb/v1/kas-capability/{tenant}/{asset} with the IdP token
// and a DPoP proof (htu names the asset, ath binds the token). It returns the capability or a
// contract reason code.
func requestCapability(ctx context.Context, kasURL, tenant, asset string, key jwk.Key, tok *oauth2.Token) (*oauth2.Token, string) {
	u := kasURL + "/bb/v1/kas-capability/" + tenant + "/" + asset
	proof, err := dpop.Proof(key, http.MethodPost, u, tok.AccessToken)
	if err != nil {
		return nil, errs.Internal
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, nil)
	if err != nil {
		return nil, errs.Internal
	}
	req.Header.Set("Authorization", "DPoP "+tok.AccessToken)
	req.Header.Set("DPoP", proof)
	resp, err := noRedirectClient(20 * time.Second).Do(req)
	if err != nil {
		return nil, transportCode(err)
	}
	defer resp.Body.Close()
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Reason      string `json:"reason"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&out)
	switch {
	case resp.StatusCode == http.StatusOK && out.AccessToken != "":
		return &oauth2.Token{AccessToken: out.AccessToken, TokenType: "DPoP", Expiry: time.Now().Add(time.Duration(out.ExpiresIn) * time.Second)}, ""
	case resp.StatusCode == http.StatusUnauthorized:
		return nil, errs.AuthRequired
	case resp.StatusCode == http.StatusForbidden:
		return nil, denyReason(out.Reason)
	default:
		return nil, errs.DependencyUnavailable
	}
}

// denyReason passes the control plane's bounded denial codes through; anything else is
// ACCESS_DENIED.
func denyReason(r string) string {
	switch r {
	case errs.AccessRevoked, errs.PolicyExpired, errs.DeviceNotEnrolled, errs.DeviceUnapproved, errs.DeviceRevoked:
		return r
	}
	return errs.AccessDenied
}

// transportCode maps an HTTP transport error (no response at all) to OFFLINE, except
// certificate problems, which are never treated as a mere network outage.
func transportCode(err error) string {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return errs.Internal // not a network failure (e.g. the DPoP proof could not be made)
	}
	s := strings.ToLower(err.Error())
	if strings.Contains(s, "x509:") || strings.Contains(s, "tls:") || strings.Contains(s, "certificate") {
		return errs.DependencyUnavailable
	}
	return errs.Offline
}

// classify maps SDK/transport errors to contract codes. Unknown errors fail closed.
func classify(err error) string {
	s := strings.ToLower(err.Error())
	if os.Getenv("BB_HELPER_DEBUG") == "1" {
		fmt.Fprintln(os.Stderr, "bbhelper debug: open error:", err) // SDK errors carry no key material
	}
	switch {
	case errors.Is(err, sdk.ErrRewrapForbidden), strings.Contains(s, "permission_denied"), strings.Contains(s, "permissiondenied"):
		return errs.AccessDenied
	case errors.Is(err, sdk.ErrTampered), strings.Contains(s, "message authentication failed"), strings.Contains(s, "tamper detected"):
		return errs.InvalidRequest
	case strings.Contains(s, "x509:"), strings.Contains(s, "tls:"):
		return errs.DependencyUnavailable // untrusted or mismatched certificate: never proceed
	case strings.Contains(s, "unauthenticated"):
		return errs.AuthRequired
	case errors.Is(err, syscall.ECONNREFUSED), strings.Contains(s, "actively refused"), // Windows: WSAECONNREFUSED
		strings.Contains(s, "connection refused"), strings.Contains(s, "unavailable"), strings.Contains(s, "bad gateway"),
		strings.Contains(s, "deadline exceeded"), strings.Contains(s, "no such host"), strings.Contains(s, "eof"):
		return errs.DependencyUnavailable
	default:
		return errs.Internal
	}
}

var errTooLarge = errors.New("plaintext exceeds inline open limit")

type limitWriter struct {
	w io.Writer
	n int64
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > l.n {
		return 0, errTooLarge
	}
	l.n -= int64(len(p))
	return l.w.Write(p)
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
