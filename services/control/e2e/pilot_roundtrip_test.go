//go:build e2e && pilot

// Pilot round trip (deploy/pilot/local/proof.sh roundtrip): against a pilot stack in PRODUCTION mode, through
// its public names, as the BLACKBOX Desktop does it:
//
//	owner + viewer first sign-in (TOTP enrolment), owner opaque workspace + dataset + asset + view grant,
//	OpenTDF policy (bbent-admin provision), viewer device enrolment (bbhelper) and approval in the web console
//	(relay), protect (bbhelper, client-side TDF), upload (reserve + PUT), download, open (KAS key release through
//	the gateway), plaintext equal; after the grant is revoked the same open is denied.
//
// Inputs (env): PILOT_HOST, PILOT_KAS_HOST, PILOT_CA (trusted for the public names), PILOT_TENANT,
// PILOT_OWNER_EMAIL/_PW, PILOT_VIEWER_EMAIL/_PW (temporary passwords from `ship.sh user`), BB_ADMIN_CLIENT_SECRET,
// PILOT_TOOLS (dir with bbhelper, bbent-admin, bbent-fixture).
package e2e

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"
)

var (
	pFormAction = regexp.MustCompile(`<form[^>]*action="([^"]+)"`)
	pHidden     = regexp.MustCompile(`<input[^>]*name="([^"]+)"[^>]*value="([^"]*)"`)
)

type pilotUser struct {
	email, pw, newPW, secret string
	lastOTP                  string // Keycloak refuses a TOTP code that was already used: wait for the next one
}

func (u *pilotUser) otp() string {
	for {
		c := totp(u.secret, time.Now())
		if c != u.lastOTP {
			u.lastOTP = c
			return c
		}
		time.Sleep(time.Until(time.Unix(time.Now().Unix()/30*30+31, 0)))
	}
}

type pilot struct {
	t                  *testing.T
	host, kas, iss     string
	tr                 *http.Transport
	tools, dir, tenant string
}

// browse plays the user at the Keycloak pages from start until a redirect leaves the IdP; returns that URL.
// It answers the password, UPDATE_PASSWORD, CONFIGURE_TOTP and OTP pages.
func (p *pilot) browse(u *pilotUser, start string) (string, error) {
	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar, Timeout: 30 * time.Second, Transport: p.tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Get(start)
	if err != nil {
		return "", err
	}
	for step := 0; step < 10; step++ {
		if loc := resp.Header.Get("Location"); loc != "" {
			resp.Body.Close()
			if !strings.HasPrefix(loc, "https://"+p.host+"/auth/") {
				return loc, nil
			}
			if resp, err = hc.Get(loc); err != nil {
				return "", err
			}
			continue
		}
		page, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		m := pFormAction.FindSubmatch(page)
		if m == nil {
			return "", fmt.Errorf("no form (HTTP %d): %.200s", resp.StatusCode, page)
		}
		form := url.Values{}
		for _, h := range pHidden.FindAllSubmatch(page, -1) {
			form.Set(string(h[1]), html.UnescapeString(string(h[2])))
		}
		s := string(page)
		switch {
		case strings.Contains(s, `name="password-new"`):
			u.newPW = randHex(12)
			form.Set("password-new", u.newPW)
			form.Set("password-confirm", u.newPW)
		case strings.Contains(s, `name="totpSecret"`):
			u.secret = form.Get("totpSecret")
			form.Set("totp", u.otp())
			form.Set("userLabel", "pilot-roundtrip")
		case strings.Contains(s, `name="otp"`):
			form.Set("otp", u.otp())
		case strings.Contains(s, `name="password"`):
			form.Set("username", u.email)
			pw := u.pw
			if u.newPW != "" {
				pw = u.newPW
			}
			form.Set("password", pw)
		default:
			return "", fmt.Errorf("unknown page: %.200s", s)
		}
		if resp, err = hc.PostForm(html.UnescapeString(string(m[1])), form); err != nil {
			return "", err
		}
	}
	return "", fmt.Errorf("too many steps")
}

// login: bb-desktop, Auth Code + PKCE, DPoP-bound token for key.
func (p *pilot) login(u *pilotUser, key jwk.Key) (string, map[string]any) {
	const redirect = "http://127.0.0.1/callback"
	verifier := base64.RawURLEncoding.EncodeToString([]byte(randHex(32)))
	ch := sha256.Sum256([]byte(verifier))
	q := url.Values{"client_id": {"bb-desktop"}, "response_type": {"code"}, "scope": {"openid"}, "redirect_uri": {redirect}, "prompt": {"login"},
		"state": {randHex(16)}, "code_challenge": {base64.RawURLEncoding.EncodeToString(ch[:])}, "code_challenge_method": {"S256"}}
	loc, err := p.browse(u, p.iss+"/protocol/openid-connect/auth?"+q.Encode())
	if err != nil {
		p.t.Fatalf("login %s: %v", u.email, err)
	}
	lu, _ := url.Parse(loc)
	tokURL := p.iss + "/protocol/openid-connect/token"
	proof, _ := dpopProof(key, "POST", tokURL, "")
	req, _ := http.NewRequest("POST", tokURL, strings.NewReader(url.Values{"grant_type": {"authorization_code"}, "code": {lu.Query().Get("code")},
		"redirect_uri": {redirect}, "client_id": {"bb-desktop"}, "code_verifier": {verifier}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("DPoP", proof)
	resp, err := (&http.Client{Transport: p.tr, Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		p.t.Fatal(err)
	}
	defer resp.Body.Close()
	var tk struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&tk)
	raw, _ := base64.RawURLEncoding.DecodeString(strings.Split(tk.AccessToken+"..", ".")[1])
	cl := map[string]any{}
	_ = json.Unmarshal(raw, &cl)
	if tk.AccessToken == "" {
		p.t.Fatalf("no token for %s (HTTP %d)", u.email, resp.StatusCode)
	}
	return tk.AccessToken, cl
}

func (p *pilot) api(method, path, tok string, key jwk.Key, body []byte, ctype string) (int, map[string]any, []byte) {
	r, _ := http.NewRequest(method, "https://"+p.host+path, bytes.NewReader(body))
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	r.Header.Set("Authorization", "DPoP "+tok)
	pr, _ := dpopProof(key, method, "https://"+p.host+path, tok)
	r.Header.Set("DPoP", pr)
	r.Header.Set("X-BB-Tenant", p.tenant)
	rs, err := (&http.Client{Timeout: 60 * time.Second, Transport: p.tr}).Do(r)
	if err != nil {
		return -1, map[string]any{"error": err.Error()}, nil
	}
	defer rs.Body.Close()
	b, _ := io.ReadAll(rs.Body)
	out := map[string]any{}
	_ = json.Unmarshal(b, &out)
	return rs.StatusCode, out, b
}

func (p *pilot) j(method, path, tok string, key jwk.Key, in any) (int, map[string]any) {
	b, _ := json.Marshal(in)
	if in == nil {
		b = nil
	}
	c, o, _ := p.api(method, path, tok, key, b, "application/json")
	return c, o
}

// helper runs the desktop helper (bbhelper) like the viewer: the device key on stdin, the login driven by browse.
func (p *pilot) helper(u *pilotUser, key jwk.Key, args ...string) (string, error) {
	if args[0] == "open" || args[0] == "enroll" { // the device key (session) goes in on stdin; protect logs in by itself
		args = append(args, "--session-stdin")
	}
	cmd := exec.Command(filepath.Join(p.tools, "bbhelper"), args...)
	cmd.Stdin = bytes.NewReader(deviceSession(key))
	cmd.Env = append(os.Environ(), "BB_PLATFORM_URL=https://"+p.kas, "BB_KAS_URL=https://"+p.kas, "BB_KAS_ALLOWLIST=https://"+p.kas,
		"BB_TOKEN_ENDPOINT="+p.iss+"/protocol/openid-connect/token", "BB_AUTH_ENDPOINT="+p.iss+"/protocol/openid-connect/auth",
		"BB_CLIENT_ID=bb-desktop", "BB_CA_FILE="+os.Getenv("PILOT_CA"), "BB_AUDIT_LOG="+filepath.Join(p.dir, "client-audit.jsonl"))
	var so bytes.Buffer
	cmd.Stdout = &so
	pr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		return "", err
	}
	var se strings.Builder
	sc := bufio.NewScanner(pr)
	for sc.Scan() {
		if au, ok := strings.CutPrefix(sc.Text(), "BB_LOGIN_URL "); ok {
			go func() {
				loc, err := p.browse(u, au)
				if err == nil {
					var rs *http.Response
					if rs, err = http.Get(loc); err == nil { // the helper's loopback listener
						rs.Body.Close()
					}
				}
				if err != nil {
					say("    (browser: %v)", err)
				}
			}()
			continue
		}
		se.WriteString(sc.Text() + "\n")
	}
	if err := cmd.Wait(); err != nil {
		return so.String(), fmt.Errorf("%v: %s", err, trunc(strings.TrimSpace(se.String()), 400))
	}
	return so.String(), nil
}

func TestPilotRoundTrip(t *testing.T) {
	e := &e2e{t: t}
	pemb, err := os.ReadFile(os.Getenv("PILOT_CA"))
	if err != nil {
		t.Fatal(err)
	}
	cp := x509.NewCertPool()
	cp.AppendCertsFromPEM(pemb)
	p := &pilot{t: t, host: os.Getenv("PILOT_HOST"), kas: os.Getenv("PILOT_KAS_HOST"), tenant: os.Getenv("PILOT_TENANT"),
		tools: os.Getenv("PILOT_TOOLS"), dir: t.TempDir(), tr: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: cp, MinVersion: tls.VersionTLS12}}}
	p.iss = "https://" + p.host + "/auth/realms/blackbox"
	owner := &pilotUser{email: os.Getenv("PILOT_OWNER_EMAIL"), pw: os.Getenv("PILOT_OWNER_PW")}
	viewer := &pilotUser{email: os.Getenv("PILOT_VIEWER_EMAIL"), pw: os.Getenv("PILOT_VIEWER_PW")}

	// first sign-in of both (new password + TOTP enrolment), then the owner signs in with password + TOTP
	ko := newDeviceKey()
	p.login(owner, ko)
	p.login(viewer, newDeviceKey())
	tok, cl := p.login(owner, ko)
	e.check("A", fmt.Sprint(cl["amr"]) == "[pwd otp]" && cl["cnf"] != nil, "owner signed in with password + TOTP, DPoP-bound token: amr=%v azp=%v", cl["amr"], cl["azp"])

	code, ws := p.j("GET", "/v1/workspaces", tok, ko, nil)
	wsID := ws["items"].([]any)[0].(map[string]any)["id"].(string)
	code, _ = p.j("PUT", "/v1/workspaces/"+wsID+"/ingestion-mode", tok, ko, map[string]string{"mode": "opaque"})
	e.check("B", code == 200, "owner sets the workspace to opaque ingestion (client-side encrypted uploads) -> HTTP %d", code)
	code, ds := p.j("POST", "/v1/datasets", tok, ko, map[string]string{"workspace_id": wsID, "name": "Pilot round trip", "description": "synthetic"})
	code2, as := p.j("POST", "/v1/assets", tok, ko, map[string]any{"dataset_id": ds["id"], "name": "synthetic-report.pdf", "content_type": "application/pdf",
		"classification": "confidential", "provenance": map[string]string{"source": "upload", "note": "synthetic pilot document"}})
	asset, _ := as["id"].(string)
	e.check("B", code == 201 && code2 == 201 && asset != "", "dataset + confidential asset -> HTTP %d/%d asset=%s", code, code2, asset)
	_, ml := p.j("GET", "/v1/members", tok, ko, nil)
	var vMem string
	for _, it := range ml["items"].([]any) {
		if m := it.(map[string]any); m["display_name"] == viewer.email {
			vMem, _ = m["membership_id"].(string)
		}
	}
	code, gr := p.j("POST", "/v1/assets/"+asset+"/grants", tok, ko, map[string]any{"membership_id": vMem, "actions": []string{"metadata", "view"}})
	grant, _ := gr["id"].(string)
	e.check("B", code == 201 && grant != "", "owner grants the viewer view (ledgered) -> HTTP %d grant=%s", code, grant)

	pv := exec.Command(filepath.Join(p.tools, "bbent-admin"), "provision", "--tenants", p.tenant, "--assets", asset)
	pv.Env = append(os.Environ(), "BB_PLATFORM_URL=https://"+p.kas, "BB_KAS_URL=https://"+p.kas, "BB_CA_FILE="+os.Getenv("PILOT_CA"),
		"BB_TOKEN_ENDPOINT="+p.iss+"/protocol/openid-connect/token", "BB_ADMIN_CLIENT_ID=bb-ent-admin", "BB_AUDIT_LOG="+filepath.Join(p.dir, "admin-audit.jsonl"))
	pout, perr := pv.CombinedOutput()
	e.check("C", perr == nil, "OpenTDF policy for the asset (bbent-admin provision, bb-ent-admin service account, through the public gateway) -> %v %s", perr, trunc(grepLine(string(pout), "provisioned"), 200))

	kv := newDeviceKey()
	out, err := p.helper(viewer, kv, "enroll", "--tenant", p.tenant)
	var en struct {
		DeviceID string `json:"device_id"`
		State    string `json:"state"`
	}
	_ = json.Unmarshal([]byte(out), &en)
	e.check("D", err == nil && en.State == "pending", "viewer: bbhelper enroll -> device %s state=%s (err=%v)", en.DeviceID, en.State, err)
	_, dl := p.j("GET", "/v1/devices", tok, ko, nil)
	htu, _ := dl["admin_htu"].(string)
	gp, _ := dpopProof(ko, "POST", htu+"/"+en.DeviceID+"/state/approved", tok)
	code, rr := p.j("POST", "/v1/devices/"+en.DeviceID+"/state/approved", tok, ko, map[string]any{"gateway_proof": gp})
	e.check("D", code == 200 && rr["result"] == "change", "owner approves the viewer's device in the web console (relay to kasdecide) -> HTTP %d %v", code, rr)

	pdf := filepath.Join(p.dir, "report.pdf")
	if b, err := exec.Command(filepath.Join(p.tools, "bbent-fixture"), "--out", pdf).CombinedOutput(); err != nil {
		t.Fatalf("fixture: %v %s", err, b)
	}
	plain, _ := os.ReadFile(pdf)
	box := filepath.Join(p.dir, "report.pdf.blackbox")
	out, err = p.helper(owner, ko, "protect", "--in", pdf, "--out", box, "--tenant", p.tenant, "--asset-id", asset, "--classification", "confidential")
	e.check("E", err == nil, "owner: bbhelper protect (client-side TDF, KAS public key via the gateway) -> %s (err=%v)", trunc(strings.TrimSpace(out), 160), err)
	ct, _ := os.ReadFile(box)
	h := sha256.Sum256(ct)
	code, rv := p.j("POST", "/v1/assets/"+asset+"/uploads", tok, ko, map[string]any{"size_bytes": len(ct), "sha256": hex.EncodeToString(h[:]), "format": "tdf3-zip"})
	upID, _ := rv["upload_id"].(string)
	e.check("E", code == 201 && upID != "", "reserve upload -> HTTP %d upload=%s", code, upID)
	code, put, _ := p.api("PUT", "/v1/uploads/"+upID, tok, ko, ct, "application/vnd.blackbox+tdf")
	e.check("E", code == 200 && put["state"] == "available", "upload the ciphertext (%d bytes) to the documents bucket -> HTTP %d %v", len(ct), code, put)

	vt, _ := p.login(viewer, kv)
	seq := fmt.Sprint(put["version_seq"])
	code, _, dlb := p.api("GET", "/v1/assets/"+asset+"/versions/"+seq+"/content", vt, kv, nil, "")
	e.check("F", code == 200 && bytes.Equal(dlb, ct), "viewer downloads version %s -> HTTP %d, %d bytes, identical to the upload: %v", seq, code, len(dlb), bytes.Equal(dlb, ct))
	got := filepath.Join(p.dir, "downloaded.blackbox")
	_ = os.WriteFile(got, dlb, 0o600)
	out, err = p.helper(viewer, kv, "open", "--file", got)
	var op openRes
	_ = json.Unmarshal([]byte(out), &op)
	dec, _ := base64.StdEncoding.DecodeString(op.ContentB64)
	e.check("G", err == nil && op.Decision == "allow" && bytes.Equal(dec, plain), "viewer: bbhelper open on the approved device -> decision=%s reason=%s, KAS key release, plaintext identical (%d bytes): %v (helper err=%v)", op.Decision, op.ReasonCode, len(dec), bytes.Equal(dec, plain), err)

	code, _ = p.j("POST", "/v1/grants/"+grant+"/revoke", tok, ko, map[string]any{})
	e.check("H", code == 200, "owner revokes the viewer's grant (ledgered) -> HTTP %d", code)
	var op2 openRes
	for i := 0; i < 20; i++ {
		out, _ = p.helper(viewer, kv, "open", "--file", got)
		op2 = openRes{}
		_ = json.Unmarshal([]byte(out), &op2)
		if op2.Decision == "deny" {
			break
		}
		time.Sleep(3 * time.Second)
	}
	e.check("H", op2.Decision == "deny" && op2.ContentB64 == "", "viewer opens again after the revocation -> decision=%s reason=%s", op2.Decision, op2.ReasonCode)
}
