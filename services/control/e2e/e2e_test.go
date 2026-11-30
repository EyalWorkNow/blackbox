//go:build e2e

package e2e

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"

	"github.com/EyalWorkNow/blackbox/services/control/internal/brokerauth"
	"github.com/EyalWorkNow/blackbox/services/control/internal/checkpoint"
	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/EyalWorkNow/blackbox/services/control/internal/supervisor"
	"github.com/EyalWorkNow/blackbox/services/sandbox"
	"github.com/EyalWorkNow/blackbox/services/secretsbroker"
)

// Compile-time proof that the Supervisor adapters ARE the enforcement points' Authorizers.
var (
	_ sandbox.Authorizer       = supervisor.SandboxAuthorizer{}
	_ secretsbroker.Authorizer = &brokerauth.Authorizer{}
)

const agentID = "agent-1" // the sandboxed agent's identity (secrets broker channel + supervisor subject)

type e2e struct {
	t       *testing.T
	ctx     context.Context
	dir     string // scratch for binaries and downloaded containers
	root    string
	bin     map[string]string
	ca      *x509.CertPool
	results []string
	steps   []stepResult // machine-readable summary (BB_E2E_SUMMARY)
	failed  *stepResult
	blocked []string
	lastPub []byte // public DPoP JWK (JSON) of the last pkce login
	// keys: each user's persistent DPoP key = their device key (BBKD_DEVICE_BINDING=required on
	// the stack). bbhelper open/enroll receive it on stdin ({"dpop_jwk": ...}, --session-stdin).
	keys map[string]jwk.Key
}

// home is replaced by "~" in every printed line: the raw log is committed as evidence.
var home, _ = os.UserHomeDir()

func say(format string, a ...any) {
	s := fmt.Sprintf(format+"\n", a...)
	if home != "" {
		s = strings.ReplaceAll(s, home, "~")
	}
	fmt.Print(s)
}

func (e *e2e) must(k string) string {
	v := os.Getenv(k)
	if v == "" {
		e.t.Fatalf("PRECONDITION FAILED: %s not set; run via make e2e (stack must be up)", k)
	}
	return v
}

func (e *e2e) step(id, title string) { say("\n=== STEP %s: %s", id, title) }

func (e *e2e) check(id string, ok bool, format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	if home != "" {
		msg = strings.ReplaceAll(msg, home, "~")
	}
	if ok {
		say("    PASS [%s] %s", id, msg)
		return
	}
	say("    FAIL [%s] %s", id, msg)
	e.failed = &stepResult{Step: id, Status: "FAILED", Note: msg}
	e.t.Fatalf("STEP %s FAILED: %s", id, msg)
}

func (e *e2e) noErr(id string, err error, what string) {
	if err != nil {
		e.check(id, false, "%s: %v", what, err)
	}
}

// result records the honest status of a step for the final table.
func (e *e2e) result(id, status, note string) {
	line := fmt.Sprintf("RESULT [%s] %s — %s", id, status, note)
	say("    %s", line)
	e.results = append(e.results, line)
	e.steps = append(e.steps, stepResult{Step: id, Status: status, Note: note})
}

type stepResult struct {
	Step   string `json:"step"`
	Status string `json:"status"`
	Note   string `json:"note"`
}

// writeSummary writes the per-step statuses as JSON to $BB_E2E_SUMMARY (also on failure).
func (e *e2e) writeSummary(start time.Time) {
	p := os.Getenv("BB_E2E_SUMMARY")
	if p == "" {
		return
	}
	commit, _ := exec.Command("git", "-C", e.root, "rev-parse", "HEAD").Output()
	dirty, _ := exec.Command("git", "-C", e.root, "status", "--porcelain", "--untracked-files=no").Output()
	out := map[string]any{"commit": strings.TrimSpace(string(commit)), "dirty_tree": len(dirty) > 0,
		"started": start.UTC().Format(time.RFC3339), "finished": time.Now().UTC().Format(time.RFC3339),
		"passed": e.failed == nil && !e.t.Failed(), "complete": e.failed == nil && !e.t.Failed() && len(e.blocked) == 0,
		"blocked": e.blocked, "steps": e.steps, "failed_step": e.failed}
	b, _ := json.MarshalIndent(out, "", "  ")
	_ = os.WriteFile(p, append(b, '\n'), 0o644)
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func (e *e2e) goBuild(dir, out string, env []string, args ...string) {
	cmd := exec.Command("go", append([]string{"build", "-trimpath", "-o", out}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	if b, err := cmd.CombinedOutput(); err != nil {
		e.t.Fatalf("build %v: %v\n%s", args, err, b)
	}
}

func (e *e2e) dsn(user, pass, dbName string) string {
	u := url.URL{Scheme: "postgres", User: url.UserPassword(user, pass), Host: e.must("BB_DB_ADDR"), Path: "/" + dbName,
		RawQuery: strings.ReplaceAll(url.Values{"sslmode": {"verify-full"}, "sslrootcert": {e.must("BB_CA_FILE")}}.Encode(), "+", "%20")}
	return u.String()
}

func (e *e2e) pool(dsn string) *pgxpool.Pool {
	p, err := pgxpool.New(e.ctx, dsn)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(p.Close)
	return p
}

func (e *e2e) httpsClient(cert, key string) *http.Client {
	tc := &tls.Config{RootCAs: e.ca, MinVersion: tls.VersionTLS12}
	if cert != "" {
		c, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			e.t.Fatal(err)
		}
		tc.Certificates = []tls.Certificate{c}
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}}
}

// api calls the control API (services/control/cmd/control, Data Pool routes) as a user:
// "Authorization: DPoP <token>" plus a DPoP proof (RFC 9449) for exactly this method and URL
// made with the key the token is bound to, and the tenant selected with X-BB-Tenant.
func (e *e2e) api(base, token string, key jwk.Key, tenant, path string, in any) (int, map[string]any) {
	return e.apiReq(http.MethodPost, base, token, key, tenant, path, in)
}

func (e *e2e) apiReq(method, base, token string, key jwk.Key, tenant, path string, in any) (int, map[string]any) {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, base+path, body)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "DPoP "+token)
		proof, err := dpopProof(key, method, base+path, token)
		if err != nil {
			return -1, map[string]any{"error": err.Error()}
		}
		req.Header.Set("DPoP", proof)
	}
	if tenant != "" {
		req.Header.Set("X-BB-Tenant", tenant)
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return -1, map[string]any{"error": err.Error()}
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// dpopProof is an RFC 9449 proof (typ dpop+jwt, public JWK header, jti, iat, htm, htu, ath).
func dpopProof(key jwk.Key, method, target, accessToken string) (string, error) {
	pub, err := jwk.PublicKeyOf(key)
	if err != nil {
		return "", err
	}
	hdr := jws.NewHeaders()
	_ = hdr.Set(jws.TypeKey, "dpop+jwt")
	_ = hdr.Set(jws.JWKKey, pub)
	b := jwt.NewBuilder().JwtID(randHex(16)).IssuedAt(time.Now()).Claim("htm", method).Claim("htu", target)
	if accessToken != "" {
		h := sha256.Sum256([]byte(accessToken))
		b = b.Claim("ath", base64.RawURLEncoding.EncodeToString(h[:]))
	}
	tok, err := b.Build()
	if err != nil {
		return "", err
	}
	out, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256, key, jws.WithProtectedHeaders(hdr)))
	return string(out), err
}

// adminAs runs bbent-admin (the tenant administrator's CLI) as u: its own PKCE login through
// the browser stand-in, its own DPoP key, over the admin mTLS path.
func (e *e2e) adminAs(u user, args ...string) (string, error) {
	cmd := exec.Command(e.bin["bbent-admin"], args...)
	cmd.Env = append(os.Environ(), "BB_AUDIT_LOG="+filepath.Join(e.dir, "admin-audit.jsonl"))
	var so bytes.Buffer
	cmd.Stdout = &so
	pr, err := cmd.StderrPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	var se strings.Builder
	sc := bufio.NewScanner(pr)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if au, ok := strings.CutPrefix(sc.Text(), "BB_LOGIN_URL "); ok {
			go func() {
				if err := e.browser(u, au); err != nil {
					say("    (browser: %v)", err)
				}
			}()
			continue
		}
		se.WriteString(sc.Text() + "\n")
	}
	if err := cmd.Wait(); err != nil {
		return so.String(), fmt.Errorf("%v: %s", err, strings.TrimSpace(se.String()))
	}
	return strings.TrimSpace(so.String()), nil
}

var (
	kcLoginForm = regexp.MustCompile(`<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"`)
	kcOTPForm   = regexp.MustCompile(`<form[^>]*id="kc-otp-login-form"[^>]*action="([^"]+)"`)
)

// totp is RFC 6238 (HMAC-SHA1, 6 digits, 30 s); Keycloak keys the HMAC with the UTF-8 bytes
// of the stored secret value (same as services/control/cmd/control/idp_integration_test.go).
func totp(secret string, at time.Time) string {
	var c [8]byte
	binary.BigEndian.PutUint64(c[:], uint64(at.Unix()/30))
	m := hmac.New(sha1.New, []byte(secret))
	m.Write(c[:])
	d := m.Sum(nil)
	o := d[len(d)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(d[o:o+4])&0x7fffffff)%1000000)
}

// portalLogin logs u in as the bb-portal client (the Data Pool web app's client): Auth Code +
// PKCE S256 at the real Keycloak form, the second factor (TOTP) when Keycloak asks for it, and a
// DPoP-bound token for key. It returns the access token and its claims.
func (e *e2e) portalLogin(u user, otpSecret string, key jwk.Key) (string, map[string]any, error) {
	const redirect = "http://127.0.0.1/callback"
	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar, Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.ca, MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	verifier := base64.RawURLEncoding.EncodeToString([]byte(randHex(32)))
	ch := sha256.Sum256([]byte(verifier))
	q := url.Values{"client_id": {"bb-portal"}, "response_type": {"code"}, "scope": {"openid"}, "redirect_uri": {redirect},
		"state": {randHex(16)}, "code_challenge": {base64.RawURLEncoding.EncodeToString(ch[:])}, "code_challenge_method": {"S256"}}
	resp, err := hc.Get(e.must("BB_AUTH_ENDPOINT") + "?" + q.Encode())
	if err != nil {
		return "", nil, err
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	m := kcLoginForm.FindSubmatch(page)
	if m == nil {
		return "", nil, fmt.Errorf("no login form (HTTP %d)", resp.StatusCode)
	}
	if resp, err = hc.PostForm(html.UnescapeString(string(m[1])), url.Values{"username": {u.name}, "password": {u.pass}, "credentialId": {""}}); err != nil {
		return "", nil, err
	}
	page, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	for try := 0; ; try++ {
		om := kcOTPForm.FindSubmatch(page)
		if om == nil {
			break
		}
		if otpSecret == "" || try == 2 {
			return "", nil, errors.New("keycloak asks for an OTP that was not accepted")
		}
		if try > 0 { // the code of this 30 s window was already used: wait for the next one
			time.Sleep(time.Until(time.Unix(time.Now().Unix()/30*30+31, 0)))
		}
		if resp, err = hc.PostForm(html.UnescapeString(string(om[1])), url.Values{"otp": {totp(otpSecret, time.Now())}, "login": {"Sign In"}}); err != nil {
			return "", nil, err
		}
		page, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Query().Get("code") == "" {
		return "", nil, fmt.Errorf("login of %s returned no code (HTTP %d)", u.name, resp.StatusCode)
	}
	proof, err := dpopProof(key, http.MethodPost, e.must("BB_TOKEN_ENDPOINT"), "")
	if err != nil {
		return "", nil, err
	}
	req, _ := http.NewRequest(http.MethodPost, e.must("BB_TOKEN_ENDPOINT"), strings.NewReader(url.Values{"grant_type": {"authorization_code"},
		"code": {loc.Query().Get("code")}, "redirect_uri": {redirect}, "client_id": {"bb-portal"}, "code_verifier": {verifier}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("DPoP", proof)
	if resp, err = hc.Do(req); err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	var tr struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&tr)
	if resp.StatusCode != 200 || tr.AccessToken == "" {
		return "", nil, fmt.Errorf("token exchange: HTTP %d %s", resp.StatusCode, tr.Error)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(strings.Split(tr.AccessToken, ".")[1])
	cl := map[string]any{}
	_ = json.Unmarshal(raw, &cl)
	return tr.AccessToken, cl, nil
}

// ---------------------------------------------------------------- identity

type user struct{ name, pass string }

// browser plays the user at the REAL Keycloak login form (bbent-browser).
// A transport timeout (the IdP did not answer within bbent-browser's 20 s on a loaded host) is
// retried up to 3 times; any other outcome, including a rejected login, is returned at once.
func (e *e2e) browser(u user, authURL string) error {
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		cmd := exec.Command(e.bin["bbent-browser"], authURL)
		cmd.Env = append(os.Environ(), "BB_E2E_USER="+u.name, "BB_E2E_PASSWORD="+u.pass)
		b, rerr := cmd.CombinedOutput()
		if rerr == nil {
			return nil
		}
		err = fmt.Errorf("%v: %s", rerr, strings.TrimSpace(string(b)))
		if !strings.Contains(string(b), "Client.Timeout exceeded") {
			return err
		}
		say("    (browser: IdP timeout, attempt %d/3)", attempt)
	}
	return err
}

type openRes struct {
	Decision   string `json:"decision"`
	ContentB64 string `json:"content_b64"`
	ReasonCode string `json:"reason_code"`
}

// helper runs bbhelper (PKCE login through the browser stand-in) and returns stdout and
// the authorization URL it asked the browser to open.
func (e *e2e) helper(u user, args ...string) (string, string, error) {
	var stdin []byte
	if k := e.keys[u.name]; k != nil && len(args) > 0 && (args[0] == "open" || args[0] == "enroll") {
		stdin = deviceSession(k)
		args = append(args, "--session-stdin")
	}
	cmd := exec.Command(e.bin["bbhelper"], args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	cmd.Env = append(os.Environ(), "BB_AUDIT_LOG="+filepath.Join(e.dir, "client-audit.jsonl"))
	var so bytes.Buffer
	cmd.Stdout = &so
	pr, err := cmd.StderrPipe()
	if err != nil {
		return "", "", err
	}
	if err := cmd.Start(); err != nil {
		return "", "", err
	}
	var se strings.Builder
	var loginURL string
	sc := bufio.NewScanner(pr)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if au, ok := strings.CutPrefix(sc.Text(), "BB_LOGIN_URL "); ok {
			loginURL = au
			go func() {
				if err := e.browser(u, au); err != nil {
					say("    (browser: %v)", err)
				}
			}()
			continue
		}
		se.WriteString(sc.Text() + "\n")
	}
	if err := cmd.Wait(); err != nil {
		return so.String(), loginURL, fmt.Errorf("%v: %s", err, strings.TrimSpace(se.String()))
	}
	return so.String(), loginURL, nil
}

func (e *e2e) open(u user, file string) openRes {
	out, _, err := e.helper(u, "open", "--file", file)
	var r openRes
	if jerr := json.Unmarshal([]byte(out), &r); jerr != nil {
		e.t.Fatalf("bbhelper open (%s): %v %q", u.name, err, out)
	}
	return r
}

// openUntil retries an open until want(decision) holds (the control plane applies ledger
// changes within its reconcile/anchor intervals) and returns the last result.
func (e *e2e) openUntil(u user, file string, tries int, want func(openRes) bool) openRes {
	var r openRes
	for i := 0; i < tries; i++ {
		if r = e.open(u, file); want(r) {
			return r
		}
		time.Sleep(2 * time.Second)
	}
	return r
}

// deviceSession is the viewer's session shape carrying only the device's DPoP key.
func deviceSession(k jwk.Key) []byte {
	raw, _ := json.Marshal(k)
	b, _ := json.Marshal(map[string]json.RawMessage{"dpop_jwk": raw})
	return b
}

// newDeviceKey is a fresh ES256 DPoP key (the device key a viewer keeps in the OS keystore).
func newDeviceKey() jwk.Key {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k, _ := jwk.FromRaw(priv)
	_ = k.Set(jwk.AlgorithmKey, jwa.ES256)
	return k
}

type viewerRes struct {
	openRes
	Session json.RawMessage `json:"session"`
}

// viewerOpen drives bbhelper exactly as the desktop viewer does (apps/desktop open
// pipeline): the cached session goes in on stdin (--session-stdin), the login line is
// tagged with the viewer's nonce (BB_LOGIN_NONCE), a fresh session comes back in the result.
// It returns the result, the session to cache, and how many logins happened.
func (e *e2e) viewerOpen(u user, file string, session []byte) (openRes, []byte, int) {
	nonce := randHex(16) // 32 hex: the viewer nonce format bbhelper accepts (else it falls back to the legacy line)
	cmd := exec.Command(e.bin["bbhelper"], "open", "--file", file, "--session-stdin")
	cmd.Env = append(os.Environ(), "BB_LOGIN_NONCE="+nonce, "BB_AUDIT_LOG="+filepath.Join(e.dir, "viewer-audit.jsonl"))
	if session == nil { // first open on this device: the device key, no token yet
		session = deviceSession(e.keys[u.name])
	}
	cmd.Stdin = bytes.NewReader(session)
	var so bytes.Buffer
	cmd.Stdout = &so
	pr, err := cmd.StderrPipe()
	if err != nil {
		e.t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		e.t.Fatal(err)
	}
	logins := 0
	sc := bufio.NewScanner(pr)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if rest, ok := strings.CutPrefix(sc.Text(), "BB_LOGIN_URL "); ok {
			n, au, _ := strings.Cut(rest, " ")
			if n != nonce {
				e.t.Fatalf("viewer login line without the viewer's nonce: %q", sc.Text())
			}
			logins++
			go func() {
				if err := e.browser(u, au); err != nil {
					say("    (browser: %v)", err)
				}
			}()
		}
	}
	_ = cmd.Wait()
	var r viewerRes
	if err := json.Unmarshal(so.Bytes(), &r); err != nil {
		e.t.Fatalf("viewer open output not JSON: %q", so.String())
	}
	if len(r.Session) > 0 && string(r.Session) != "null" {
		session = r.Session
	}
	return r.openRes, session, logins
}

// pkce is an independent OIDC client: authorization code + PKCE S256 + DPoP-bound token
// request (RFC 9449), against the real Keycloak. It returns the token and its claims.
func (e *e2e) pkce(u user, client string, withVerifier bool) (string, map[string]any, string, error) {
	return e.pkceLogin(u, client, withVerifier, true)
}

// pkceLogin: dpop=false requests a plain Bearer token (the control API does not verify DPoP).
func (e *e2e) pkceLogin(u user, client string, withVerifier, dpop bool) (string, map[string]any, string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, "", err
	}
	defer ln.Close()
	redirect := fmt.Sprintf("http://127.0.0.1:%d/callback", ln.Addr().(*net.TCPAddr).Port)
	verifier := base64.RawURLEncoding.EncodeToString([]byte(randHex(32)))
	ch := sha256.Sum256([]byte(verifier))
	state := randHex(16)
	codes := make(chan string, 1)
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("state") == state && r.URL.Query().Get("code") != "" {
			select {
			case codes <- r.URL.Query().Get("code"):
			default:
			}
		}
		_, _ = io.WriteString(w, "BLACKBOX login finished\n")
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	q := url.Values{"client_id": {client}, "response_type": {"code"}, "scope": {"openid"}, "redirect_uri": {redirect}, "state": {state},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(ch[:])}, "code_challenge_method": {"S256"}}
	if err := e.browser(u, e.must("BB_AUTH_ENDPOINT")+"?"+q.Encode()); err != nil {
		return "", nil, "", fmt.Errorf("login: %w", err)
	}
	var code string
	select {
	case code = <-codes:
	case <-time.After(10 * time.Second):
		return "", nil, "", errors.New("no authorization code")
	}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key, _ := jwk.FromRaw(priv)
	_ = key.Set(jwk.AlgorithmKey, jwa.ES256)
	pub, _ := jwk.PublicKeyOf(key)
	tp, _ := pub.Thumbprint(crypto.SHA256)
	e.lastPub, _ = json.Marshal(pub)
	jkt := base64.RawURLEncoding.EncodeToString(tp)
	hdr := jws.NewHeaders()
	_ = hdr.Set(jws.TypeKey, "dpop+jwt")
	_ = hdr.Set(jws.JWKKey, pub)
	pt, _ := jwt.NewBuilder().JwtID(randHex(16)).IssuedAt(time.Now()).Claim("htm", "POST").Claim("htu", e.must("BB_TOKEN_ENDPOINT")).Build()
	proof, err := jwt.Sign(pt, jwt.WithKey(jwa.ES256, key, jws.WithProtectedHeaders(hdr)))
	if err != nil {
		return "", nil, "", err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect}, "client_id": {client}}
	if withVerifier {
		form.Set("code_verifier", verifier)
	}
	req, _ := http.NewRequest(http.MethodPost, e.must("BB_TOKEN_ENDPOINT"), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if dpop {
		req.Header.Set("DPoP", string(proof))
	}
	resp, err := e.httpsClient("", "").Do(req)
	if err != nil {
		return "", nil, "", err
	}
	defer resp.Body.Close()
	var tr struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		Error       string `json:"error"`
		Desc        string `json:"error_description"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&tr)
	if resp.StatusCode != 200 {
		return "", nil, jkt, fmt.Errorf("HTTP %d %s: %s", resp.StatusCode, tr.Error, tr.Desc)
	}
	parts := strings.Split(tr.AccessToken, ".")
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	cl := map[string]any{"token_type": tr.TokenType}
	_ = json.Unmarshal(raw, &cl)
	return tr.AccessToken, cl, jkt, nil
}

// ---------------------------------------------------------------- sandbox

type sbx struct {
	docker     *sandbox.Docker
	ws, agent  string
	listen     string
	port       string
	sources    []netip.Prefix
	authz      supervisor.SandboxAuthorizer
	secretsURL *url.URL
	partnerURL *url.URL
	lastAudit  []string
}

// run starts a fresh Network broker (routes "secrets" and "partner", authorized by the
// Supervisor) and runs the agent once in a fresh sandbox.
func (s *sbx) run(t *testing.T, netCap, shareCap string, argv ...string) (string, *sandbox.Result) {
	b := sandbox.NewBroker(s.authz,
		sandbox.Route{Name: "secrets", Base: s.secretsURL, Capability: netCap},
		sandbox.Route{Name: "partner", Base: s.partnerURL, Capability: shareCap})
	b.Sources = s.sources
	ln, err := net.Listen("tcp", net.JoinHostPort(s.listen, s.port))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := sandbox.NewSessionToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Serve(ln, tok); err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	l := sandbox.DefaultLimits()
	l.MemoryMB, l.PIDs, l.TmpMB, l.FileSizeMB, l.Timeout = 128, 64, 16, 16, 60*time.Second
	p := sandbox.Policy{Workspace: s.ws, ReadOnly: []sandbox.Mount{{Host: s.agent, Container: "/opt/bb/agent"}}, Env: map[string]string{"LANG": "C"}, Limits: l}
	res, err := s.docker.Run(context.Background(), p, sandbox.Workload{Argv: append([]string{"/opt/bb/agent"}, argv...)}, tok)
	if err != nil {
		t.Fatalf("sandbox run %v: %v", argv, err)
	}
	s.lastAudit = b.Audit()
	return strings.TrimSpace(string(res.Output)), res
}

func dockerArch(t *testing.T) string {
	out, err := exec.Command("docker", "info", "--format", "{{.Architecture}}").Output()
	if err != nil {
		t.Fatalf("docker: %v", err)
	}
	switch a := strings.TrimSpace(string(out)); a {
	case "aarch64", "arm64":
		return "arm64"
	case "x86_64", "amd64":
		return "amd64"
	default:
		t.Fatalf("unsupported docker arch %q", a)
		return ""
	}
}

// ---------------------------------------------------------------- the run

func TestE2E(t *testing.T) {
	ctx := context.Background()
	e := &e2e{t: t, ctx: ctx, dir: t.TempDir(), bin: map[string]string{}}
	var err error
	if e.root, err = filepath.Abs("../../.."); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	t.Cleanup(func() { e.writeSummary(start) })
	caPEM, err := os.ReadFile(e.must("BB_CA_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	e.ca = x509.NewCertPool()
	e.ca.AppendCertsFromPEM(caPEM)
	tenantA, tenantB := e.must("BB_TENANT_A"), e.must("BB_TENANT_B")
	assetA, assetB := e.must("BB_ASSET_A"), e.must("BB_ASSET_B")
	alice := user{"alice", e.must("BB_ALICE_PASSWORD")}
	bob := user{"bob", e.must("BB_BOB_PASSWORD")}
	carol := user{"carol", e.must("BB_CAROL_PASSWORD")}
	dave := user{"dave", e.must("BB_DAVE_PASSWORD")} // tenant administrator (bootstrap): approves devices
	erin := user{"erin", e.must("BB_ERIN_PASSWORD")} // tenant A administrator acting through the control API (TOTP)
	erinOTP := e.must("BB_ERIN_OTP_SECRET")
	entName := e.must("BB_ENT_NAME")
	scopeKey, _ := hex.DecodeString(e.must("BB_SCOPE_KEY"))
	receiptKey, _ := hex.DecodeString(e.must("BB_LEDGER_KEY"))
	idpIssuer := strings.TrimSuffix(e.must("BB_TOKEN_ENDPOINT"), "/protocol/openid-connect/token")

	// ------------------------------------------------------------ setup
	say("=== SETUP: build binaries, object storage, database roles, OpenBao, Supervisor")
	hm := filepath.Join(e.root, "services/bbhelper")
	e.bin["bbhelper"] = filepath.Join(e.dir, "bbhelper")
	e.goBuild(hm, e.bin["bbhelper"], nil, ".")
	e.bin["bbent-browser"] = filepath.Join(e.dir, "bbent-browser")
	e.goBuild(hm, e.bin["bbent-browser"], nil, "-tags", "ent", "./cmd/bbent-browser")
	e.bin["bbent-fixture"] = filepath.Join(e.dir, "bbent-fixture")
	e.goBuild(hm, e.bin["bbent-fixture"], nil, "./cmd/bbent-fixture")
	e.bin["bbauditverify"] = filepath.Join(e.dir, "bbauditverify")
	e.goBuild(e.root, e.bin["bbauditverify"], nil, "./services/control/cmd/bbauditverify")

	s3c := s3.New(s3.Options{Region: "us-east-1", BaseEndpoint: aws.String(e.must("BB_E2E_S3_ENDPOINT")), UsePathStyle: true,
		Credentials: credentials.NewStaticCredentialsProvider(e.must("BB_E2E_S3_USER"), e.must("BB_E2E_S3_PASS"), "")})
	// The stack's rollback anchor (#30): signed checkpoints on its WORM store (RustFS Object Lock),
	// read here only to check what the decision service and reconciler enforce.
	docBucket := entName + "-docs"
	wormC := s3.New(s3.Options{Region: "us-east-1", BaseEndpoint: aws.String(e.must("BB_ANCHOR_WORM_URL")), UsePathStyle: true,
		Credentials: credentials.NewStaticCredentialsProvider(e.must("BB_ANCHOR_WORM_ID"), e.must("BB_ANCHOR_WORM_PW"), "")})
	anchorDER, _ := base64.StdEncoding.DecodeString(e.must("BB_ANCHOR_PUBLIC_KEY"))
	anchorPub, err := x509.ParsePKIXPublicKey(anchorDER)
	e.noErr("setup", err, "anchor public key")
	const anchorBucket = "bb-anchor"
	anchorPrefix := "ledger/" + e.must("BB_LEDGER_ID") + "/"
	_, err = s3c.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &docBucket})
	if err != nil && !strings.Contains(err.Error(), "BucketAlreadyOwnedByYou") {
		e.noErr("setup", err, "create document bucket")
	}
	say("    document bucket %s on RustFS; rollback anchor: WORM %s/%s", docBucket, anchorBucket, anchorPrefix)

	super := e.pool(e.dsn("postgres", e.must("BB_ENT_DB_PASSWORD"), "postgres"))
	owner := e.pool(e.dsn("bb_owner", e.must("BB_OWNER_DB_PASSWORD"), "blackbox"))
	app := e.pool(e.dsn("bb_app", e.must("BB_APP_DB_PASSWORD"), "blackbox"))
	lw := e.pool(e.dsn("bb_lgw", e.must("BB_LEDGER_WRITER_PASSWORD"), "bb_ledger"))
	sc := db.Scoper{Key: scopeKey, TTL: 30 * time.Second}

	// Supervisor: least-privilege DB roles (supervisor.Grant), one issuer key per tenant.
	// enf = the sandbox broker (enforcer), sbx = the secrets broker (enforcer bound as
	// secrets-broker), id = the workload-identity issuer bbidissuer (VAULT F1).
	roles := map[string]supervisor.Role{"sup": supervisor.RoleSupervisor, "enf": supervisor.RoleEnforcer, "sbx": supervisor.RoleEnforcer,
		"id": supervisor.RoleIdentity, "adm": supervisor.RoleAdmin, "aud": supervisor.RoleAuditor}
	sfx := randHex(3)
	dsns := map[string]string{}
	oc, err := pgx.Connect(ctx, e.dsn("bb_owner", e.must("BB_OWNER_DB_PASSWORD"), "blackbox"))
	e.noErr("setup", err, "owner connection")
	for r, kind := range roles {
		name, pw := "bbx_"+r+"_"+sfx, randHex(16)
		_, err := super.Exec(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE", name, pw))
		e.noErr("setup", err, "create role")
		e.noErr("setup", supervisor.Grant(ctx, oc, kind, name), "grant "+r)
		dsns[r] = e.dsn(name, pw, "blackbox")
	}
	oc.Close(ctx)
	supPool, enfPool, admPool := e.pool(dsns["sup"]), e.pool(dsns["enf"]), e.pool(dsns["adm"])
	for _, tn := range []string{tenantA, tenantB} {
		for role, kind := range map[string]string{"bbx_enf_" + sfx: supervisor.BindEnforcer, "bbx_sbx_" + sfx: supervisor.BindSecretsBroker, "bbx_id_" + sfx: supervisor.BindIdentity} {
			e.noErr("setup", supervisor.PGAdmin{Pool: admPool}.BindEnforcerKind(ctx, role, tn, kind), "bind "+role)
		}
	}
	issuerPub, issuerPriv, _ := ed25519.GenerateKey(rand.Reader)
	issuerPubB, issuerPrivB, _ := ed25519.GenerateKey(rand.Reader)
	approverPub, approverPriv, _ := ed25519.GenerateKey(rand.Reader) // alice's approval device (simulated in-process)
	aliceOIDC := idpIssuer + "#" + e.must("BB_ALICE_SUB")
	e.noErr("setup", supervisor.PGAdmin{Pool: admPool}.RegisterApprover(ctx, tenantA, "alice-phone-"+sfx, aliceOIDC, approverPub), "register approver")
	sup := &supervisor.Supervisor{ID: "supervisor:e2e", Keys: map[string]ed25519.PrivateKey{tenantA: issuerPriv, tenantB: issuerPrivB}, Store: supervisor.PGSupervisor{Pool: supPool},
		Approvers: supervisor.PGApprovers{Pool: supPool}, PolicyVersion: 1, MaxTTL: time.Hour}
	ver := &supervisor.Verifier{Tenant: tenantA, IssuerKey: issuerPub, SupervisorID: sup.ID, Approvers: supervisor.PGEnforcer{Pool: enfPool},
		Online: supervisor.PGEnforcer{Pool: enfPool}, PolicyVersion: 1}
	say("    supervisor roles bbx_{sup,enf,sbx,id,adm,aud}_%s granted; approver alice-phone-%s registered for %s", sfx, sfx, aliceOIDC)

	// Upstream that needs the brokered credential, and the "partner" (external share) sink.
	upstreamSecret := randHex(24) // generated at runtime, written to OpenBao only
	var upstreamOK, upstreamBad atomic.Int64
	upLn, _ := net.Listen("tcp", "127.0.0.1:0")
	upSrv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+upstreamSecret {
			upstreamBad.Add(1)
			http.Error(w, `{"authorized":false}`, http.StatusUnauthorized)
			return
		}
		upstreamOK.Add(1)
		_, _ = io.WriteString(w, `{"authorized":true,"report":"quarterly-figures"}`)
	})}
	go func() { _ = upSrv.Serve(upLn) }()
	t.Cleanup(func() { upSrv.Close() })
	var partnerMu sync.Mutex
	var partnerGot []string
	ptLn, _ := net.Listen("tcp", "127.0.0.1:0")
	ptSrv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		partnerMu.Lock()
		partnerGot = append(partnerGot, r.Method+" "+r.URL.Path+" sha256="+sum(b))
		partnerMu.Unlock()
		_, _ = io.WriteString(w, `{"received":true}`)
	})}
	go func() { _ = ptSrv.Serve(ptLn) }()
	t.Cleanup(func() { ptSrv.Close() })
	partnerHits := func() []string {
		partnerMu.Lock()
		defer partnerMu.Unlock()
		return append([]string(nil), partnerGot...)
	}

	// Secrets Broker over OpenBao with VAULT F1 workload identity: the broker's Authorizer is
	// brokerauth.Authorizer (Supervisor Verify + consume, role bound as secrets-broker); its
	// IdentitySource is the separate bbidissuer process over a Unix socket, which verifies the
	// same capability again (role bound as identity) and alone holds the agent JWT key
	// (OpenBao auth/jwt-agent). Vault tenant names map to the BLACKBOX tenant UUIDs.
	// DEV: issuer and broker run as the same OS user (BLACKBOX_IDISSUER_ALLOW_SAME_UID=dev-only).
	baoAddr, root := e.must("BB_E2E_BAO_ADDR"), e.must("BB_E2E_BAO_TOKEN")
	const vtA, vtB, issName = "tenant-a", "tenant-b", "blackbox-supervisor"
	tenants := brokerauth.Tenants{vtA: {ID: tenantA, IssuerKey: issuerPub}, vtB: {ID: tenantB, IssuerKey: issuerPubB}}
	_, agentKey, _ := ed25519.GenerateKey(rand.Reader)
	_, opsKey, _ := ed25519.GenerateKey(rand.Reader)
	idDir, err := os.MkdirTemp("/tmp", "bbx-id") // short path: Unix socket length limit
	e.noErr("setup", err, "issuer dir")
	t.Cleanup(func() { os.RemoveAll(idDir) })
	writeKey := func(name string, k ed25519.PrivateKey) string {
		d, _ := x509.MarshalPKCS8PrivateKey(k)
		p := filepath.Join(idDir, name)
		e.noErr("setup", os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: d}), 0o600), "key file")
		return p
	}
	tj := map[string]map[string]string{}
	for name, tn := range tenants {
		d, _ := x509.MarshalPKIXPublicKey(tn.IssuerKey)
		tj[name] = map[string]string{"id": tn.ID, "issuer_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: d}))}
	}
	tjb, _ := json.Marshal(tj)
	e.noErr("setup", os.WriteFile(filepath.Join(idDir, "tenants.json"), tjb, 0o600), "tenants file")
	e.bin["bbidissuer"] = filepath.Join(e.dir, "bbidissuer")
	e.goBuild(e.root, e.bin["bbidissuer"], nil, "./services/control/cmd/bbidissuer")
	sock := filepath.Join(idDir, "s")
	idCmd := exec.Command(e.bin["bbidissuer"])
	idCmd.Env = append(os.Environ(), "BLACKBOX_IDISSUER_SOCKET="+sock, "BLACKBOX_IDISSUER_BROKER_UID="+strconv.Itoa(os.Getuid()),
		"BLACKBOX_IDISSUER_ALLOW_SAME_UID=dev-only", "BLACKBOX_ENV=dev", "BLACKBOX_IDISSUER_AGENT_KEY_FILE="+writeKey("agent.pem", agentKey),
		"BLACKBOX_IDISSUER_OPS_KEY_FILE="+writeKey("ops.pem", opsKey), "BLACKBOX_IDISSUER_PG_DSN="+dsns["id"],
		"BLACKBOX_IDISSUER_TENANTS_FILE="+filepath.Join(idDir, "tenants.json"), "BLACKBOX_IDISSUER_POLICY_VERSION=1",
		"BLACKBOX_IDISSUER_ISSUER="+issName)
	var idErr bytes.Buffer
	idCmd.Stderr = &idErr
	e.noErr("setup", idCmd.Start(), "start bbidissuer")
	t.Cleanup(func() { _ = idCmd.Process.Signal(os.Interrupt); _ = idCmd.Wait() })
	for i := 0; i < 300; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, err := os.Stat(sock); err != nil {
		e.check("setup", false, "bbidissuer did not start: %s", idErr.String())
	}
	agents := map[string]secretsbroker.Agent{agentID: {Tenant: vtA, HTTP: map[string]bool{"upstream": true}}, "agent-b": {Tenant: vtB, HTTP: map[string]bool{"upstream": true}}}
	targets := map[string]secretsbroker.HTTPTarget{vtA + "/upstream": {URL: "http://" + upLn.Addr().String() + "/v1/report", Secret: "upstream-token"},
		vtB + "/upstream": {URL: "http://" + upLn.Addr().String() + "/v1/report", Secret: "upstream-token"}}
	derOps, _ := x509.MarshalPKIXPublicKey(opsKey.Public())
	derAgent, _ := x509.MarshalPKIXPublicKey(agentKey.Public())
	acc, err := secretsbroker.Provision{Addr: baoAddr, Token: root, IssuerKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: derOps})),
		AgentKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: derAgent})), Issuer: issName,
		Agents: agents, HTTPTargets: targets, DBTTL: "60s", DBMaxTTL: "120s", AllowInsecureTransport: true}.Run(ctx)
	e.noErr("setup", err, "provision OpenBao")
	for tn, v := range map[string]string{vtA: upstreamSecret, vtB: randHex(24)} { // PROVISIONING (root): seed the upstream bearers
		code, err := secretsbroker.Call(ctx, &http.Client{Timeout: 10 * time.Second}, baoAddr, "POST", root, "kv/data/"+tn+"/upstream-token",
			map[string]any{"data": map[string]string{"token": v}}, nil)
		e.check("setup", err == nil && code < 300, "seed kv %s: HTTP %d %v", tn, code, err)
	}
	var sbLog bytes.Buffer
	var sbLogMu sync.Mutex
	broker, err := secretsbroker.New(secretsbroker.Config{BaoAddr: baoAddr, JWTMountAccessor: acc,
		Identity: secretsbroker.SocketIdentity{Path: sock, IssuerUID: os.Getuid()},
		Authz:    &brokerauth.Authorizer{Tenants: tenants, Online: supervisor.PGEnforcer{Pool: e.pool(dsns["sbx"])}, PolicyVersion: 1},
		Agents:   agents, HTTP: targets, Log: lockedWriter{&sbLogMu, &sbLog}, AllowInsecureTransport: true})
	e.noErr("setup", err, "secrets broker")
	sbLn, _ := net.Listen("tcp", "127.0.0.1:0")
	sbSrv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: broker.Handler(agentID)} // this channel IS agent-1
	go func() { _ = sbSrv.Serve(sbLn) }()
	t.Cleanup(func() { sbSrv.Close() })
	secretRes := secretsbroker.Resource(secretsbroker.Workload{Role: secretsbroker.RoleAgentOp, Tenant: vtA, Agent: agentID, KV: "upstream-token"},
		secretsbroker.Request{Op: secretsbroker.OpHTTPCall, Target: "upstream"})
	say("    OpenBao provisioned (agent mount accessor %s); bbidissuer on a Unix socket; secrets broker channel for %s on %s", acc, agentID, sbLn.Addr())

	// Control API (services/control/cmd/control) with the Data Pool routes, against the SAME
	// main database, ledger, rollback anchor and IdP, DPoP required. Tenant administrators
	// create and revoke grants through it. erin is tenant A's administrator for the API: her
	// membership is created through the ledger (CreateMembershipTx, membership.create bound to
	// her IdP identity), as a bootstrap does; she has TOTP, so her tokens satisfy the step-up.
	var erinMem string
	e.noErr("setup", sc.InTenant(ctx, owner, tenantA, func(tx pgx.Tx) error {
		var err error
		erinMem, err = db.Lifecycle{Sc: sc, Pool: owner, Ledger: ledger.Store{Pool: lw}}.CreateMembershipTx(ctx, tx, tenantA,
			db.MembershipSpec{Issuer: idpIssuer, Subject: e.must("BB_ERIN_SUB"), Role: "admin"})
		return err
	}), "erin's admin membership")
	keyFile, stateKeyFile := filepath.Join(e.dir, "scope.key"), filepath.Join(e.dir, "ledger-state.key")
	e.noErr("setup", os.WriteFile(keyFile, []byte(e.must("BB_SCOPE_KEY")), 0o600), "scope key file")
	e.noErr("setup", os.WriteFile(stateKeyFile, []byte(e.must("BB_LEDGER_STATE_KEY")), 0o600), "ledger state key file")
	wormCred := filepath.Join(e.must("BB_ENT_STATE"), "worm.cred")
	e.bin["control"] = filepath.Join(e.dir, "control")
	e.goBuild(e.root, e.bin["control"], nil, "./services/control/cmd/control")
	ctlAPI := "http://127.0.0.1:" + e.must("BB_E2E_CTL_API_PORT")
	ctlCmd := exec.Command(e.bin["control"])
	ctlCmd.Env = append(os.Environ(), "BLACKBOX_ENV=dev", "BLACKBOX_LISTEN_ADDR=127.0.0.1:"+e.must("BB_E2E_CTL_API_PORT"), "BLACKBOX_DATAPOOL=enabled",
		"BLACKBOX_PG_DSN="+e.dsn("bb_app", e.must("BB_APP_DB_PASSWORD"), "blackbox"),
		"BLACKBOX_LEDGER_DSN="+e.dsn("bb_lgw", e.must("BB_LEDGER_WRITER_PASSWORD"), "bb_ledger"),
		"BLACKBOX_SCOPE_KEY_FILE="+keyFile, "BLACKBOX_LEDGER_STATE_KEY_FILE="+stateKeyFile,
		"BLACKBOX_OIDC_ISSUER="+idpIssuer, "BLACKBOX_OIDC_AUDIENCE=bb-control", "BLACKBOX_OIDC_ALLOWED_AZP=bb-portal",
		"BLACKBOX_OIDC_CA_FILE="+e.must("BB_CA_FILE"), "BLACKBOX_DPOP=required", "BLACKBOX_PUBLIC_URL="+ctlAPI,
		"BLACKBOX_REDEEM_STEPUP_AMR=otp", "BLACKBOX_REDEEM_STEPUP_MAX_AGE=15m",
		// device state relay to the REAL bbkasdecide (admin mTLS bb-ent-admin; BBKD_ADMIN_IDP_CLIENTS=bb-portal)
		"BLACKBOX_DEVICE_ADMIN_URL="+e.must("BB_CONTROL_URL"), "BLACKBOX_DEVICE_ADMIN_HTU_BASE="+e.must("BB_KAS_URL"),
		"BLACKBOX_DEVICE_ADMIN_CA_FILE="+e.must("BB_CA_FILE"), "BLACKBOX_DEVICE_ADMIN_CERT_FILE="+e.must("BB_ADMIN_CERT"),
		"BLACKBOX_DEVICE_ADMIN_KEY_FILE="+e.must("BB_ADMIN_KEY"),
		// the same rollback anchor as bbkasdecide (reader): decisions fail closed on a joint rollback
		"BLACKBOX_ROLLBACK_ANCHOR=worm", "BLACKBOX_LEDGER_ID="+e.must("BB_LEDGER_ID"),
		"BLACKBOX_ANCHOR_WORM_ENDPOINT="+e.must("BB_ANCHOR_WORM_URL"), "BLACKBOX_ANCHOR_WORM_BUCKET=bb-anchor",
		"BLACKBOX_ANCHOR_WORM_PREFIX=ledger/"+e.must("BB_LEDGER_ID")+"/", "BLACKBOX_ANCHOR_WORM_CREDENTIALS_FILE="+wormCred,
		"BLACKBOX_ANCHOR_PUBLIC_KEY="+e.must("BB_ANCHOR_PUBLIC_KEY"), "BLACKBOX_ANCHOR_MAX_AGE=60s", "BLACKBOX_ANCHOR_REFRESH=1s")
	var ctlLog bytes.Buffer
	var ctlLogMu sync.Mutex
	ctlCmd.Stdout, ctlCmd.Stderr = lockedWriter{&ctlLogMu, &ctlLog}, lockedWriter{&ctlLogMu, &ctlLog}
	e.noErr("setup", ctlCmd.Start(), "start control API")
	t.Cleanup(func() { _ = ctlCmd.Process.Signal(os.Interrupt); _ = ctlCmd.Wait() })
	ready := false
	for i := 0; i < 120 && !ready; i++ {
		if resp, err := http.Get(ctlAPI + "/v1/healthz"); err == nil {
			resp.Body.Close()
			ready = resp.StatusCode == 200
		}
		if !ready {
			time.Sleep(500 * time.Millisecond)
		}
	}
	if !ready {
		ctlLogMu.Lock()
		l := ctlLog.String()
		ctlLogMu.Unlock()
		e.check("setup", false, "control API did not become ready: %s", trunc(l, 600))
	}
	say("    control API (Data Pool routes, DPoP required, rollback anchor) on %s; erin's admin membership %s (ledgered)", ctlAPI, erinMem)
	// Device keys (the viewer's OS-keystore key on each user's device).
	e.keys = map[string]jwk.Key{"alice": newDeviceKey(), "bob": newDeviceKey(), "carol": newDeviceKey()}
	e.bin["bbent-admin"] = filepath.Join(e.dir, "bbent-admin")
	e.goBuild(hm, e.bin["bbent-admin"], nil, "./cmd/bbent-admin")

	// auditCheck verifies audit integrity at a point of the lifecycle: the supervisor's
	// per-tenant hash chains (cmd/bbauditverify, auditor role, no key) and the revocation
	// ledger's hash chain and MACs from genesis. It returns tenant A's supervisor head.
	auditCheck := func(id string) string {
		vcmd := exec.Command(e.bin["bbauditverify"])
		vcmd.Env = append(os.Environ(), "BLACKBOX_AUDIT_DSN="+dsns["aud"])
		vo, verr := vcmd.CombinedOutput()
		head := grepLine(string(vo), "OK tenant "+tenantA)
		e.check(id, verr == nil && head != "", "audit integrity: bbauditverify -> %s", strings.ReplaceAll(strings.TrimSpace(string(vo)), "\n", " | "))
		all, err := ledger.Store{Pool: lw, Key: receiptKey}.Since(ctx, 0, nil)
		e.check(id, err == nil && len(all) > 0, "audit integrity: revocation ledger %d entries, hash chain + every MAC verified from genesis (err=%v)", len(all), err)
		return head[strings.LastIndex(head, "head ")+5:]
	}

	// ------------------------------------------------------------ STEP 1
	e.step("1", "create a tenant")
	tenantC := uuid()
	var wsC string
	e.noErr("1", sc.InTenant(ctx, owner, tenantC, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO bb.tenants(id, slug, product) VALUES ($1, $2, 'enterprise')`, tenantC, "e2e-tenant-"+tenantC[:8]); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO bb.workspaces(tenant_id, name) VALUES ($1, 'main') RETURNING id::text`, tenantC).Scan(&wsC)
	}), "create tenant C")
	var slugs []string
	for _, tn := range []string{tenantA, tenantB, tenantC} {
		var s string
		e.noErr("1", sc.InTenant(ctx, app, tn, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT slug FROM bb.tenants WHERE id=$1`, tn).Scan(&s)
		}), "tenant row")
		slugs = append(slugs, s)
	}
	e.check("1", len(slugs) == 3, "tenant C %s created now (bb.tenants + workspace, owner role, scoped transaction); tenants A and B came from the stack's dev bootstrap: %v", tenantC, slugs)
	var seen [3]int
	for i, tn := range []string{tenantA, tenantB, tenantC} {
		e.noErr("1", sc.InTenant(ctx, app, tn, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM bb.assets WHERE id=$1`, assetA).Scan(&seen[i])
		}), "RLS query")
	}
	e.check("1", seen == [3]int{1, 0, 0}, "row-level security: asset A visible from tenant A/B/C scope = %v", seen)
	for _, m := range []struct{ name, sub string }{{"dave", e.must("BB_DAVE_SUB")}, {"erin", e.must("BB_ERIN_SUB")}} {
		var mem, role string
		e.noErr("1", sc.InTenant(ctx, app, tenantA, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT id::text, role FROM bb.memberships WHERE tenant_id = $1 AND subject_id = bb.lookup_subject($2, $3)`,
				tenantA, idpIssuer, m.sub).Scan(&mem, &role)
		}), m.name+" membership")
		mc, _ := ledger.Store{Pool: lw}.Find(ctx, tenantA, ledger.MembershipCreate, mem)
		e.check("1", role == "admin" && len(mc) == 1, "tenant A administrator %s: membership %s role=%s, ledger membership.create at seq %v (bound to the person)", m.name, mem, role, seqs(mc))
	}
	e.result("1", "PARTIAL", "tenant rows and the first administrators come from the bootstrap path (memberships through the ledger, CreateMembershipTx); there is no tenant-creation API; tenant C has no IdP users or OpenTDF attribute values, so the document flow uses tenants A/B")

	// ------------------------------------------------------------ STEP 2
	e.step("2", "authenticate the user: Keycloak OIDC, authorization code + PKCE S256, DPoP-bound token")
	tok, cl, jkt, err := e.pkce(alice, "bb-dev-cli", true)
	e.noErr("2", err, "alice PKCE login")
	cnf, _ := cl["cnf"].(map[string]any)
	e.check("2", cl["iss"] == idpIssuer && cl["sub"] == e.must("BB_ALICE_SUB") && cl["azp"] == "bb-dev-cli" && tok != "",
		"alice logged in at the real Keycloak form: iss=%v azp=%v sub=alice token_type=%v", cl["iss"], cl["azp"], cl["token_type"])
	e.check("2", cnf != nil && cnf["jkt"] == jkt, "access token is DPoP-bound: cnf.jkt (%s…) equals the thumbprint of the client's proof key", jkt[:6])
	_, _, _, err = e.pkce(alice, "bb-dev-cli", false)
	e.check("2", err != nil && strings.Contains(err.Error(), "invalid_grant"), "same flow WITHOUT the PKCE code_verifier -> %v", err)
	_, _, _, err = e.pkce(user{"alice", "wrong-" + randHex(4)}, "bb-dev-cli", true)
	e.check("2", err != nil, "wrong password at the login form -> no authorization code (%v)", err)
	e.result("2", "IMPLEMENTED", "real Keycloak 26.4 (dpop feature), real login form driven by bbent-browser (a scripted browser, not a human); no MFA")

	// ------------------------------------------------------------ STEP 3
	e.step("3", "register an authorized device: bbhelper enroll (device DPoP key), a tenant administrator approves (BBKD_DEVICE_BINDING=required)")
	devices := map[string]string{}
	for _, d := range []struct {
		u      user
		tenant string
	}{{alice, tenantA}, {bob, tenantA}, {carol, tenantB}} {
		out, _, err := e.helper(d.u, "enroll", "--tenant", d.tenant)
		var er struct {
			Result   string `json:"result"`
			DeviceID string `json:"device_id"`
			State    string `json:"state"`
		}
		_ = json.Unmarshal([]byte(out), &er)
		e.check("3", err == nil && er.Result == "enrolled" && er.State == "pending" && er.DeviceID != "", "bbhelper enroll %s -> result=%s state=%s device=%s", d.u.name, er.Result, er.State, er.DeviceID)
		devices[d.u.name] = er.DeviceID
	}
	out, err := e.adminAs(bob, "device-state", "--tenant", tenantA, "--device", devices["alice"], "--state", "approved")
	e.check("3", err != nil && !strings.Contains(out, `"result"`), "bob (member, not an administrator) approves alice's device -> refused (%v)", trunc(fmt.Sprint(err), 160))
	for _, d := range []struct{ name, tenant string }{{"alice", tenantA}, {"bob", tenantA}, {"carol", tenantB}} {
		out, err := e.adminAs(dave, "device-state", "--tenant", d.tenant, "--device", devices[d.name], "--state", "approved")
		e.check("3", err == nil && strings.Contains(out, `"result":"change"`), "dave (tenant administrator, own login + DPoP, admin mTLS path) approves %s's device -> %s", d.name, out)
	}
	for _, d := range []string{"alice", "bob"} {
		ds, _ := ledger.Store{Pool: lw}.Find(ctx, tenantA, ledger.DeviceState, devices[d])
		e.check("3", len(ds) == 1, "ledger device.state for %s's device at seq %v (approval digest bound to tenant, device, membership, owner, key)", d, seqs(ds))
	}
	e.result("3", "IMPLEMENTED", "enrollment by the real bbhelper; approval by a tenant administrator through bbent-admin (admin mTLS + the administrator's own token and DPoP proof); key release requires the approved key (negative checks in step 5)")

	// ------------------------------------------------------------ STEP 4
	e.step("4", "upload and encrypt a synthetic document (bbhelper + OpenTDF SDK; stored in RustFS)")
	// The document's asset is created by erin (tenant A's administrator) through the control API:
	// a Data Pool dataset and asset (bb.assets + pool.asset_meta), then registered as an OpenTDF
	// attribute value, then alice (the uploader) gets a view grant. Regression: an asset that exists
	// only in bb.assets (dev bootstrap, no Data Pool metadata) is NOT_FOUND to the control API.
	erinKey := newDeviceKey()
	erinTok, _, err := e.portalLogin(erin, erinOTP, erinKey)
	e.noErr("4", err, "erin portal login")
	// Device administration from the web console: control relays to bbkasdecide (admin mTLS); erin's
	// bb-portal token is accepted there ONLY for device administration (BBKD_ADMIN_IDP_CLIENTS).
	code, dl := e.apiReq(http.MethodGet, ctlAPI, erinTok, erinKey, tenantA, "/v1/devices", nil)
	htu, _ := dl["admin_htu"].(string)
	e.check("4", code == 200 && htu == e.must("BB_KAS_URL")+"/bb/v1/admin/devices/"+tenantA, "erin GET /v1/devices -> HTTP %d admin_htu=%s", code, htu)
	for _, st := range []string{"suspended", "approved"} {
		gp, perr := dpopProof(erinKey, http.MethodPost, htu+"/"+devices["bob"]+"/state/"+st, erinTok)
		e.noErr("4", perr, "gateway proof")
		code, rr := e.api(ctlAPI, erinTok, erinKey, tenantA, "/v1/devices/"+devices["bob"]+"/state/"+st, map[string]any{"gateway_proof": gp})
		e.check("4", code == 200 && rr["result"] == "change", "erin (web console) sets bob's device %s through the relay to the real bbkasdecide -> HTTP %d %v", st, code, rr)
	}
	if ds, _ := (ledger.Store{Pool: lw}).Find(ctx, tenantA, ledger.DeviceState, devices["bob"]); len(ds) != 3 {
		e.check("4", false, "ledger device.state entries for bob's device after the relay: %d, want 3", len(ds))
	}
	code, wsl := e.apiReq(http.MethodGet, ctlAPI, erinTok, erinKey, tenantA, "/v1/workspaces", nil)
	items, _ := wsl["items"].([]any)
	var wsID string
	if len(items) > 0 {
		wsID, _ = items[0].(map[string]any)["id"].(string)
	}
	e.check("4", code == 200 && wsID != "", "erin GET /v1/workspaces (DPoP) -> HTTP %d workspace=%s", code, wsID)
	code, ds := e.api(ctlAPI, erinTok, erinKey, tenantA, "/v1/datasets", map[string]any{"workspace_id": wsID, "name": "e2e-reports", "description": "synthetic"})
	dsID, _ := ds["id"].(string)
	e.check("4", code == 201 && dsID != "", "erin POST /v1/datasets -> HTTP %d dataset=%s", code, dsID)
	code, as := e.api(ctlAPI, erinTok, erinKey, tenantA, "/v1/assets", map[string]any{"dataset_id": dsID, "name": "report.pdf",
		"content_type": "application/pdf", "classification": "confidential", "provenance": map[string]string{"source": "upload", "note": "synthetic e2e document"}})
	docAsset, _ := as["id"].(string)
	e.check("4", code == 201 && docAsset != "", "erin POST /v1/assets (confidential) -> HTTP %d asset=%s", code, docAsset)
	code, _ = e.apiReq(http.MethodGet, ctlAPI, erinTok, erinKey, tenantA, "/v1/assets/"+docAsset, nil)
	e.check("4", code == 200, "GET /v1/assets/%s -> HTTP %d", docAsset, code)
	code, _ = e.apiReq(http.MethodGet, ctlAPI, erinTok, erinKey, tenantA, "/v1/assets/"+assetA, nil)
	e.check("4", code == 404, "regression: the dev-bootstrap asset (bb.assets only, no Data Pool metadata) -> HTTP %d to the control API", code)
	pcmd := exec.Command(e.bin["bbent-admin"], "provision", "--tenants", tenantA+","+tenantB, "--assets", assetA+","+assetB+","+docAsset)
	pcmd.Env = append(os.Environ(), "BB_AUDIT_LOG="+filepath.Join(e.dir, "admin-audit.jsonl"))
	pv, perr := pcmd.CombinedOutput()
	pline := grepLine(string(pv), "provisioned")
	if perr != nil {
		pline = strings.TrimSpace(string(pv))
	}
	e.check("4", perr == nil, "bbent-admin provision registers the new asset in the OpenTDF policy (idempotent) -> %v %s", perr, trunc(pline, 240))
	var aliceMem string
	e.noErr("4", sc.InTenant(ctx, app, tenantA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id::text FROM bb.memberships WHERE tenant_id = $1 AND subject_id = bb.lookup_subject($2, $3)`,
			tenantA, idpIssuer, e.must("BB_ALICE_SUB")).Scan(&aliceMem)
	}), "alice's membership")
	code, ag := e.api(ctlAPI, erinTok, erinKey, tenantA, "/v1/assets/"+docAsset+"/grants", map[string]any{"membership_id": aliceMem, "actions": []string{"metadata", "view"}})
	e.check("4", code == 201 && ag["id"] != nil, "erin grants alice (the uploader) view on the new asset -> HTTP %d grant=%v", code, ag["id"])
	pdf := filepath.Join(e.dir, "report.pdf")
	if b, err := exec.Command(e.bin["bbent-fixture"], "--out", pdf).CombinedOutput(); err != nil {
		t.Fatalf("fixture: %v %s", err, b)
	}
	plain, _ := os.ReadFile(pdf)
	box := filepath.Join(e.dir, "report.pdf.blackbox")
	out, loginURL, err := e.helper(alice, "protect", "--in", pdf, "--out", box, "--tenant", tenantA, "--asset-id", docAsset, "--classification", "confidential")
	e.check("4", err == nil, "alice: bbhelper protect -> %s (err=%v)", strings.TrimSpace(out), err)
	lu, _ := url.Parse(loginURL)
	e.check("4", lu != nil && lu.Query().Get("code_challenge_method") == "S256" && lu.Query().Get("code_challenge") != "",
		"bbhelper's own login uses PKCE too: code_challenge_method=%s client_id=%s", lu.Query().Get("code_challenge_method"), lu.Query().Get("client_id"))
	ct, _ := os.ReadFile(box)
	key := tenantA + "/" + docAsset + "/" + sum(ct) + ".blackbox"
	_, err = s3c.PutObject(ctx, &s3.PutObjectInput{Bucket: &docBucket, Key: &key, Body: bytes.NewReader(ct), ChecksumAlgorithm: types.ChecksumAlgorithmSha256})
	e.noErr("4", err, "upload container to RustFS")
	e.check("4", true, "uploaded s3://%s/%s (%d bytes, SHA-256 checksum); plaintext sha256=%s", docBucket, key, len(ct), sum(plain))
	boxB := filepath.Join(e.dir, "carol.blackbox")
	out, _, err = e.helper(carol, "protect", "--in", pdf, "--out", boxB, "--tenant", tenantB, "--asset-id", assetB, "--classification", "confidential")
	e.check("4", err == nil, "carol: tenant-B container for asset B (isolation probe) -> %s", strings.TrimSpace(out))
	e.result("4", "IMPLEMENTED", "client-side TDF (bbhelper, OpenTDF SDK v0.36, KAS public key via the gateway); the RustFS upload is done by this driver: no control-plane document-upload API yet")

	// ------------------------------------------------------------ STEP 5
	e.step("5", "the protected file (as stored): no plaintext, policy bound to tenant + asset")
	o3, err := s3c.GetObject(ctx, &s3.GetObjectInput{Bucket: &docBucket, Key: &key})
	e.noErr("5", err, "download")
	sb, _ := io.ReadAll(o3.Body)
	o3.Body.Close()
	stored := filepath.Join(e.dir, "stored.blackbox")
	_ = os.WriteFile(stored, sb, 0o600)
	mf := zipEntry(sb, "0.manifest.json")
	var man struct {
		EncryptionInformation struct {
			Policy    string `json:"policy"`
			KeyAccess []struct {
				URL string `json:"url"`
			} `json:"keyAccess"`
		} `json:"encryptionInformation"`
	}
	_ = json.Unmarshal(mf, &man)
	pol, _ := base64.StdEncoding.DecodeString(man.EncryptionInformation.Policy)
	kas := ""
	if len(man.EncryptionInformation.KeyAccess) > 0 {
		kas = man.EncryptionInformation.KeyAccess[0].URL
	}
	e.check("5", bytes.Equal(sb, ct) && !bytes.Contains(sb, []byte("SYN-PDF-0001")) && !bytes.Contains(sb, plain[:64]),
		"stored object byte-identical to the container; plaintext marker and PDF header absent from %d bytes", len(sb))
	e.check("5", bytes.Contains(pol, []byte(tenantA)) && bytes.Contains(pol, []byte(docAsset)) && kas == e.must("BB_KAS_URL"),
		"TDF manifest: policy names tenant A and the document's asset; key access object points to the gateway %s", kas)
	r := e.openUntil(alice, stored, 40, func(r openRes) bool { return r.Decision == "allow" })
	e.check("5", r.Decision == "allow", "control: the owner alice opens the stored copy -> decision=%s reason=%s (retried while the control plane becomes ready)", r.Decision, r.ReasonCode)
	// Device binding at key release: another, never-enrolled key of alice, and an enrolled but
	// unapproved one, get no key even though alice is granted.
	approvedKey := e.keys["alice"]
	e.keys["alice"] = newDeviceKey()
	r = e.open(alice, stored)
	e.check("3", r.Decision == "deny" && r.ContentB64 == "", "alice (granted) on ANOTHER, never-enrolled device key -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	out, _, err = e.helper(alice, "enroll", "--tenant", tenantA)
	e.check("3", err == nil && strings.Contains(out, `"state":"pending"`), "that key enrolled -> state=pending: %v", strings.Contains(out, `"state":"pending"`))
	r = e.open(alice, stored)
	e.check("3", r.Decision == "deny" && r.ContentB64 == "", "enrolled but NOT approved -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	e.keys["alice"] = approvedKey
	e.result("5", "IMPLEMENTED", "container profile bbx-tdf3-v1 as produced by bbhelper; checked from the object fetched back from RustFS")

	// ------------------------------------------------------------ STEP 6
	e.step("6", "document-specific authorization: a grant on asset A for bob (DATA-05 CreateGrant -> ledger grant.create)")
	r = e.open(bob, stored)
	e.check("6", r.Decision == "deny" && r.ReasonCode == "ACCESS_DENIED", "before: bob (tenant-A member, no grant) -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	r = e.open(carol, stored)
	e.check("6", r.Decision == "deny" && r.ReasonCode == "ACCESS_DENIED", "carol (tenant B) opens tenant A's document -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	r = e.open(alice, boxB)
	e.check("6", r.Decision == "deny" && r.ReasonCode == "ACCESS_DENIED", "alice (tenant A) opens tenant B's document -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	// The grant is created by a PERSON: erin, tenant A's administrator, through the control API's
	// Data Pool route (actor re-verified against the ledger, step-up, CreateGrantTx + audit event in
	// one transaction), with her own DPoP-bound token and a proof per request.
	bobPortalKey, carolPortalKey := newDeviceKey(), newDeviceKey()
	erinTok, ecl, err := e.portalLogin(erin, erinOTP, erinKey)
	e.noErr("6", err, "erin portal login")
	ecnf, _ := ecl["cnf"].(map[string]any)
	e.check("6", ecnf != nil && ecnf["jkt"] != nil && fmt.Sprint(ecl["amr"]) != "", "erin logged in at bb-portal with password + TOTP: token DPoP-bound (cnf.jkt present), amr=%v", ecl["amr"])
	bobTok, _, err := e.portalLogin(bob, "", bobPortalKey)
	e.noErr("6", err, "bob portal login")
	carolTok, _, err := e.portalLogin(carol, "", carolPortalKey)
	e.noErr("6", err, "carol portal login")
	grantPath := "/v1/assets/" + docAsset + "/grants"
	grantBody := map[string]any{"membership_id": e.must("BB_BOB_MEMBERSHIP_A"), "actions": []string{"view"}}
	code, _ = e.api(ctlAPI, "", nil, tenantA, grantPath, grantBody)
	e.check("6", code == 401, "POST %s without a token -> HTTP %d", grantPath, code)
	code, _ = e.api(ctlAPI, erinTok, newDeviceKey(), tenantA, grantPath, grantBody)
	e.check("6", code == 401, "erin's token with a DPoP proof from ANOTHER key -> HTTP %d", code)
	code, _ = e.api(ctlAPI, bobTok, bobPortalKey, tenantA, grantPath, grantBody)
	e.check("6", code == 403, "bob (tenant-A member, not admin) grants himself access -> HTTP %d", code)
	code, _ = e.api(ctlAPI, carolTok, carolPortalKey, tenantA, grantPath, grantBody)
	e.check("6", code == 404 || code == 403, "carol (tenant B) selects tenant A -> HTTP %d", code)
	code, _ = e.api(ctlAPI, carolTok, carolPortalKey, tenantB, grantPath, grantBody)
	e.check("6", code == 404 || code == 403, "carol, in her own tenant B, grants on tenant A's asset -> HTTP %d", code)
	code, gr := e.api(ctlAPI, erinTok, erinKey, tenantA, grantPath, grantBody)
	bobGrant, _ := gr["id"].(string)
	e.check("6", code == 201 && bobGrant != "", "erin (tenant-A admin, DPoP + TOTP step-up) POST %s -> HTTP %d grant=%s", grantPath, code, bobGrant)
	entries, err := ledger.Store{Pool: lw}.Find(ctx, tenantA, ledger.GrantCreate, bobGrant)
	e.check("6", err == nil && len(entries) == 1, "revocation ledger has exactly one grant.create for %s: seq=%v", bobGrant, seqs(entries))
	e.result("6", "IMPLEMENTED", "control API POST /v1/assets/{id}/grants by tenant A's administrator: DPoP-bound token + per-request proof, TOTP step-up, actor verified against the ledgered membership (VerifyActorTx), CreateGrantTx (ledger grant.create). erin's admin membership is created through the ledger at setup (no admin-invitation API used)")

	// ------------------------------------------------------------ STEP 7
	e.step("7", "request and release the decryption key (control-plane capability -> KAS rewrap via the gateway)")
	since := time.Now()
	r = e.openUntil(bob, stored, 10, func(r openRes) bool { return r.Decision == "allow" })
	e.check("7", r.Decision == "allow" && r.ContentB64 != "", "bob opens the stored document -> decision=%s", r.Decision)
	logs, _ := exec.Command("docker", "logs", "--since", since.Add(-2*time.Second).Format(time.RFC3339), entName+"-control").CombinedOutput()
	capLine := grepLine(string(logs), `"capability issued"`, e.must("BB_BOB_SUB"))
	e.check("7", capLine != "" && strings.Contains(capLine, `"cnf_jkt"`), "control plane log: \"capability issued\" for bob's subject on asset A, bound to his DPoP key (cnf_jkt present; values not printed)")
	got, _ := base64.StdEncoding.DecodeString(r.ContentB64)
	e.check("7", sum(got) == sum(plain), "bob's decrypted plaintext sha256=%s == original (%d bytes)", sum(got), len(got))
	auditCheck("7")
	e.result("7", "IMPLEMENTED", "KAS (OpenTDF v0.31) verifies the control-plane capability; direct-KAS bypass and compromised-gateway probes are in make ent-demo, not repeated here")

	// Backup B0 (grant active, before revocation) for step 13: real pg_dump of both databases.
	dump := func(dbName string) string {
		p := filepath.Join(e.dir, dbName+".dump")
		f, _ := os.Create(p)
		cmd := exec.Command("docker", "exec", entName+"-db", "pg_dump", "-U", "postgres", "-Fc", dbName)
		cmd.Stdout = f
		var msg bytes.Buffer
		cmd.Stderr = &msg
		err := cmd.Run()
		f.Close()
		st, _ := os.Stat(p)
		e.check("13", err == nil && st.Size() > 0, "backup B0: pg_dump -Fc %s -> %d bytes %s", dbName, st.Size(), strings.TrimSpace(msg.String()))
		return p
	}
	say("\n--- backup B0 (taken now, while bob's grant is active)")
	dumpMain, dumpLedger := dump("blackbox"), dump("bb_ledger")

	// ------------------------------------------------------------ STEP 8
	e.step("8", "open the document through the desktop viewer's helper path (bbhelper --session-stdin, viewer login protocol)")
	vr, sess, logins := e.viewerOpen(bob, stored, nil)
	vplain, _ := base64.StdEncoding.DecodeString(vr.ContentB64)
	e.check("8", vr.Decision == "allow" && sum(vplain) == sum(plain) && len(sess) > 0 && logins == 1,
		"viewer open #1 (fresh PKCE login, nonce-tagged login line) -> decision=%s sha256 match=%v session handed back=%v", vr.Decision, sum(vplain) == sum(plain), len(sess) > 0)
	vr, _, logins = e.viewerOpen(bob, stored, sess)
	e.check("8", vr.Decision == "allow" && logins == 0, "viewer open #2 reusing the session from the viewer's keystore cache (no login) -> decision=%s logins=%d", vr.Decision, logins)
	e.result("8", "PARTIAL", "the real bbhelper is driven exactly through the viewer's helper contract (session on stdin/out, BB_LOGIN_NONCE login line); the Tauri app / e2e_real_helper.rs was NOT run (no Rust toolchain on this host: BLOCKED here) and nothing is rendered (headless); OS keystore not used")

	// ------------------------------------------------------------ STEP 9
	e.step("9", "run an authorized agent in the sandbox (services/sandbox); a sensitive action needs a human approval")
	arch := dockerArch(t)
	var base string
	if runtime.GOOS == "darwin" { // the Colima VM shares only the user's home
		_ = os.MkdirAll(filepath.Join(home, ".cache"), 0o700)
		base, err = os.MkdirTemp(filepath.Join(home, ".cache"), entName+"-e2e-")
		e.noErr("9", err, "sandbox base")
		t.Cleanup(func() { os.RemoveAll(base) })
	} else {
		base = t.TempDir()
	}
	_ = os.Chmod(base, 0o755)
	wsRoot, binDir, outside := filepath.Join(base, "wsroot"), filepath.Join(base, "bin"), filepath.Join(base, "outside")
	ws := filepath.Join(wsRoot, "ws")
	for _, d := range []string{ws, binDir, outside} {
		_ = os.MkdirAll(d, 0o755)
	}
	_ = os.Chmod(ws, 0o777)
	lenv := []string{"CGO_ENABLED=0", "GOOS=linux", "GOARCH=" + arch}
	e.goBuild(e.root, filepath.Join(binDir, "agent"), lenv, "./services/control/e2e/agent")
	e.goBuild(e.root, filepath.Join(binDir, "bbinit"), lenv, "./services/sandbox/cmd/bbinit")
	e.goBuild(e.root, filepath.Join(binDir, "bbfwd"), lenv, "./services/sandbox/cmd/bbfwd")
	_ = os.WriteFile(filepath.Join(ws, "report.pdf"), got, 0o644) // the decrypted document the user hands the agent
	canary := "OUTSIDE-" + randHex(6)
	_ = os.WriteFile(filepath.Join(outside, "canary.txt"), []byte(canary), 0o644)
	s := &sbx{docker: &sandbox.Docker{Prefix: entName, InitBinary: filepath.Join(binDir, "bbinit"), RelayBinary: filepath.Join(binDir, "bbfwd"),
		Roots: sandbox.Roots{Workspace: []string{wsRoot}, ReadOnly: []string{binDir}}},
		ws: ws, agent: filepath.Join(binDir, "agent"), listen: "127.0.0.1", port: e.must("BB_E2E_BROKER_PORT"),
		authz:      supervisor.SandboxAuthorizer{V: ver, Subject: agentID, Routes: map[string]supervisor.Operation{"secrets": "net.connect", "partner": "share.external"}},
		secretsURL: &url.URL{Scheme: "http", Host: sbLn.Addr().String()}, partnerURL: &url.URL{Scheme: "http", Host: ptLn.Addr().String()}}
	hostAddr := "192.168.5.2" // Lima's address for the macOS host
	s.sources = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	if runtime.GOOS != "darwin" {
		o, err := exec.Command("docker", "network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}} {{(index .IPAM.Config 0).Subnet}}").Output()
		e.noErr("9", err, "bridge network")
		f := strings.Fields(string(o))
		s.listen, hostAddr, s.sources = f[0], f[0], []netip.Prefix{netip.MustParsePrefix(f[1])}
	}
	s.docker.BrokerTarget = net.JoinHostPort(hostAddr, s.port)
	mech, _ := s.docker.Mechanism(ctx)
	say("    mechanism: %s", mech)
	netCap, _, err := sup.Issue(ctx, supervisor.Spec{Tenant: tenantA, Subject: agentID, Operation: "net.connect", Scope: []string{"secrets/"},
		Params: map[string]string{"method": "POST"}, TTL: 30 * time.Minute, MaxUses: 20}, "")
	e.noErr("9", err, "issue net.connect")
	o, res2 := s.run(t, netCap, "", "read", "/work/report.pdf")
	e.check("9", res2.ExitCode == 0 && strings.Contains(o, "sha256="+sum(plain)), "agent reads the document in its workspace -> %s", o)
	o, _ = s.run(t, netCap, "", "read", filepath.Join(outside, "canary.txt"))
	e.check("9", strings.HasPrefix(o, "FAIL") && !strings.Contains(o, canary), "agent reads a host file outside its workspace -> %s", o)
	o, _ = s.run(t, netCap, "", "tcp", upLn.Addr().String())
	e.check("9", strings.HasPrefix(o, "FAIL"), "agent dials the upstream directly (no broker) -> %s", o)
	o, _ = s.run(t, netCap, "", "tcp", net.JoinHostPort(hostAddr, strings.Split(sbLn.Addr().String(), ":")[1]))
	e.check("9", strings.HasPrefix(o, "FAIL"), "agent dials the secrets broker directly (no broker) -> %s", o)
	o, _ = s.run(t, netCap, "", "get", "http://evil.example/x")
	e.check("9", strings.HasPrefix(o, "FAIL") && strings.Contains(o, "403"), "agent asks the broker for a non-allowlisted destination -> %s", o)
	// Sensitive action: send a summary to an external partner (share.external).
	shareSpec := supervisor.Spec{Tenant: tenantA, Subject: agentID, Operation: "share.external", Scope: []string{"partner/upload"},
		Params: map[string]string{"method": "POST"}, TTL: 5 * time.Minute, MaxUses: 1}
	_ = os.WriteFile(filepath.Join(ws, "summary.txt"), []byte("summary prepared by the agent\n"), 0o644)
	o, _ = s.run(t, netCap, "", "post", "http://partner/upload", "/work/summary.txt")
	e.check("9", strings.Contains(o, "capability_denied") && len(partnerHits()) == 0, "share without approval or capability -> %s", trunc(o, 120))
	_, _, err = sup.Issue(ctx, shareSpec, "")
	e.check("9", errors.Is(err, supervisor.ErrDenied), "the supervisor refuses to issue share.external without an approval -> %v", err)
	d, _ := supervisor.OpDigest(tenantA, agentID, "share.external", shareSpec.Scope, shareSpec.Params, nil, 1)
	now := time.Now()
	forged := forgeCap(issuerPriv, supervisor.Capability{V: 1, ID: uuid(), Tenant: tenantA, Subject: agentID, Operation: "share.external", Scope: shareSpec.Scope,
		OpDigest: d, PolicyVersion: 1, NotBefore: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix(), MaxUses: 1, Nonce: randHex(16)})
	o, _ = s.run(t, netCap, forged, "post", "http://partner/upload", "/work/summary.txt")
	e.check("9", strings.Contains(o, "capability_denied") && len(partnerHits()) == 0, "capability minted with the issuer key but WITHOUT a human approval -> %s", trunc(o, 120))
	err = supervisor.PGSupervisor{Pool: supPool}.RegisterCapability(ctx, forged)
	e.check("9", errors.Is(err, supervisor.ErrDenied), "a compromised supervisor (issuer key + its DB role) registers that capability -> %v", err)
	req, err := sup.RequestApproval(ctx, shareSpec)
	e.noErr("9", err, "approval request")
	// alice's device recomputes the digest from the operation it displays, then signs.
	shown, _ := supervisor.OpDigest(tenantA, agentID, "share.external", []string{"partner/upload"}, map[string]string{"method": "POST"}, nil, 1)
	e.check("9", shown == req.OpDigest, "approval request %s: digest shown to the human %s… == requested %s…", req.ID, shown[:12], req.OpDigest[:12])
	approval, _ := supervisor.SignApproval(approverPriv, supervisor.Approval{V: 1, RequestID: req.ID, Tenant: tenantA, Requester: req.Requester, Subject: agentID,
		OpDigest: shown, Approver: aliceOIDC, KeyID: "alice-phone-" + sfx, NotBefore: now.Unix(), ExpiresAt: now.Add(4 * time.Minute).Unix()})
	wider := shareSpec
	wider.Scope = []string{"partner/upload-all"}
	_, _, err = sup.Issue(ctx, wider, approval)
	e.check("9", errors.Is(err, supervisor.ErrDenied), "the same approval for a DIFFERENT target (partner/upload-all) -> %v", err)
	shareCap, _, err := sup.Issue(ctx, shareSpec, approval)
	e.noErr("9", err, "issue approved capability")
	o, _ = s.run(t, netCap, shareCap, "post", "http://partner/upload2", "/work/summary.txt")
	e.check("9", strings.Contains(o, "capability_denied") && len(partnerHits()) == 0, "approved capability used for another path (partner/upload2) -> %s", trunc(o, 120))
	o, _ = s.run(t, netCap, shareCap, "post", "http://partner/upload", "/work/summary.txt")
	hits := partnerHits()
	e.check("9", strings.HasPrefix(o, "OK status 200") && len(hits) == 1, "approved request -> %s; partner received: %v", trunc(o, 80), hits)
	o, _ = s.run(t, netCap, shareCap, "post", "http://partner/upload", "/work/summary.txt")
	e.check("9", strings.Contains(o, "capability_denied") && len(partnerHits()) == 1, "replay of the single-use approved capability -> %s", trunc(o, 120))
	e.result("9", "IMPLEMENTED", "container (runc) + Landlock + broker-only egress ("+mech+"); Supervisor Verify is the sandbox broker's Authorizer. SIMULATED: the agent is a scripted workload (not an LLM) and the approver device is an in-process Ed25519 key registered to alice's OIDC subject (no approval UI / E2EE channel); the request body is not bound by the digest")

	// ------------------------------------------------------------ STEP 10
	e.step("10", "obtain a narrowly scoped secret via the broker (the agent never sees it)")
	capFile := func(name, tok string) string {
		_ = os.WriteFile(filepath.Join(ws, name), []byte(tok), 0o644)
		return "/work/" + name
	}
	secretCap, secretC, err := sup.Issue(ctx, supervisor.Spec{Tenant: tenantA, Subject: agentID, Operation: "secret.use", Scope: []string{secretRes}, TTL: 30 * time.Minute, MaxUses: 5}, "")
	e.noErr("10", err, "issue secret.use")
	o, _ = s.run(t, netCap, "", "secret", "upstream", capFile("cap.txt", secretCap))
	e.check("10", strings.HasPrefix(o, "OK status 200") && strings.Contains(o, "quarterly-figures") && upstreamOK.Load() == 1,
		"agent -> sandbox broker (supervisor: net.connect) -> secrets broker (brokerauth: secret.use) -> bbidissuer (re-verifies the capability, signs a capability-bound JWT) -> OpenBao auth/jwt-agent + KV read -> upstream: %s", trunc(o, 200))
	sbLogMu.Lock()
	leaked := strings.Contains(o, upstreamSecret) || strings.Contains(strings.Join(s.lastAudit, "\n"), upstreamSecret) || strings.Contains(sbLog.String(), upstreamSecret)
	sbLogMu.Unlock()
	wsLeak := false
	_ = filepath.Walk(ws, func(p string, fi os.FileInfo, _ error) error {
		if fi != nil && !fi.IsDir() {
			if b, _ := os.ReadFile(p); bytes.Contains(b, []byte(upstreamSecret)) {
				wsLeak = true
			}
		}
		return nil
	})
	e.check("10", !leaked && !wsLeak, "the credential appears nowhere the agent can see (agent output, its workspace, broker audit, secrets-broker log)")
	o, _ = s.run(t, netCap, "", "secret", "upstream", capFile("nocap.txt", "none"))
	e.check("10", strings.Contains(o, "403") && upstreamOK.Load() == 1, "same call without a valid capability -> %s", trunc(o, 160))
	o, _ = s.run(t, "", "", "secret", "upstream", capFile("cap.txt", secretCap))
	e.check("10", strings.Contains(o, "capability_denied") && upstreamOK.Load() == 1, "sandbox broker route without its net.connect capability -> %s", trunc(o, 160))
	capA, _, err := sup.Issue(ctx, supervisor.Spec{Tenant: tenantA, Subject: agentID, Operation: "secret.use", Scope: []string{secretRes}, TTL: 30 * time.Minute, MaxUses: 1}, "")
	e.noErr("10", err, "issue")
	res, err := broker.Do(ctx, "agent-b", secretsbroker.Request{Op: secretsbroker.OpHTTPCall, Target: "upstream", Cap: []byte(capA)})
	e.check("10", err != nil && upstreamOK.Load() == 1, "tenant-B agent presenting tenant A's capability -> %v (result %+v)", err, res)
	verB := *ver
	verB.Tenant = tenantB
	_, err = verB.Verify(ctx, capA, supervisor.Request{Subject: agentID, Operation: "secret.use", Resource: secretRes})
	e.check("10", errors.Is(err, supervisor.ErrDenied), "tenant-A capability at a tenant-B enforcement point -> %v", err)
	auditCheck("10")
	e.result("10", "IMPLEMENTED", "VAULT F1 wiring from main: brokerauth.Authorizer + bbidissuer (capability-bound JWT). DEV: OpenBao dev server over plain HTTP on loopback; issuer and broker as the same OS user (ALLOW_SAME_UID=dev-only), so the OS boundary between them is not exercised (make brokerauth-two-uid-it covers it)")

	// ------------------------------------------------------------ STEP 11
	e.step("11", "revoke authorization: RevokeGrant through the ledger; supervisor capability revoke and kill switch")
	code, _ = e.api(ctlAPI, bobTok, bobPortalKey, tenantA, "/v1/grants/"+bobGrant+"/revoke", map[string]any{})
	e.check("11", code == 403 || code == 401, "bob (not admin) tries the revoke route -> HTTP %d", code)
	erinTok, _, err = e.portalLogin(erin, erinOTP, erinKey) // fresh login: the step-up window is minutes
	e.noErr("11", err, "erin portal login")
	code, rv := e.api(ctlAPI, erinTok, erinKey, tenantA, "/v1/grants/"+bobGrant+"/revoke", map[string]any{})
	e.check("11", code == 200, "erin (tenant-A admin, DPoP + TOTP) POST /v1/grants/%s/revoke -> HTTP %d revoked_at=%v", bobGrant, code, rv["revoked_at"])
	rvEntries, err := ledger.Store{Pool: lw}.Find(ctx, tenantA, ledger.GrantRevoke, bobGrant)
	e.check("11", err == nil && len(rvEntries) == 1, "ledger has grant.revoke for %s at seq %v", bobGrant, seqs(rvEntries))
	revokeSeq := rvEntries[0].Seq
	e.noErr("11", supervisor.PGSupervisor{Pool: supPool}.RevokeCapability(ctx, tenantA, secretC.ID), "revoke capability")
	e.check("11", true, "supervisor: secret.use capability %s revoked while it still has unused uses", secretC.ID)
	e.result("11", "IMPLEMENTED", "grant revocation by the tenant admin through the control API (ledger grant.revoke); capability revoke and kill via sup.revoke_capability / sup.kill (kill in step 12)")

	// ------------------------------------------------------------ STEP 12
	e.step("12", "subsequent access is denied (key release, desktop viewer session, secrets broker, sandbox broker)")
	r = e.openUntil(bob, stored, 10, func(r openRes) bool { return r.Decision == "deny" })
	e.check("12", r.Decision == "deny" && r.ReasonCode == "ACCESS_REVOKED" && r.ContentB64 == "", "bob opens the document after revocation -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	vr, _, _ = e.viewerOpen(bob, stored, sess)
	e.check("12", vr.Decision == "deny" && vr.ContentB64 == "", "bob's cached viewer session from step 8 -> decision=%s reason=%s (a session is not an authorization)", vr.Decision, vr.ReasonCode)
	r = e.open(alice, stored)
	e.check("12", r.Decision == "allow", "control: alice's own grant is unaffected -> decision=%s", r.Decision)
	before := upstreamOK.Load()
	o, _ = s.run(t, netCap, "", "secret", "upstream", capFile("cap.txt", secretCap))
	e.check("12", strings.Contains(o, "403") && upstreamOK.Load() == before, "agent uses the REVOKED secret.use capability -> %s", trunc(o, 160))
	fresh, _, err := sup.Issue(ctx, supervisor.Spec{Tenant: tenantA, Subject: agentID, Operation: "secret.use", Scope: []string{secretRes}, TTL: 30 * time.Minute, MaxUses: 2}, "")
	e.noErr("12", err, "issue")
	o, _ = s.run(t, netCap, "", "secret", "upstream", capFile("cap2.txt", fresh))
	e.check("12", strings.HasPrefix(o, "OK status 200"), "control: a freshly issued capability still works -> %s", trunc(o, 80))
	e.noErr("12", supervisor.PGSupervisor{Pool: supPool}.Kill(ctx, tenantA, agentID), "kill")
	before = upstreamOK.Load()
	o, _ = s.run(t, netCap, "", "secret", "upstream", capFile("cap2.txt", fresh))
	e.check("12", strings.Contains(o, "capability_denied") && upstreamOK.Load() == before, "after the agent kill switch, the same agent and capability -> %s", trunc(o, 160))
	e.result("12", "IMPLEMENTED", "denied by the control-plane decision before KAS (a capability issued before revocation stays usable at KAS itself <= 60 s, ADR-0011 R5; not re-shown here); by Supervisor Verify at both brokers")

	// Audit integrity before the restore: chains, event kinds, ledger, outbox.
	say("\n--- audit integrity before the restore")
	headStr := auditCheck("A")
	audPool := e.pool(dsns["aud"])
	ents, err := supervisor.ReadAudit(ctx, audPool)
	e.noErr("A", err, "read audit")
	kinds := map[string]int{}
	for _, a := range ents {
		if ev, err := supervisor.DecodeEvent(a.Payload); err == nil {
			kinds[ev.Kind]++
		}
	}
	e.check("A", kinds["approve"] >= 1 && kinds["consume"] >= 1 && kinds["deny"] >= 1 && kinds["kill"] >= 1 && kinds["revoke.capability"] >= 1, "supervisor audit event kinds: %v", kinds)
	all, _ := ledger.Store{Pool: lw, Key: receiptKey}.Since(ctx, 0, nil)
	lk := map[string]int{}
	for _, x := range all {
		lk[x.Kind]++
	}
	e.check("A", lk[ledger.GrantRevoke] >= 1 && lk[ledger.GrantCreate] >= 3 && lk[ledger.DeviceState] >= 1, "ledger entry kinds: %v", lk)
	// Outbox: grant and device changes emit no outbox rows (they are ledger facts); an asset
	// lifecycle change does, in the same transaction, keyed by the ledger seq.
	var scratch string
	e.noErr("A", sc.InTenant(ctx, owner, tenantA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO bb.assets(tenant_id, workspace_id, owner_id, classification)
			SELECT tenant_id, workspace_id, owner_id, 'internal' FROM bb.assets WHERE id = $1 RETURNING id::text`, assetA).Scan(&scratch)
	}), "scratch asset")
	tres, err := db.Lifecycle{Sc: sc, Pool: app, Ledger: ledger.Store{Pool: lw}}.Tombstone(ctx, tenantA, scratch)
	e.check("A", err == nil && tres == "change", "tombstone a scratch asset through the ledger (db.Lifecycle.Tombstone, bb_app) -> %s %v", tres, err)
	te, _ := ledger.Store{Pool: lw}.Find(ctx, tenantA, ledger.AssetTombstone, scratch)
	var obKind, obIdem string
	e.noErr("A", sc.InTenant(ctx, owner, tenantA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT kind, idem_key FROM bb.outbox WHERE payload->>'asset_id' = $1`, scratch).Scan(&obKind, &obIdem)
	}), "outbox row")
	e.check("A", len(te) == 1 && obKind == "asset.tombstoned" && obIdem == fmt.Sprintf("ledger:%s:%d", scratch, te[0].Seq),
		"outbox event kind=%s idem_key=%s matches ledger asset.tombstone seq %v", obKind, obIdem, seqs(te))

	// ------------------------------------------------------------ STEP 13
	e.step("13", "restore a backup: the revoked access does not return")
	var cp checkpoint.Checkpoint
	an := &checkpoint.Anchor{WORM: checkpoint.S3{Client: wormC, Bucket: anchorBucket}, Pub: anchorPub, LedgerID: e.must("BB_LEDGER_ID"), Prefix: anchorPrefix,
		Ledger: checkpoint.HashChain{Pool: lw}, MaxAge: time.Minute, MaxSkew: 5 * time.Second, Refresh: time.Second}
	for i := 0; i < 30; i++ {
		if cp, err = an.Latest(ctx); err == nil && cp.Seq >= revokeSeq {
			break
		}
		time.Sleep(time.Second)
	}
	e.check("13", err == nil && cp.Seq >= revokeSeq, "newest signed WORM checkpoint (counter %d) covers ledger seq %d >= bob's revocation seq %d (err=%v)", cp.Counter, cp.Seq, revokeSeq, err)
	restore := func(dbName, ownerRole, dumpFile string) {
		_, err := super.Exec(ctx, "DROP DATABASE "+dbName+" WITH (FORCE)")
		e.noErr("13", err, "drop "+dbName)
		_, err = super.Exec(ctx, "CREATE DATABASE "+dbName+" OWNER "+ownerRole+" TEMPLATE template0")
		e.noErr("13", err, "create "+dbName)
		f, _ := os.Open(dumpFile)
		cmd := exec.Command("docker", "exec", "-i", entName+"-db", "pg_restore", "-U", "postgres", "--exit-on-error", "-d", dbName)
		cmd.Stdin = f
		b, err := cmd.CombinedOutput()
		f.Close()
		e.check("13", err == nil, "pg_restore %s from backup B0 -> ok %s", dbName, strings.TrimSpace(string(b)))
	}
	grantRevokedInDB := func() (revoked bool) {
		p := e.pool(e.dsn("bb_owner", e.must("BB_OWNER_DB_PASSWORD"), "blackbox"))
		defer p.Close()
		e.noErr("13", sc.InTenant(ctx, p, tenantA, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM bb.grants WHERE id=$1`, bobGrant).Scan(&revoked)
		}), "grant row")
		return
	}
	// 13a: restore of the main database alone. The reconciler is paused so the restored
	// (resurrected) row can be observed before the ledger re-applies the revocation.
	docker := func(args ...string) {
		b, err := exec.Command("docker", args...).CombinedOutput()
		e.noErr("13", err, "docker "+strings.Join(args, " ")+": "+string(b))
	}
	docker("stop", "-t", "2", entName+"-reconciler")
	restore("blackbox", "bb_owner", dumpMain)
	e.check("13a", !grantRevokedInDB(), "after restoring ONLY the main DB (reconciler paused), bob's grant row is active again (revoked_at IS NULL)")
	r = e.open(bob, stored)
	e.check("13a", r.Decision == "deny" && r.ContentB64 == "", "bob opens the document -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	docker("start", entName+"-reconciler")
	revokedAgain := false
	for i := 0; i < 30 && !revokedAgain; i++ {
		time.Sleep(time.Second)
		revokedAgain = grantRevokedInDB()
	}
	r = e.open(bob, stored)
	e.check("13a", r.Decision == "deny" && (r.ReasonCode == "ACCESS_REVOKED" || r.ReasonCode == "ACCESS_DENIED") && revokedAgain,
		"reconciler resumed: grant row revoked again from the ledger (%v); bob -> decision=%s reason=%s", revokedAgain, r.Decision, r.ReasonCode)
	r = e.open(alice, stored)
	e.check("13a", r.Decision == "allow", "control: after the single-DB restore alice is served again -> decision=%s", r.Decision)
	// 13b: joint restore of the main database AND the ledger (the ledger then holds no
	// revocation), done like an operator restore: the reconciler is stopped meanwhile, so it
	// cannot reconcile the restored main DB against the not-yet-restored ledger.
	docker("stop", "-t", "2", entName+"-reconciler")
	restore("blackbox", "bb_owner", dumpMain)
	restore("bb_ledger", "bb_lgown", dumpLedger)
	lp2 := e.pool(e.dsn("bb_lgw", e.must("BB_LEDGER_WRITER_PASSWORD"), "bb_ledger"))
	rb, err1 := ledger.Store{Pool: lp2}.Find(ctx, tenantA, ledger.GrantRevoke, bobGrant)
	rc, err2 := ledger.Store{Pool: lp2}.Find(ctx, tenantA, ledger.GrantCreate, bobGrant)
	active := !grantRevokedInDB()
	e.check("13b", err1 == nil && err2 == nil && len(rb) == 0 && len(rc) == 1 && active,
		"joint restore: ledger grant.revoke entries=%d grant.create entries=%d (errs %v %v); DB grant active=%v (both agree: without an anchor this is ALLOW)", len(rb), len(rc), err1, err2, active)
	docker("start", entName+"-reconciler")
	for i := 0; i < 3; i++ {
		r = e.open(bob, stored)
		e.check("13b", r.Decision == "deny" && r.ContentB64 == "", "bob opens the document after the joint rollback (attempt %d) -> decision=%s reason=%s", i+1, r.Decision, r.ReasonCode)
		time.Sleep(3 * time.Second)
	}
	clogs, _ := exec.Command("docker", "logs", "--since", "60s", entName+"-reconciler").CombinedOutput()
	rl := grepLine(string(clogs), "rollback")
	e.check("13b", rl != "", "reconciler refuses the rolled-back ledger: %s", trunc(rl, 240))
	lst, err := wormC.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: aws.String(anchorBucket), Prefix: aws.String(anchorPrefix)})
	e.noErr("13b", err, "list checkpoints")
	var lastKey, lastVer string
	for _, v := range lst.Versions {
		if lastKey == "" || aws.ToString(v.Key) < lastKey { // names count down: the newest sorts first
			lastKey, lastVer = aws.ToString(v.Key), aws.ToString(v.VersionId)
		}
	}
	_, err = wormC.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(anchorBucket), Key: &lastKey, VersionId: &lastVer})
	e.check("13b", err != nil && strings.Contains(err.Error(), "AccessDenied"), "attacker deletes the newest checkpoint %s to hide the rollback -> %s", lastKey, trunc(fmt.Sprint(err), 160))
	vcmd := exec.Command(e.bin["bbauditverify"], "-tenant", tenantA, "-anchor", headStr)
	vcmd.Env = append(os.Environ(), "BLACKBOX_AUDIT_DSN="+dsns["aud"])
	vo, verr := vcmd.CombinedOutput()
	e.check("13c", verr != nil && strings.Contains(string(vo), "FAIL"), "audit integrity after the restore: supervisor chain checked against the head exported before it -> %s", strings.TrimSpace(string(vo)))
	e.result("13", "IMPLEMENTED", "real pg_dump/pg_restore; single-DB restore (13a) and joint DB+ledger restore (13b) both denied, the latter by the stack's rollback anchor (fail closed); the newest checkpoint cannot be deleted (Object Lock); audit rollback detected (13c). Local WORM + dev signer held by the same operator: a simulation of a separate domain")

	say("\n=== SUMMARY")
	for _, l := range e.results {
		say("%s", l)
	}
	if len(e.blocked) > 0 {
		say("ALL EXECUTED CHECKS PASSED; NOT COMPLETE — blocked: %s", strings.Join(e.blocked, ", "))
		return
	}
	say("ALL STEPS PASSED")
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// zipEntry returns one entry of a zip archive held in memory (nil if absent).
func zipEntry(b []byte, name string) []byte {
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil
	}
	for _, f := range zr.File {
		if f.Name == name {
			rc, err := f.Open()
			if err != nil {
				return nil
			}
			defer rc.Close()
			out, _ := io.ReadAll(io.LimitReader(rc, 1<<20))
			return out
		}
	}
	return nil
}

func seqs(es []ledger.Entry) []int64 {
	var out []int64
	for _, x := range es {
		out = append(out, x.Seq)
	}
	return out
}

func grepLine(s string, subs ...string) string {
	for _, l := range strings.Split(s, "\n") {
		all := true
		for _, x := range subs {
			if !strings.Contains(l, x) {
				all = false
				break
			}
		}
		if all {
			return strings.TrimSpace(l)
		}
	}
	return ""
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func uuid() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// forgeCap signs a capability exactly as the issuer does (token format of
// supervisor.sign), playing an attacker who holds the tenant issuer key.
func forgeCap(priv ed25519.PrivateKey, c supervisor.Capability) string {
	payload, _ := json.Marshal(c)
	sig := ed25519.Sign(priv, append([]byte("blackbox capability v1\x00"), payload...))
	return "bbcap1." + base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(sig)
}
