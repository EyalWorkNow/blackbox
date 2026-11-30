package sandbox

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fixture struct {
	base, wsRoot, roRoot, ws string
	roots                    Roots
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	f := fixture{base: t.TempDir()}
	// validateBinary refuses group/world-writable parents; t.TempDir follows the umask.
	if err := os.Chmod(f.base, 0o755); err != nil {
		t.Fatal(err)
	}
	f.wsRoot, f.roRoot = filepath.Join(f.base, "wsroot"), filepath.Join(f.base, "roroot")
	f.ws = filepath.Join(f.wsRoot, "ws")
	for _, d := range []string{f.wsRoot, f.roRoot, f.ws} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f.roots = Roots{Workspace: []string{f.wsRoot}, ReadOnly: []string{f.roRoot}}
	return f
}

func (f fixture) policy() Policy { return Policy{Workspace: f.ws, Limits: DefaultLimits()} }

func mustRefuse(t *testing.T, what string, p Policy, r Roots) {
	t.Helper()
	if _, err := p.Validate(r); err == nil {
		t.Errorf("%s accepted", what)
	} else {
		t.Logf("%s refused: %v", what, err)
	}
}

func TestPolicyAcceptsAllowlisted(t *testing.T) {
	f := newFixture(t)
	if err := os.WriteFile(filepath.Join(f.roRoot, "tool"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := f.policy()
	p.ReadOnly = []Mount{{Host: filepath.Join(f.roRoot, "tool"), Container: "/opt/tool"}}
	p.Env = map[string]string{"LANG": "C", "GOFLAGS": "-mod=mod"}
	if _, err := p.Validate(f.roots); err != nil {
		t.Fatalf("valid policy refused: %v", err)
	}
}

func TestPolicyRejectsSecretEnv(t *testing.T) {
	f := newFixture(t)
	for _, k := range []string{"GITHUB_TOKEN", "ANTHROPIC_API_KEY", "AWS_ACCESS_KEY_ID", "SSH_AUTH_SOCK", "DB_PASSWORD", "HTTPS_PROXY", "my_secret", "DATABASE_URL", "SIGNING_KEY", "SLACK_WEBHOOK"} {
		p := f.policy()
		p.Env = map[string]string{k: "x"}
		mustRefuse(t, "env name "+k, p, f.roots)
	}
	// Credential-shaped values are assembled at run time so that no credential-looking literal
	// sits in the source (secret scanners would rightly flag one).
	r := strings.Repeat
	for _, v := range []string{"ghp" + "_" + r("a1", 18), "sk-" + "ant-" + r("x", 20), "AK" + "IA" + r("Q", 16),
		"-----BEGIN " + "OPENSSH PRIVATE KEY-----", "ey" + "J" + r("a", 12) + "." + r("b", 8) + ".c"} {
		p := f.policy()
		p.Env = map[string]string{"HARMLESS_NAME": v}
		mustRefuse(t, "env value "+v[:6]+"…", p, f.roots)
	}
	p := f.policy()
	p.Env = map[string]string{"HOME": "/"}
	mustRefuse(t, "launcher-owned HOME", p, f.roots)
}

func TestPolicyRejectsSymlinkComponents(t *testing.T) {
	f := newFixture(t)
	real := filepath.Join(f.base, "elsewhere")
	if err := os.MkdirAll(filepath.Join(real, "ws"), 0o700); err != nil {
		t.Fatal(err)
	}
	// A link planted inside the root (e.g. by an earlier session) must not redirect the mount.
	if err := os.Symlink(real, filepath.Join(f.wsRoot, "link")); err != nil {
		t.Fatal(err)
	}
	p := f.policy()
	p.Workspace = filepath.Join(f.wsRoot, "link", "ws")
	mustRefuse(t, "workspace through a symlink component", p, f.roots)
	p = f.policy()
	p.Workspace = filepath.Join(f.wsRoot, "link")
	mustRefuse(t, "workspace that is a symlink", p, f.roots)
}

func TestPolicyRejectsHostIPCAndBadMounts(t *testing.T) {
	f := newFixture(t)
	sockDir := filepath.Join(f.roRoot, "tools", "nested")
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// sockaddr_un is limited to ~104 bytes; listen via a short relative path.
	old, _ := os.Getwd()
	if err := os.Chdir(sockDir); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", "s.sock")
	_ = os.Chdir(old)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	p := f.policy()
	p.ReadOnly = []Mount{{Host: filepath.Join(f.roRoot, "tools"), Container: "/opt/tools"}}
	mustRefuse(t, "directory containing a nested unix socket", p, f.roots)
	p.ReadOnly = []Mount{{Host: filepath.Join(sockDir, "s.sock"), Container: "/opt/s"}}
	mustRefuse(t, "unix socket", p, f.roots)

	inWs := filepath.Join(f.ws, "tool")
	if err := os.WriteFile(inWs, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	p = f.policy()
	p.ReadOnly = []Mount{{Host: inWs, Container: "/opt/tool"}}
	mustRefuse(t, "read-only mount inside the workspace", p, Roots{Workspace: f.roots.Workspace, ReadOnly: []string{f.wsRoot}})

	ok := filepath.Join(f.roRoot, "ok")
	if err := os.WriteFile(ok, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]string{"/proc": "/proc/x", "/work": WorkspaceDir, "broker dir": BrokerDir, "/": "/"} {
		p := f.policy()
		p.ReadOnly = []Mount{{Host: ok, Container: c}}
		mustRefuse(t, "target "+name, p, f.roots)
	}
}

func TestPolicyRequiresLimits(t *testing.T) {
	f := newFixture(t)
	p := f.policy()
	p.Limits.PIDs = 0
	mustRefuse(t, "unlimited pids", p, f.roots)
	p = f.policy()
	p.Limits.Timeout = 0
	mustRefuse(t, "no timeout", p, f.roots)
}

func TestReadWorkspaceFileRefusesEscapes(t *testing.T) {
	base := t.TempDir()
	ws, out := filepath.Join(base, "ws"), filepath.Join(base, "out")
	for _, d := range []string{ws, out} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(out, "canary"), []byte("CANARY"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "ok"), []byte("fine"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(filepath.Join(out, "canary"), filepath.Join(ws, "abs"))
	_ = os.Symlink("../out/canary", filepath.Join(ws, "rel"))
	if b, err := ReadWorkspaceFile(ws, "ok"); err != nil || string(b) != "fine" {
		t.Fatalf("normal read: %q %v", b, err)
	}
	for _, n := range []string{"abs", "rel", "../out/canary", "."} {
		if b, err := ReadWorkspaceFile(ws, n); err == nil {
			t.Errorf("%s escaped the workspace or is not a file: %q", n, b)
		}
	}
}

func TestAllowList(t *testing.T) {
	a := AllowList{"cap GET api/v1/*", "cap2 POST api/exact", "cap3 GET api/v2*"}
	for _, c := range []struct {
		cap, op, res string
		ok           bool
	}{
		{"cap", "GET", "api/v1/x", true},
		{"cap", "GET", "api/v1/x?a=1", true},
		{"cap", "POST", "api/v1/x", false},
		{"cap", "GET", "api/v2/x", false},
		{"cap", "GET", "api/v1x", false},
		{"cap2", "POST", "api/exact", true},
		{"cap2", "POST", "api/exact/more", false},
		{"cap3", "GET", "api/v2-admin", false}, // "*" without a segment boundary never matches
		{"other", "GET", "api/v1/x", false},
	} {
		if err := a.Verify(c.cap, c.op, c.res); (err == nil) != c.ok {
			t.Errorf("Verify(%s %s %s) = %v, want ok=%t", c.cap, c.op, c.res, err, c.ok)
		}
	}
}

type upstream struct {
	sec  *Secret
	seen chan string // resources (path?query) the upstream received
}

func startBroker(t *testing.T, auth Authorizer) (*Broker, string, string, *upstream) {
	t.Helper()
	dummy, err := NewDummySecret()
	if err != nil {
		t.Fatal(err)
	}
	sec := NewSecret(dummy.Reveal() + "/a/b") // contains "/" so JSON "\/" escaping applies
	u := &upstream{sec: sec, seen: make(chan string, 64)}
	bearer := "Bearer " + sec.Reveal()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case u.seen <- r.URL.RequestURI():
		default:
		}
		s := sec.Reveal()
		switch r.URL.Path {
		case "/v1/reflect":
			io.WriteString(w, r.Header.Get("Authorization"))
		case "/v1/b64-bearer":
			io.WriteString(w, base64.StdEncoding.EncodeToString([]byte(bearer)))
		case "/v1/b64-blob1": // the secret inside a larger base64 blob at byte offset 7 (mod 3 = 1)
			io.WriteString(w, base64.RawURLEncoding.EncodeToString([]byte(`{"xy":"`+s+`"}`)))
		case "/v1/b64-blob2": // offset 8 (mod 3 = 2)
			io.WriteString(w, base64.StdEncoding.EncodeToString([]byte(`{"xyz":"`+s+`"}`)))
		case "/v1/json-slash":
			io.WriteString(w, `{"t":"`+strings.ReplaceAll(s, "/", `\/`)+`"}`)
		case "/v1/hex-upper":
			io.WriteString(w, strings.ToUpper(hex.EncodeToString([]byte(s))))
		case "/v1/json-u":
			var sb strings.Builder
			for _, c := range s {
				sb.WriteString(`\u00` + hex.EncodeToString([]byte{byte(c)}))
			}
			io.WriteString(w, `{"t":"`+sb.String()+`"}`)
		case "/v1/html":
			var sb strings.Builder
			for _, c := range s {
				fmt.Fprintf(&sb, "&#x%x;", c)
			}
			io.WriteString(w, sb.String())
		case "/v1/gzip":
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			// Large enough to be really compressed (a tiny payload is stored verbatim).
			io.WriteString(gz, strings.Repeat(s, 50))
			gz.Close()
		default:
			if r.Header.Get("Authorization") == bearer {
				io.WriteString(w, "authorized")
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(up.Close)
	base, _ := url.Parse(up.URL)
	b := NewBroker(auth, Route{Name: "up", Base: base, Secret: sec, Capability: "c"})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := NewSessionToken()
	if err := b.Serve(ln, tok); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return b, ln.Addr().String(), tok, u
}

// send writes a raw proxy-style request, optionally preceded by a preamble.
func send(t *testing.T, addr, preamble, method, target, body string) (int, string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	u, _ := url.Parse(target)
	req := preamble + method + " " + target + " HTTP/1.1\r\nHost: " + u.Host + "\r\nConnection: close\r\n"
	if body != "" {
		req += "Content-Length: " + strconv.Itoa(len(body)) + "\r\n"
	}
	io.WriteString(c, req+"\r\n"+body)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestBrokerSessionPreamble(t *testing.T) {
	_, addr, tok, _ := startBroker(t, AllowList{"c GET up/*"})
	if code, body := send(t, addr, SessionPreamble(tok), "GET", "http://up/v1/x", ""); code != 200 || body != "authorized" {
		t.Fatalf("valid session: %d %q", code, body)
	}
	for name, pre := range map[string]string{"none": "", "wrong": SessionPreamble(strings.Repeat("0", len(tok))), "garbage": "BB-SESSION\n"} {
		if code, _ := send(t, addr, pre, "GET", "http://up/v1/x", ""); code != 0 {
			t.Errorf("%s preamble: got HTTP %d, want connection closed", name, code)
		}
	}
}

func TestBrokerServeGuards(t *testing.T) {
	b := NewBroker(AllowList{})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	if err := b.Serve(ln, ""); err == nil {
		t.Error("Serve with an empty token accepted (would admit any client)")
	}
	if err := b.Serve(ln, "t"); err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := b.Serve(ln, "t"); err == nil {
		t.Error("second Serve accepted (would replace the running server)")
	}
}

// A client that connects and never sends the preamble must not delay other clients.
func TestBrokerStalledHandshakeDoesNotBlock(t *testing.T) {
	_, addr, tok, _ := startBroker(t, AllowList{"c GET up/*"})
	var stalled []net.Conn
	for i := 0; i < 5; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		stalled = append(stalled, c)
	}
	defer func() {
		for _, c := range stalled {
			c.Close()
		}
	}()
	start := time.Now()
	if code, _ := send(t, addr, SessionPreamble(tok), "GET", "http://up/v1/x", ""); code != 200 {
		t.Fatalf("valid request failed: %d", code)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("valid request waited %v behind stalled handshakes", d)
	}
}

func TestBrokerAuthorizerQueryAndReflection(t *testing.T) {
	_, addr, tok, up := startBroker(t, AllowList{"c GET up/v1/*", "c POST up/v1/*"})
	pre := SessionPreamble(tok)
	if code, _ := send(t, addr, pre, "GET", "http://up/v2/x", ""); code != http.StatusForbidden {
		t.Errorf("capability outside grant: %d", code)
	}
	if code, _ := send(t, addr, pre, "GET", "http://elsewhere/v1/x", ""); code != http.StatusForbidden {
		t.Errorf("unlisted host: %d", code)
	}
	for _, p := range []string{"reflect", "b64-bearer", "b64-blob1", "b64-blob2", "hex-upper", "json-u", "json-slash", "html"} {
		code, body := send(t, addr, pre, "GET", "http://up/v1/"+p, "")
		if code != http.StatusBadGateway || strings.Contains(body, up.sec.Reveal()) {
			t.Errorf("reflection via %s not blocked: %d %q", p, code, body)
		}
	}
	if code, _ := send(t, addr, pre, "GET", "http://up/v1/gzip", ""); code != http.StatusBadGateway {
		t.Errorf("compressed response passed through: %d", code)
	}
	for _, p := range []string{`http://up/v1/a\b`, "http://up/v1/a%5Cb", "http://up/v1/a%3Fadmin=1", "http://up/v1/a%23frag"} {
		if code, _ := send(t, addr, pre, "GET", p, ""); code != http.StatusBadRequest {
			t.Errorf("backslash path %s: %d", p, code)
		}
	}
	if code, _ := send(t, addr, pre, "POST", "http://up/v1/x", strings.Repeat("a", 1<<20+1)); code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body: %d", code)
	}
	// The resource the Authorizer sees includes the canonical query, and that is what is sent.
	q := AllowList{"c GET up/v1/x?a=1"}
	_, addr2, tok2, up2 := startBroker(t, q)
	if code, _ := send(t, addr2, SessionPreamble(tok2), "GET", "http://up/v1/x?a=1", ""); code != 200 {
		t.Errorf("exact query grant: %d", code)
	}
	select {
	case got := <-up2.seen:
		if got != "/v1/x?a=1" {
			t.Errorf("upstream saw %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Error("upstream never received the granted request")
	}
	if code, _ := send(t, addr2, SessionPreamble(tok2), "GET", "http://up/v1/x?a=1&admin=1", ""); code != http.StatusForbidden {
		t.Errorf("extra query parameter not covered by the grant: %d", code)
	}
}

func TestSecretNeedlesComputedOnce(t *testing.T) {
	s, _ := NewDummySecret()
	a, b := s.Encodings(), s.Encodings()
	if len(a) == 0 || &a[0] != &b[0] {
		t.Fatal("needles are recomputed on every call")
	}
}

func countEvents(b *Broker, ev string) int {
	n := 0
	for _, l := range b.Audit() {
		if strings.Contains(l, `"event":"`+ev+`"`) {
			n++
		}
	}
	return n
}

// 100 silent connections (more than every pending slot) must not lock out a client that
// sends its preamble, and one source is limited to maxPendingPerSource pending handshakes.
func TestBrokerHandshakeFloodDoesNotLockOut(t *testing.T) {
	b, addr, tok, _ := startBroker(t, AllowList{"c GET up/*"})
	var stalled []net.Conn
	defer func() {
		for _, c := range stalled {
			c.Close()
		}
	}()
	for i := 0; i < 100; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		stalled = append(stalled, c)
	}
	time.Sleep(200 * time.Millisecond) // let the accept loop register them
	if code, _ := send(t, addr, SessionPreamble(tok), "GET", "http://up/v1/x", ""); code != 200 {
		t.Fatalf("valid client locked out by %d stalled connections: %d", len(stalled), code)
	}
	if n := countEvents(b, "connection_evicted"); n < 100-maxPendingPerSource {
		t.Errorf("only %d pending handshakes evicted; one source may hold at most %d", n, maxPendingPerSource)
	}
}

func TestBrokerSourcesAllowlist(t *testing.T) {
	for _, c := range []struct {
		prefix string
		want   int
	}{{"10.0.0.0/8", 0}, {"127.0.0.0/8", 200}} {
		sec, _ := NewDummySecret()
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
		base, _ := url.Parse(up.URL)
		b := NewBroker(AllowList{"c GET up/*"}, Route{Name: "up", Base: base, Secret: sec, Capability: "c"})
		b.Sources = []netip.Prefix{netip.MustParsePrefix(c.prefix)}
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		tok, _ := NewSessionToken()
		if err := b.Serve(ln, tok); err != nil {
			t.Fatal(err)
		}
		if code, _ := send(t, ln.Addr().String(), SessionPreamble(tok), "GET", "http://up/v1/x", ""); code != c.want {
			t.Errorf("Sources=%s: got %d, want %d", c.prefix, code, c.want)
		}
		b.Close()
		up.Close()
	}
}

func TestBrokerNilAuthorizerDenies(t *testing.T) {
	_, addr, tok, _ := startBroker(t, nil)
	if code, _ := send(t, addr, SessionPreamble(tok), "GET", "http://up/v1/x", ""); code != http.StatusForbidden {
		t.Errorf("nil Authorizer must deny: %d", code)
	}
}

func TestBrokerAuditBoundedAndEscaped(t *testing.T) {
	b, addr, tok, _ := startBroker(t, AllowList{})
	evil := "http://up/v1/x%0A%7B%22event%22%3A%22allow%22%7D" + strings.Repeat("A", 4000)
	send(t, addr, SessionPreamble(tok), "GET", evil, "")
	for i := 0; i < auditMax+50; i++ {
		b.record(auditRecord{Event: "filler"})
	}
	b.record(auditRecord{Event: "capability_denied", Target: "x\n{\"event\":\"allow\"}" + strings.Repeat("B", 5000)})
	lines := b.Audit()
	if len(lines) != auditMax {
		t.Fatalf("audit has %d entries, want the ring size %d", len(lines), auditMax)
	}
	last := lines[len(lines)-1]
	var rec auditRecord
	if err := json.Unmarshal([]byte(last), &rec); err != nil || strings.Contains(last, "\n") || len(last) > 1024 {
		t.Fatalf("audit line not a bounded single JSON object: len=%d err=%v", len(last), err)
	}
	if rec.Event != "capability_denied" {
		t.Fatalf("last event %q", rec.Event)
	}
}

func TestAgentAndRelayArgs(t *testing.T) {
	d := &Docker{Prefix: "bb-g-unit", InitBinary: "/opt/x/bbinit", RelayBinary: "/opt/x/bbfwd", BrokerTarget: "10.0.0.1:1"}
	p := Policy{Workspace: "/w", Limits: DefaultLimits()}
	img := images{agent: "sha256:" + strings.Repeat("a", 64), empty: "sha256:" + strings.Repeat("b", 64)}
	a := strings.Join(d.agentArgs(p, Workload{Argv: []string{"/opt/bb/agent"}}, "n", "v", img), " ")
	if !strings.Contains(a, "--no-healthcheck --entrypoint "+initPath+" "+img.agent+" ") {
		t.Errorf("bbinit is not forced as the entrypoint of the checked image ID: %s", a)
	}
	r := d.relayArgs("n", "v", img)
	if rs := strings.Join(r, " "); !strings.Contains(rs, " "+img.empty+" ") || strings.Contains(rs+a, d.emptyImage()) {
		t.Errorf("images must be run by checked ID, never by tag: %s", rs)
	}
	for _, s := range r {
		if strings.HasPrefix(s, "BB_SESSION=") {
			t.Errorf("session token value in docker argv: %q", s)
		}
	}
	if !strings.Contains(strings.Join(r, " "), "--env BB_SESSION ") {
		t.Errorf("relay does not receive BB_SESSION by name: %v", r)
	}
}

func TestEmptyLayerDigest(t *testing.T) {
	// The diff ID of a tar with no entries (1024 zero bytes): what docker import records.
	if got := emptyLayer(); got != "sha256:5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef" {
		t.Fatalf("empty layer %s", got)
	}
	if !bytes.Equal(emptyTar(), make([]byte, 1024)) {
		t.Fatal("empty tar is not the 1024-byte end marker")
	}
}

func TestSecretRedacts(t *testing.T) {
	s, _ := NewDummySecret()
	if s.String() != "[REDACTED]" {
		t.Fatal("Secret.String reveals the value")
	}
}

// nilAddrConn mimics a closed socket on platforms whose RemoteAddr/LocalAddr return nil.
type nilAddrConn struct{ net.Conn }

func (nilAddrConn) RemoteAddr() net.Addr { return nil }
func (nilAddrConn) LocalAddr() net.Addr  { return (*net.TCPAddr)(nil) }

// The conn handed to net/http must always report usable addresses (net/http calls
// RemoteAddr().String() on every connection).
func TestPreambleConnAddrsNeverNil(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	l := &sessionListener{token: []byte("tok"), b: NewBroker(nil)}
	go io.WriteString(b, SessionPreamble("tok"))
	c, err := l.check(nilAddrConn{a})
	if err != nil {
		t.Fatal(err)
	}
	for name, ad := range map[string]net.Addr{"remote": c.RemoteAddr(), "local": c.LocalAddr()} {
		if ad == nil || reflectNil(ad) {
			t.Fatalf("%s address is nil after the handshake", name)
		}
		_ = ad.String()
	}
}

// A connection evicted while its handshake was in flight is no longer pending, so the
// handshake goroutine must drop it instead of handing it to the HTTP server.
func TestEvictedConnIsNotReleased(t *testing.T) {
	l := &sessionListener{b: NewBroker(nil)}
	src := netip.MustParseAddr("127.0.0.1")
	first := &pendingConn{c: nilAddrConn{}, src: src}
	l.admit(first)
	for i := 0; i < maxPendingPerSource; i++ {
		l.admit(&pendingConn{c: nilAddrConn{}, src: src})
	}
	if l.release(first) {
		t.Fatal("an evicted connection was still released for serving")
	}
	other := &pendingConn{c: nilAddrConn{}, src: src}
	l.admit(other)
	if !l.release(other) {
		t.Fatal("a pending connection was not released")
	}
}

// Valid handshakes, silent connections, half preambles and abrupt closes all at once, so
// that eviction races with handshake completion. Run with -race; a panic in the server or
// a data race fails the test. The broker must still serve afterwards.
func TestBrokerHandshakeEvictionHammer(t *testing.T) {
	_, addr, tok, _ := startBroker(t, AllowList{"c GET up/*"})
	var wg sync.WaitGroup
	var ok atomic.Int64
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				c, err := net.DialTimeout("tcp", addr, time.Second)
				if err != nil {
					continue
				}
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				io.WriteString(c, SessionPreamble(tok)+"GET http://up/v1/x HTTP/1.1\r\nHost: up\r\nConnection: close\r\n\r\n")
				if resp, err := http.ReadResponse(bufio.NewReader(c), nil); err == nil {
					if resp.StatusCode == 200 {
						ok.Add(1)
					}
					resp.Body.Close()
				}
				c.Close()
			}
		}()
	}
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			var held []net.Conn
			for i := 0; i < 60; i++ {
				c, err := net.DialTimeout("tcp", addr, time.Second)
				if err != nil {
					continue
				}
				switch (i + g) % 4 {
				case 0: // silent
					held = append(held, c)
				case 1: // half a preamble, then hold
					io.WriteString(c, "BB-SESSION "+tok[:8])
					held = append(held, c)
				case 2: // full preamble, then close before any request
					io.WriteString(c, SessionPreamble(tok))
					c.Close()
				case 3: // connect and close at once
					c.Close()
				}
			}
			for _, c := range held {
				c.Close()
			}
		}(g)
	}
	wg.Wait()
	if code, _ := send(t, addr, SessionPreamble(tok), "GET", "http://up/v1/x", ""); code != 200 {
		t.Fatalf("broker no longer serves after the hammer: %d", code)
	}
	t.Logf("valid requests that succeeded during the hammer: %d/90", ok.Load())
}

// Regression (CI windows-2025, run 46377169386): Close() could make Accept return
// (nil, nil) before the accept loop recorded its error; net/http then served a nil
// connection and panicked in (*conn).serve. Accept must always return a conn or an error.
func TestSessionListenerAcceptAfterClose(t *testing.T) {
	for i := 0; i < 200; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		l := newSessionListener(ln, "tok", NewBroker(nil))
		l.Close()
		c, err := l.Accept()
		if c != nil || err == nil {
			t.Fatalf("iteration %d: Accept after Close returned conn=%v err=%v", i, c, err)
		}
	}
}

// The same through the real server: shutting the broker down while clients connect must
// not crash it.
func TestBrokerCloseUnderLoad(t *testing.T) {
	for i := 0; i < 20; i++ {
		b, addr, tok, _ := startBroker(t, AllowList{"c GET up/*"})
		var wg sync.WaitGroup
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
					io.WriteString(c, SessionPreamble(tok))
					c.Close()
				}
			}()
		}
		b.Close()
		wg.Wait()
	}
}
