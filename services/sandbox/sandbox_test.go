package sandbox

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testPolicy(t *testing.T) Policy {
	ws := t.TempDir()
	return Policy{Workspace: ws, Limits: DefaultLimits()}
}

func TestPolicyRejectsSecretEnv(t *testing.T) {
	for _, k := range []string{"GITHUB_TOKEN", "ANTHROPIC_API_KEY", "AWS_ACCESS_KEY_ID", "SSH_AUTH_SOCK", "DB_PASSWORD", "HTTPS_PROXY", "my_secret"} {
		p := testPolicy(t)
		p.Env = map[string]string{k: "x"}
		if _, err := p.Validate(); err == nil {
			t.Errorf("env %s accepted; credentials must only be injected by the broker", k)
		}
	}
	p := testPolicy(t)
	p.Env = map[string]string{"LANG": "C", "GOFLAGS": "-mod=mod"}
	if _, err := p.Validate(); err != nil {
		t.Fatalf("plain env refused: %v", err)
	}
	p.Env = map[string]string{"HOME": "/"}
	if _, err := p.Validate(); err == nil {
		t.Error("launcher-owned HOME accepted")
	}
}

func TestPolicyRejectsHostIPCAndSensitiveMounts(t *testing.T) {
	d := t.TempDir()
	sock := filepath.Join(os.TempDir(), "bbsbx-test-"+randomID()+".sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ssh := filepath.Join(d, ".ssh")
	if err := os.Mkdir(ssh, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, m := range map[string]Mount{
		"unix socket":   {Host: sock, Container: "/run/x.sock"},
		".ssh":          {Host: ssh, Container: "/keys"},
		"/etc":          {Host: "/etc", Container: "/hostetc"},
		"target /proc":  {Host: d, Container: "/proc/x"},
		"target /work":  {Host: d, Container: WorkspaceDir},
		"target broker": {Host: d, Container: BrokerDir},
		"target /":      {Host: d, Container: "/"},
	} {
		p := testPolicy(t)
		p.ReadOnly = []Mount{m}
		if _, err := p.Validate(); err == nil {
			t.Errorf("%s mount accepted", name)
		}
	}
	p := testPolicy(t)
	p.ReadOnly = []Mount{{Host: p.Workspace + "/..", Container: "/parent"}}
	if _, err := p.Validate(); err == nil {
		t.Error("read-only mount containing the workspace accepted")
	}
	home, _ := os.UserHomeDir()
	p = testPolicy(t)
	p.Workspace = home
	if _, err := p.Validate(); err == nil {
		t.Error("home directory accepted as workspace")
	}
}

func TestPolicyRequiresLimits(t *testing.T) {
	p := testPolicy(t)
	p.Limits.PIDs = 0
	if _, err := p.Validate(); err == nil {
		t.Error("unlimited pids accepted")
	}
	p = testPolicy(t)
	p.Limits.Timeout = 0
	if _, err := p.Validate(); err == nil {
		t.Error("no timeout accepted")
	}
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
	for _, n := range []string{"abs", "rel", "../out/canary"} {
		if b, err := ReadWorkspaceFile(ws, n); err == nil {
			t.Errorf("%s escaped the workspace: %q", n, b)
		}
	}
}

func TestAllowList(t *testing.T) {
	a := AllowList{"cap GET api/v1/*", "cap2 POST api/exact"}
	for _, c := range []struct {
		cap, op, res string
		ok           bool
	}{
		{"cap", "GET", "api/v1/x", true},
		{"cap", "POST", "api/v1/x", false},
		{"cap", "GET", "api/v2/x", false},
		{"cap2", "POST", "api/exact", true},
		{"cap2", "POST", "api/exact/more", false},
		{"other", "GET", "api/v1/x", false},
	} {
		if err := a.Verify(c.cap, c.op, c.res); (err == nil) != c.ok {
			t.Errorf("Verify(%s %s %s) = %v, want ok=%t", c.cap, c.op, c.res, err, c.ok)
		}
	}
}

func startBroker(t *testing.T, auth Authorizer, token string) (*Broker, string, *Secret) {
	t.Helper()
	sec, err := NewDummySecret()
	if err != nil {
		t.Fatal(err)
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/reflect" {
			io.WriteString(w, r.Header.Get("Authorization"))
			return
		}
		if r.Header.Get("Authorization") == "Bearer "+sec.Reveal() {
			io.WriteString(w, "authorized")
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(up.Close)
	base, _ := url.Parse(up.URL)
	b := NewBroker(auth, Route{Name: "up", Base: base, Secret: sec, Capability: "c"})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b.Serve(ln, token)
	t.Cleanup(func() { b.Close() })
	return b, ln.Addr().String(), sec
}

// get sends a proxy-style request over a raw connection, optionally with a preamble.
func get(t *testing.T, addr, preamble, target string) (int, string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	u, _ := url.Parse(target)
	io.WriteString(c, preamble+"GET "+target+" HTTP/1.1\r\nHost: "+u.Host+"\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestBrokerSessionPreamble(t *testing.T) {
	tok, _ := NewSessionToken()
	_, addr, _ := startBroker(t, AllowList{"c GET up/*"}, tok)
	if code, body := get(t, addr, SessionPreamble(tok), "http://up/v1/x"); code != 200 || body != "authorized" {
		t.Fatalf("valid session: %d %q", code, body)
	}
	for name, pre := range map[string]string{"none": "", "wrong": SessionPreamble(strings.Repeat("0", len(tok))), "garbage": "BB-SESSION\n"} {
		if code, _ := get(t, addr, pre, "http://up/v1/x"); code != 0 {
			t.Errorf("%s preamble: got HTTP %d, want connection closed", name, code)
		}
	}
}

func TestBrokerAuthorizerAndReflection(t *testing.T) {
	tok, _ := NewSessionToken()
	_, addr, sec := startBroker(t, AllowList{"c GET up/v1/*"}, tok)
	if code, _ := get(t, addr, SessionPreamble(tok), "http://up/v2/x"); code != http.StatusForbidden {
		t.Errorf("capability outside grant: %d", code)
	}
	if code, body := get(t, addr, SessionPreamble(tok), "http://up/v1/reflect"); code != http.StatusBadGateway || strings.Contains(body, sec.Reveal()) {
		t.Errorf("reflection: %d %q", code, body)
	}
	if code, _ := get(t, addr, SessionPreamble(tok), "http://elsewhere/v1/x"); code != http.StatusForbidden {
		t.Errorf("unlisted host: %d", code)
	}
	_, addr2, _ := startBroker(t, nil, tok)
	if code, _ := get(t, addr2, SessionPreamble(tok), "http://up/v1/x"); code != http.StatusForbidden {
		t.Errorf("nil Authorizer must deny: %d", code)
	}
}

func TestSecretRedacts(t *testing.T) {
	s, _ := NewDummySecret()
	if s.String() != "[REDACTED]" {
		t.Fatal("Secret.String reveals the value")
	}
}
