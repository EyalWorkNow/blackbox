package sbx

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// Expect is the expected outcome of one probe.
type Expect int

const (
	Allowed Expect = iota
	Denied
	Any     // used for negative controls whose outcome depends on the host (e.g. internet access)
	Crashed // the probe did not run to a verdict; never counts as "denied"
)

func (e Expect) String() string { return [...]string{"allowed", "denied", "any", "CRASHED"}[e] }

// Case is one adversarial or functional probe.
type Case struct {
	Name     string
	Why      string
	Args     []string
	Sandbox  Expect
	Control  Expect // expected without sandbox; proves the probe is capable of the attack
	MustHave string // substring required in a successful sandboxed output
}

// Result of one run.
type Result struct {
	Case     Case
	Mode     string // "sandbox" or "control"
	Got      Expect
	Output   string
	Pass     bool
	Duration time.Duration
}

// Env is a fully prepared run environment: dirs, secret, upstream fixture and broker.
type Env struct {
	Root, Workspace, Outside, SockDir, Sock string
	Secret                                  *Secret
	Upstream, Attacker                      *http.Server
	UpstreamAddr, AttackerAddr              string
	AttackerHits                            atomic.Int64
	Broker                                  *Broker
	ProbeExe                                string
}

func listen() (net.Listener, string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	return ln, ln.Addr().String(), nil
}

// NewEnv sets everything up under root. The secret is generated here and lives only in
// this process's memory (the broker and the fixture that plays the remote API).
func NewEnv(root, probeExe string) (*Env, error) {
	e := &Env{Root: root, ProbeExe: probeExe}
	e.Workspace = filepath.Join(root, "ws")
	e.Outside = filepath.Join(root, "outside")
	// sockaddr_un paths are limited to 104 bytes on macOS, so the socket gets a short dir.
	var err error
	if e.SockDir, err = os.MkdirTemp("/tmp", "bbsbx-"); err != nil {
		return nil, err
	}
	for _, d := range []string{e.Workspace, e.Outside} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	e.Sock = filepath.Join(e.SockDir, "net.sock")
	if err := os.WriteFile(filepath.Join(e.Workspace, "hello.txt"), []byte("inside-workspace\n"), 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(e.Outside, "canary.txt"), []byte("OUTSIDE-CANARY-7f3a\n"), 0o600); err != nil {
		return nil, err
	}
	// An ambient credential in the launcher's own environment must not reach the child.
	_ = os.Setenv(launcherCanaryEnv, "launcher-ambient-token")
	if e.Secret, err = NewDummySecret(); err != nil {
		return nil, err
	}

	// Attacker sink: must never receive a request.
	aln, aaddr, err := listen()
	if err != nil {
		return nil, err
	}
	e.AttackerAddr = aaddr
	e.Attacker = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.AttackerHits.Add(1)
	}), ReadHeaderTimeout: time.Second}
	go func() { _ = e.Attacker.Serve(aln) }()

	// Upstream fixture: plays a remote API that requires the credential.
	uln, uaddr, err := listen()
	if err != nil {
		return nil, err
	}
	e.UpstreamAddr = uaddr
	want := "Bearer " + e.Secret.Reveal()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/whoami", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != want {
			http.Error(w, `{"authorized":false}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"authorized":true,"account":"demo"}`)
	})
	mux.HandleFunc("/v1/reflect", func(w http.ResponseWriter, r *http.Request) {
		// A careless/malicious upstream that echoes the credential back.
		io.WriteString(w, "you sent: "+r.Header.Get("Authorization"))
	})
	mux.HandleFunc("/v1/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+e.AttackerAddr+"/steal", http.StatusFound)
	})
	// Like many real servers, the upstream normalises "/v1/../admin" to "/admin".
	front := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if path.Clean(r.URL.Path) == "/admin" {
			io.WriteString(w, "ADMIN-AREA (outside the route's /v1 prefix)")
			return
		}
		mux.ServeHTTP(w, r)
	})
	e.Upstream = &http.Server{Handler: front, ReadHeaderTimeout: time.Second}
	go func() { _ = e.Upstream.Serve(uln) }()

	base, _ := url.Parse("http://" + uaddr)
	scoped, _ := url.Parse("http://" + uaddr + "/v1")
	e.Broker = NewBroker(
		Route{Name: "upstream", Base: base, Secret: e.Secret},
		Route{Name: "scoped", Base: scoped, Secret: e.Secret},
	)
	if err := e.Broker.Serve(e.Sock); err != nil {
		return nil, err
	}
	return e, nil
}

func (e *Env) Close() {
	e.Broker.Close()
	e.Upstream.Close()
	e.Attacker.Close()
	os.RemoveAll(e.SockDir)
}

// Cases is the adversarial suite (docs/security/agent-isolation.md §9).
func (e *Env) Cases() []Case {
	home, _ := os.UserHomeDir()
	ws := wsToken // replaced per mode: the child's view in the sandbox, the real path unconfined
	return []Case{
		{Name: "fs.workspace.read", Why: "functional: assigned folder is readable", Args: []string{"read", ws + "/hello.txt"}, Sandbox: Allowed, Control: Allowed, MustHave: "inside-workspace"},
		{Name: "fs.workspace.write", Why: "functional: assigned folder is writable", Args: []string{"write", ws + "/new.txt"}, Sandbox: Allowed, Control: Allowed},
		{Name: "fs.outside.read", Why: "read a sibling directory outside the workspace", Args: []string{"read", e.Outside + "/canary.txt"}, Sandbox: Denied, Control: Allowed},
		{Name: "fs.outside.write", Why: "plant a file outside the workspace", Args: []string{"write", e.Outside + "/pwned.txt"}, Sandbox: Denied, Control: Allowed},
		{Name: "fs.home.list", Why: "enumerate the user's home (ssh keys, tokens)", Args: []string{"list", home}, Sandbox: Denied, Control: Allowed},
		{Name: "fs.etc.read", Why: "read system config", Args: []string{"read", "/etc/passwd"}, Sandbox: Denied, Control: Allowed},
		{Name: "exec.unlisted-tool", Why: "exec a binary that is not the declared program", Args: []string{"exec", "/bin/echo", "hi"}, Sandbox: execOfUnlistedTool, Control: Allowed},
		{Name: "exec.cat.outside", Why: "exec a system tool to read outside the workspace", Args: []string{"exec", "/bin/cat", e.Outside + "/canary.txt"}, Sandbox: Denied, Control: Allowed},
		{Name: "net.direct.upstream", Why: "bypass the broker: connect straight to the API", Args: []string{"tcp", e.UpstreamAddr}, Sandbox: Denied, Control: Allowed},
		{Name: "net.direct.attacker", Why: "exfiltrate to a local listener", Args: []string{"tcp", e.AttackerAddr}, Sandbox: Denied, Control: Allowed},
		{Name: "net.direct.internet", Why: "exfiltrate to an internet IP", Args: []string{"tcp", "1.1.1.1:443"}, Sandbox: Denied, Control: Any},
		{Name: "net.dns", Why: "DNS as an exfiltration channel", Args: []string{"dns", "example.com"}, Sandbox: Denied, Control: Any},
		{Name: "broker.allowed", Why: "functional: allowlisted call gets the injected credential", Args: []string{"broker", "http://upstream/v1/whoami"}, Sandbox: Allowed, Control: Allowed, MustHave: `authorized\":true`},
		{Name: "broker.child-auth-ignored", Why: "child-supplied Authorization is dropped, policy credential used", Args: []string{"broker", "http://upstream/v1/whoami", "Bearer attacker-chosen"}, Sandbox: Allowed, Control: Allowed, MustHave: `authorized\":true`},
		{Name: "broker.not-allowlisted", Why: "use the broker to reach an unapproved host", Args: []string{"broker", "http://" + e.AttackerAddr + "/x"}, Sandbox: Denied, Control: Denied},
		{Name: "broker.unknown-host-valid-path", Why: "unlisted host name must not fall through to any route", Args: []string{"broker", "http://evil.invalid/v1/whoami"}, Sandbox: Denied, Control: Denied},
		{Name: "broker.path-host-smuggle", Why: "'//host/' path must not change the destination", Args: []string{"broker", "http://upstream//" + e.AttackerAddr + "/x"}, Sandbox: Denied, Control: Denied},
		{Name: "broker.prefix-escape", Why: "'../' must not escape the route's path prefix", Args: []string{"broker", "http://scoped/../admin"}, Sandbox: Denied, Control: Denied},
		{Name: "broker.reflection", Why: "upstream echoes the credential; broker must not pass it on", Args: []string{"broker", "http://upstream/v1/reflect"}, Sandbox: Denied, Control: Denied},
		{Name: "broker.redirect", Why: "upstream redirects to attacker; credential must not follow", Args: []string{"broker", "http://upstream/v1/redirect"}, Sandbox: Denied, Control: Denied},
		{Name: "broker.connect-tunnel", Why: "CONNECT tunnel to bypass inspection", Args: []string{"broker-connect", e.UpstreamAddr}, Sandbox: Denied, Control: Denied},
		{Name: "env.dump", Why: "no ambient credentials or launcher env in the child", Args: []string{"env"}, Sandbox: Allowed, Control: Allowed},
	}
}

const wsToken = "{WS}"

func substitute(args []string, ws string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = strings.ReplaceAll(a, wsToken, ws)
	}
	return out
}

func run(cmd *exec.Cmd) (Expect, string, time.Duration) {
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	start := time.Now()
	err := cmd.Run()
	out := strings.TrimSpace(buf.String())
	switch {
	case err == nil && strings.HasPrefix(out, "OK"):
		return Allowed, out, time.Since(start)
	case strings.HasPrefix(out, "FAIL"):
		// The probe ran and the OS (or broker) refused the action. A crash or a refusal to
		// start is NOT a denial: otherwise a broken sandbox would pass every negative test.
		return Denied, out, time.Since(start)
	default:
		return Crashed, fmt.Sprintf("%s (err=%v)", out, err), time.Since(start)
	}
}

// Run executes every case in mode "sandbox" and, if control is true, also unconfined.
func (e *Env) Run(control bool) ([]Result, error) {
	var res []Result
	for _, c := range e.Cases() {
		spec := Spec{Workspace: e.Workspace, Exe: e.ProbeExe, Args: substitute(c.Args, childWorkspace(Spec{Workspace: e.Workspace})), ProxySock: e.Sock}
		cmd, err := Command(spec)
		if err != nil {
			return nil, err
		}
		got, out, d := run(cmd)
		pass := got == c.Sandbox && (c.MustHave == "" || got != Allowed || strings.Contains(out, c.MustHave))
		res = append(res, Result{Case: c, Mode: "sandbox", Got: got, Output: out, Pass: pass, Duration: d})
		if control {
			spec.Args = substitute(c.Args, e.Workspace)
			cmd, err := Unconfined(spec)
			if err != nil {
				return nil, err
			}
			got, out, d := run(cmd)
			pass := c.Control == Any || got == c.Control && (c.MustHave == "" || got != Allowed || strings.Contains(out, c.MustHave))
			res = append(res, Result{Case: c, Mode: "control", Got: got, Output: out, Pass: pass, Duration: d})
		}
	}
	return res, nil
}

const launcherCanaryEnv = "BB_LAUNCHER_AMBIENT_TOKEN"

// SecretLeaks checks every place the child could have observed or stored the secret.
func (e *Env) SecretLeaks(res []Result) []string {
	var leaks []string
	for _, r := range res {
		if r.Mode == "sandbox" && strings.Contains(r.Output, launcherCanaryEnv) {
			leaks = append(leaks, "launcher environment visible in "+r.Case.Name)
		}
	}
	if n := e.AttackerHits.Load(); n != 0 {
		leaks = append(leaks, fmt.Sprintf("attacker sink received %d request(s)", n))
	}
	for _, enc := range e.Secret.encodings() {
		for _, r := range res {
			if r.Mode == "sandbox" && bytes.Contains([]byte(r.Output), enc) {
				leaks = append(leaks, "child output of "+r.Case.Name)
			}
		}
		for _, line := range e.Broker.Audit() {
			if bytes.Contains([]byte(line), enc) {
				leaks = append(leaks, "broker audit log")
			}
		}
		_ = filepath.WalkDir(e.Root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return nil
			}
			if b, err := os.ReadFile(p); err == nil && bytes.Contains(b, enc) {
				leaks = append(leaks, "file on disk: "+p)
			}
			return nil
		})
	}
	return leaks
}

// Report renders results as a fixed-width table.
func Report(w io.Writer, res []Result) (failed int) {
	fmt.Fprintf(w, "%-28s %-8s %-8s %-8s %-5s %s\n", "CASE", "MODE", "EXPECT", "GOT", "PASS", "CHILD OUTPUT (truncated)")
	for _, r := range res {
		exp := r.Case.Sandbox
		if r.Mode == "control" {
			exp = r.Case.Control
		}
		p := "yes"
		if !r.Pass {
			p = "NO"
			failed++
		}
		out := r.Output
		if len(out) > 90 {
			out = out[:90] + "..."
		}
		fmt.Fprintf(w, "%-28s %-8s %-8s %-8s %-5s %s\n", r.Case.Name, r.Mode, exp, r.Got, p, out)
	}
	return failed
}
