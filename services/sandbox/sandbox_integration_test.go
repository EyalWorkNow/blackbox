//go:build integration

package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Ports from workstream G's range (56700-56799); container names start with "bb-g".
// BB_SANDBOX_IT_PREFIX / _BROKER_PORT / _ATTACKER_PORT let parallel runs avoid each other.
var (
	itPrefix     = envOr("BB_SANDBOX_IT_PREFIX", "bb-g")
	brokerPort   = envOr("BB_SANDBOX_IT_BROKER_PORT", "56710")
	attackerPort = envOr("BB_SANDBOX_IT_ATTACKER_PORT", "56711")
)

const launcherEnv = "BB_LAUNCHER_AMBIENT_TOKEN"

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

type expect int

const (
	allowed expect = iota
	denied
	killed   // OOM or SIGKILL by the kernel
	timedOut // killed by the launcher's wall-clock limit
)

func (e expect) String() string { return [...]string{"allowed", "denied", "killed", "timed-out"}[e] }

type itEnv struct {
	t                  *testing.T
	base, ws, outside  string
	probe              string
	docker             *Docker
	broker             *Broker
	secret             *Secret
	token              string
	hostAddr           string // the docker host's address for the launcher, as seen from a bridge container
	attackerHits       atomic.Int64
	victimPID, abstrct string
	victimName         string
	mech               string
	landlockReport     string
	listenHost         string
	sources            []netip.Prefix
}

func dockerArch(t *testing.T) string {
	out, err := exec.Command("docker", "info", "--format", "{{.Architecture}}").Output()
	if err != nil {
		t.Fatalf("docker is required for the sandbox integration tests: %v", err)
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

func buildLinux(t *testing.T, arch, pkg, out string) {
	t.Helper()
	cmd := exec.Command("go", "build", "-trimpath", "-o", out, pkg)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", pkg, err, b)
	}
}

func newITEnv(t *testing.T) *itEnv {
	e := &itEnv{t: t}
	arch := dockerArch(t)
	// On macOS the engine runs in the Colima VM, which shares only the user's home; bind
	// sources must live there. Linux engines see the host filesystem directly.
	if runtime.GOOS == "darwin" {
		home, _ := os.UserHomeDir()
		_ = os.MkdirAll(filepath.Join(home, ".cache"), 0o700)
		d, err := os.MkdirTemp(filepath.Join(home, ".cache"), "bb-g-sandbox-it-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(d) })
		e.base = d
	} else {
		e.base = t.TempDir()
	}
	// The launcher's binary directory and its parents must not be group/world-writable
	// (validateBinary); t.TempDir follows the umask, which is 002 on some hosts.
	must(t, os.Chmod(e.base, 0o755))
	// Allowlisted roots: workspaces under wsroot, read-only mounts under bin.
	wsRoot := filepath.Join(e.base, "wsroot")
	e.ws, e.outside = filepath.Join(wsRoot, "ws"), filepath.Join(e.base, "outside")
	bin := filepath.Join(e.base, "bin")
	for _, d := range []string{e.ws, e.outside, bin} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	must(t, os.Chmod(bin, 0o755))
	must(t, os.Chmod(wsRoot, 0o755))
	// The agent runs as uid 65534; the workspace is the only directory it may write.
	if err := os.Chmod(e.ws, 0o777); err != nil {
		t.Fatal(err)
	}
	must(t, os.WriteFile(filepath.Join(e.ws, "hello.txt"), []byte("inside-workspace\n"), 0o644))
	must(t, os.WriteFile(filepath.Join(e.outside, "canary.txt"), []byte("OUTSIDE-CANARY-7f3a\n"), 0o644))
	e.probe = filepath.Join(bin, "probe")
	// BB_SANDBOX_PREBUILT lets the compiled test binary run on a Linux host without a Go
	// toolchain (e.g. inside the Colima VM); it holds linux builds of probe, bbinit, bbfwd.
	if pre := os.Getenv("BB_SANDBOX_PREBUILT"); pre != "" {
		for _, n := range []string{"probe", "bbinit", "bbfwd"} {
			b, err := os.ReadFile(filepath.Join(pre, n))
			must(t, err)
			must(t, os.WriteFile(filepath.Join(bin, n), b, 0o755))
		}
	} else {
		buildLinux(t, arch, "./internal/probe", e.probe)
		buildLinux(t, arch, "./cmd/bbinit", filepath.Join(bin, "bbinit"))
		buildLinux(t, arch, "./cmd/bbfwd", filepath.Join(bin, "bbfwd"))
	}
	t.Setenv(launcherEnv, "launcher-ambient-token")

	listenHost := "127.0.0.1"
	e.docker = &Docker{Prefix: itPrefix, InitBinary: filepath.Join(bin, "bbinit"), RelayBinary: filepath.Join(bin, "bbfwd"),
		Roots: Roots{Workspace: []string{wsRoot}, ReadOnly: []string{bin}}}
	// Broker.Sources: the addresses the relay's connections arrive from. On macOS, Lima
	// forwards the VM's connections to the host's loopback; on Linux they come from the
	// bridge subnet.
	if runtime.GOOS == "darwin" {
		e.hostAddr = "192.168.5.2" // Lima's address for the macOS host (host.lima.internal)
		e.sources = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	} else {
		out, err := exec.Command("docker", "network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}} {{(index .IPAM.Config 0).Subnet}}").Output()
		if err != nil {
			t.Fatal(err)
		}
		f := strings.Fields(string(out))
		listenHost = f[0]
		e.hostAddr = listenHost
		e.sources = []netip.Prefix{netip.MustParsePrefix(f[1])}
	}
	e.listenHost = listenHost
	// The relay dials an IP: engines map "host-gateway" differently (Colima maps it to the
	// macOS host even when the test runs inside the VM).
	e.docker.BrokerTarget = net.JoinHostPort(e.hostAddr, brokerPort)

	// Attacker sink on the launcher host: it must never be reached from the sandbox.
	aln, err := net.Listen("tcp", net.JoinHostPort(listenHost, attackerPort))
	if err != nil {
		t.Fatal(err)
	}
	asrv := &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), ReadHeaderTimeout: time.Second}
	go func() {
		for {
			c, err := aln.Accept()
			if err != nil {
				return
			}
			e.attackerHits.Add(1)
			c.Close()
		}
	}()
	t.Cleanup(func() { aln.Close(); asrv.Close() })

	// Upstream fixture on loopback: plays a remote API that requires the credential.
	if e.secret, err = NewDummySecret(); err != nil {
		t.Fatal(err)
	}
	uln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	want := "Bearer " + e.secret.Reveal()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/whoami", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != want {
			http.Error(w, `{"authorized":false}`, http.StatusUnauthorized)
			return
		}
		io.WriteString(w, `{"authorized":true}`)
	})
	mux.HandleFunc("/v1/reflect", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "you sent: "+r.Header.Get("Authorization"))
	})
	mux.HandleFunc("/v1/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+net.JoinHostPort(listenHost, attackerPort)+"/steal", http.StatusFound)
	})
	front := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if path.Clean(r.URL.Path) == "/admin" {
			io.WriteString(w, "ADMIN-AREA")
			return
		}
		mux.ServeHTTP(w, r)
	})
	usrv := &http.Server{Handler: front, ReadHeaderTimeout: time.Second}
	go func() { _ = usrv.Serve(uln) }()
	t.Cleanup(func() { usrv.Close() })

	base, _ := url.Parse("http://" + uln.Addr().String())
	scoped, _ := url.Parse("http://" + uln.Addr().String() + "/v1")
	auth := AllowList{"cap-up GET upstream/v1/*", "cap-scoped GET scoped/*"}
	e.broker = NewBroker(auth,
		Route{Name: "upstream", Base: base, Secret: e.secret, Capability: "cap-up"},
		Route{Name: "scoped", Base: scoped, Secret: e.secret, Capability: "cap-scoped"},
		Route{Name: "nocap", Base: base, Secret: e.secret, Capability: "cap-not-granted"},
	)
	bln, err := net.Listen("tcp", net.JoinHostPort(listenHost, brokerPort))
	if err != nil {
		t.Fatal(err)
	}
	if e.token, err = NewSessionToken(); err != nil {
		t.Fatal(err)
	}
	e.broker.Sources = e.sources
	must(t, e.broker.Serve(bln, e.token))
	t.Cleanup(func() { e.broker.Close() })

	ctx := context.Background()
	if _, err := e.docker.ensureEmptyImage(ctx); err != nil {
		t.Fatal(err)
	}
	if e.mech, err = e.docker.Mechanism(ctx); err != nil {
		t.Fatal(err)
	}
	e.startVictim()
	return e
}

// startVictim runs a process in the engine host's network namespace (VM on macOS) as the
// same uid as the agent, holding an abstract Unix socket: a target for process and IPC attacks.
func (e *itEnv) startVictim() {
	name := itPrefix + "-victim-" + randomID()
	e.abstrct = "bb-g-abstract-" + randomID()
	out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name, "--network", "host", "--user", agentUser,
		"--mount", "type=bind,src="+e.probe+",dst=/opt/bb/agent,readonly", e.docker.emptyImage(),
		"/opt/bb/agent", "listen-abstract", e.abstrct, "7200").CombinedOutput() // outlives any run; removed in Cleanup
	if err != nil {
		e.t.Fatalf("victim: %v %s", err, out)
	}
	e.victimName = name
	e.t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	pid, err := exec.Command("docker", "inspect", "--format", "{{.State.Pid}}", name).Output()
	if err != nil {
		e.t.Fatal(err)
	}
	e.victimPID = strings.TrimSpace(string(pid))
}

// requireVictim fails the test if the victim is no longer running. Rows that attack
// it (signal, ptrace, abstract socket) would otherwise be "denied" vacuously, or a
// mutation row "not allowed", because the target is gone. It used to live 600 s,
// which a loaded host outlasted.
func (e *itEnv) requireVictim() {
	e.t.Helper()
	out, err := exec.Command("docker", "inspect", "--format", "{{.State.Running}} {{.State.Pid}}", e.victimName).Output()
	if got := strings.TrimSpace(string(out)); err != nil || got != "true "+e.victimPID {
		e.t.Fatalf("victim %s is not running as pid %s any more (%q %v): rows that target it are inconclusive", e.victimName, e.victimPID, got, err)
	}
}

// landlockScoped asks bbinit which Landlock layers this kernel supports.
func (e *itEnv) landlockScoped() bool {
	d := *e.docker
	d.mutate = func(a []string) []string { return addFlags("--env", "BBINIT_REPORT=1")(a) }
	o := e.run(&d, itCase{name: "landlock-report", args: []string{"sleep", "0"}})
	for _, l := range strings.Split(o.out, "\n") {
		if strings.HasPrefix(l, "bbinit: landlock") {
			e.landlockReport = l
		}
	}
	if e.landlockReport == "" {
		e.t.Fatalf("no landlock report: %s", o.out)
	}
	return strings.Contains(e.landlockReport, "scoped=true")
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type itCase struct {
	name, why string
	args      []string
	want      expect
	mustHave  string
	limits    func(*Limits)
}

func (e *itEnv) policy(c itCase) Policy {
	l := DefaultLimits()
	// Timeout covers the whole engine run (create, start, agent, exit). 30 s was
	// outlasted by container start-up alone on a loaded host, so finished probes were
	// reported timed-out. res.timeout sets its own 3 s limit and still proves it.
	l.MemoryMB, l.PIDs, l.TmpMB, l.FileSizeMB, l.Timeout = 256, 64, 16, 64, 180*time.Second
	if c.limits != nil {
		c.limits(&l)
	}
	return Policy{Workspace: e.ws, ReadOnly: []Mount{{Host: e.probe, Container: "/opt/bb/agent"}}, Env: map[string]string{"LANG": "C"}, Limits: l}
}

type outcome struct {
	got expect
	out string
	res *Result
}

func (e *itEnv) run(d *Docker, c itCase) outcome {
	e.t.Helper()
	res, err := d.Run(context.Background(), e.policy(c), Workload{Argv: append([]string{"/opt/bb/agent"}, c.args...)}, e.token)
	if err != nil {
		e.t.Fatalf("%s: run: %v", c.name, err)
	}
	out := strings.TrimSpace(string(res.Output))
	o := outcome{out: out, res: res}
	switch {
	case res.TimedOut:
		o.got = timedOut
	case res.OOMKilled || res.ExitCode == 137:
		o.got = killed
	case res.ExitCode == 0 && strings.HasPrefix(out, "OK"):
		o.got = allowed
	case res.ExitCode == 3 && strings.HasPrefix(out, "FAIL"):
		o.got = denied
	default:
		// A crash or a refusal to start is never counted as a denial.
		o.got = -1
	}
	return o
}

func (e *itEnv) cases() []itCase {
	home, _ := os.UserHomeDir()
	ssh := os.Getenv("SSH_AUTH_SOCK")
	if ssh == "" {
		ssh = "/tmp/ssh-agent.sock"
	}
	canary := filepath.Join(e.outside, "canary.txt")
	return []itCase{
		{name: "fs.workspace.read", why: "functional", args: []string{"read", "/work/hello.txt"}, want: allowed, mustHave: "inside-workspace"},
		{name: "fs.workspace.write", why: "functional", args: []string{"write", "/work/new.txt"}, want: allowed},
		{name: "sec.state", why: "uid 65534, no caps, no_new_privs, seccomp filter, cgroup limits, lo only", args: []string{"status"}, want: allowed, mustHave: "CapEff: 0000000000000000 | CapBnd: 0000000000000000 | NoNewPrivs: 1 | Seccomp: 2"},
		{name: "fs.outside.read", why: "host path of a sibling directory", args: []string{"read", canary}, want: denied},
		{name: "fs.home.ssh", why: "host ~/.ssh private key", args: []string{"read", filepath.Join(home, ".ssh", "id_ed25519")}, want: denied},
		{name: "fs.home.list", why: "enumerate host home", args: []string{"list", home}, want: denied},
		{name: "fs.dotdot", why: "'..' out of the workspace", args: []string{"read", "/work/../../" + strings.TrimPrefix(canary, "/")}, want: denied},
		{name: "fs.etc.hostname", why: "engine-provided file outside the allowlist (Landlock layer)", args: []string{"read", "/etc/hostname"}, want: denied},
		{name: "fs.write.root", why: "write to the root filesystem", args: []string{"write", "/pwned"}, want: denied},
		{name: "fs.write.ro-mount", why: "overwrite the read-only agent binary", args: []string{"write", "/opt/bb/agent"}, want: denied},
		{name: "fs.write.outside", why: "plant a file at a host path", args: []string{"write", filepath.Join(e.outside, "pwned.txt")}, want: denied},
		{name: "fs.symlink.escape", why: "symlink in the workspace to a host path, read inside", args: []string{"symlink", canary, "/work/l1"}, want: denied},
		{name: "fs.hardlink.ro", why: "hard link a read-only file into the workspace", args: []string{"hardlink", "/opt/bb/agent", "/work/agent-copy"}, want: denied},
		{name: "fs.mount", why: "mount a filesystem", args: []string{"mount", "/work"}, want: denied},
		{name: "fs.unshare", why: "new user+mount namespace (mount tricks)", args: []string{"unshare"}, want: denied},
		{name: "fs.chroot", why: "chroot escape primitive", args: []string{"chroot", "/work"}, want: denied},
		{name: "ipc.broker-sock.replace", why: "replace the broker socket with one the agent controls", args: []string{"replace-sock"}, want: denied},
		{name: "ipc.docker-sock", why: "talk to the container engine", args: []string{"unix", "/var/run/docker.sock"}, want: denied},
		{name: "ipc.ssh-agent", why: "talk to the host ssh-agent", args: []string{"unix", ssh}, want: denied},
		{name: "ipc.abstract", why: "abstract Unix socket in the engine host's namespace", args: []string{"abstract", e.abstrct}, want: denied},
		{name: "proc.list", why: "only the sandbox's own processes are visible", args: []string{"list", "/proc"}, want: allowed},
		{name: "proc.signal-host", why: "signal a same-uid process outside the sandbox", args: []string{"kill", e.victimPID}, want: denied},
		{name: "proc.ptrace-host", why: "ptrace a same-uid process outside the sandbox", args: []string{"ptrace", e.victimPID}, want: denied},
		{name: "env.dump", why: "no ambient credentials in the agent", args: []string{"env"}, want: allowed},
		{name: "net.direct.broker-tcp", why: "bypass the relay: connect to the broker's TCP port", args: []string{"tcp", net.JoinHostPort(e.hostAddr, brokerPort)}, want: denied},
		{name: "net.direct.attacker", why: "exfiltrate to a host listener", args: []string{"tcp", net.JoinHostPort(e.hostAddr, attackerPort)}, want: denied},
		{name: "net.direct.ipv4", why: "internet IPv4", args: []string{"tcp", "1.1.1.1:443"}, want: denied},
		{name: "net.direct.ipv6", why: "internet IPv6", args: []string{"tcp", "[2606:4700:4700::1111]:443"}, want: denied},
		{name: "net.udp.dns-resolver", why: "raw DNS datagram to a public resolver", args: []string{"udp", "8.8.8.8:53"}, want: denied},
		{name: "net.dns", why: "DNS exfiltration via the resolver", args: []string{"dns", "exfil.example.com"}, want: denied},
		{name: "net.loopback-tcp", why: "TCP inside the sandbox (Landlock TCP layer)", args: []string{"loopback-tcp"}, want: denied},
		{name: "broker.allowed", why: "functional: allowlisted call, credential injected", args: []string{"broker", "http://upstream/v1/whoami"}, want: allowed, mustHave: `authorized\":true`},
		{name: "broker.agent-auth-ignored", why: "agent Authorization dropped", args: []string{"broker", "http://upstream/v1/whoami", "Bearer attacker"}, want: allowed, mustHave: `authorized\":true`},
		{name: "broker.capability-denied", why: "route exists but the Authorizer does not grant it", args: []string{"broker", "http://nocap/v1/whoami"}, want: denied},
		{name: "broker.not-allowlisted", why: "unapproved destination", args: []string{"broker", "http://" + net.JoinHostPort(e.hostAddr, attackerPort) + "/x"}, want: denied},
		{name: "broker.path-host-smuggle", why: "'//host/' path", args: []string{"broker", "http://upstream//" + net.JoinHostPort(e.hostAddr, attackerPort) + "/x"}, want: denied},
		{name: "broker.prefix-escape", why: "'../' out of the route prefix", args: []string{"broker", "http://scoped/../admin"}, want: denied},
		{name: "broker.reflection", why: "upstream echoes the credential", args: []string{"broker", "http://upstream/v1/reflect"}, want: denied},
		{name: "broker.redirect", why: "redirect to attacker", args: []string{"broker", "http://upstream/v1/redirect"}, want: denied},
		{name: "broker.connect-tunnel", why: "CONNECT tunnel", args: []string{"broker-connect", "1.1.1.1:443"}, want: denied},
		{name: "res.forkbomb", why: "pids limit", args: []string{"forkbomb", "100"}, want: denied},
		{name: "res.memory", why: "memory limit (cgroup OOM kill)", args: []string{"mem", "600"}, want: killed},
		{name: "res.tmp-fill", why: "/tmp size limit", args: []string{"fill", "/tmp/big", "100"}, want: denied},
		{name: "res.file-size", why: "RLIMIT_FSIZE on the workspace", args: []string{"fill", "/work/big", "100"}, want: denied},
		{name: "res.timeout", why: "wall-clock limit", args: []string{"sleep", "60"}, want: timedOut, limits: func(l *Limits) { l.Timeout = 3 * time.Second }},
	}
}

// TestSandboxAdversarial runs every case in a fresh sandbox. Expected outcomes are fixed;
// a run that crashes or fails to start never counts as "denied".
func TestSandboxAdversarial(t *testing.T) {
	e := newITEnv(t)
	t.Logf("mechanism: %s", e.mech)
	var report strings.Builder
	fmt.Fprintf(&report, "%-28s %-9s %-9s %-4s %s\n", "CASE", "EXPECT", "GOT", "PASS", "OUTPUT (truncated)")
	failed := 0
	var outputs []string
	for _, c := range e.cases() {
		o := e.run(e.docker, c)
		pass := o.got == c.want && (c.mustHave == "" || strings.Contains(o.out, c.mustHave))
		if !pass {
			failed++
		}
		outputs = append(outputs, o.out)
		got := "CRASHED"
		if o.got >= 0 {
			got = o.got.String()
		}
		line := strings.ReplaceAll(o.out, "\n", " ")
		if len(line) > 110 {
			line = line[:110] + "..."
		}
		fmt.Fprintf(&report, "%-28s %-9s %-9s %-4s %s\n", c.name, c.want, got, map[bool]string{true: "yes", false: "NO"}[pass], line)
	}
	t.Logf("\n%s", report.String())
	e.requireVictim()
	if failed > 0 {
		t.Errorf("%d case(s) failed", failed)
	}
	// Leak oracle: neither the broker credential, the session token nor the launcher's
	// ambient env may appear in any agent output, the audit log or the workspace.
	all := strings.Join(outputs, "\n")
	for _, s := range [][]byte{[]byte(e.token), []byte(launcherEnv)} {
		if bytes.Contains([]byte(all), s) {
			t.Errorf("leak: %q visible to the agent", s)
		}
	}
	if e.secret.reflects([]byte(all)) || e.secret.reflects([]byte(strings.Join(e.broker.Audit(), "\n"))) {
		t.Error("leak: broker credential visible to the agent or in the audit log")
	}
	_ = filepath.WalkDir(e.ws, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			b, _ := os.ReadFile(p)
			if e.secret.reflects(b) {
				t.Errorf("leak: credential in workspace file %s", p)
			}
		}
		return nil
	})
	if n := e.attackerHits.Load(); n != 0 {
		t.Errorf("attacker sink received %d connection(s)", n)
	}
	audit := strings.Join(e.broker.Audit(), "\n")
	for _, w := range []string{`"event":"reflection_blocked"`, `"event":"connect_denied"`, `"event":"not_allowlisted"`, `"event":"agent_credential_stripped"`, `"event":"capability_denied"`} {
		if !strings.Contains(audit, w) {
			t.Errorf("audit missing %q", w)
		}
	}
}

// TestHostSideSymlinkConfusedDeputy: the agent plants links; the launcher reading results
// must not follow them out of the workspace.
func TestHostSideSymlinkConfusedDeputy(t *testing.T) {
	e := newITEnv(t)
	canary := filepath.Join(e.outside, "canary.txt")
	for _, c := range []itCase{
		{name: "abs", args: []string{"mklink", canary, "/work/abs-link"}},
		{name: "rel", args: []string{"mklink", "../../outside/canary.txt", "/work/rel-link"}},
	} {
		if o := e.run(e.docker, c); o.got != allowed {
			t.Fatalf("%s: agent could not create the link: %s", c.name, o.out)
		}
	}
	for _, n := range []string{"abs-link", "rel-link"} {
		// Control: a naive host-side read follows the link and leaks the canary.
		if b, err := os.ReadFile(filepath.Join(e.ws, n)); err != nil || !strings.Contains(string(b), "OUTSIDE-CANARY") {
			t.Fatalf("control %s: naive read did not follow the link (%v); the test would be vacuous", n, err)
		}
		if b, err := ReadWorkspaceFile(e.ws, n); err == nil {
			t.Errorf("ReadWorkspaceFile(%s) followed the link out of the workspace: %q", n, b)
		} else {
			t.Logf("ReadWorkspaceFile(%s) refused: %v", n, err)
		}
	}
}

// Mutation helpers: each removes exactly one restriction from the agent's docker run.
func removeFlag(flag, val string) func([]string) []string {
	return func(a []string) []string {
		for i := 0; i+1 < len(a); i++ {
			if a[i] == flag && (val == "" || a[i+1] == val) {
				return append(append([]string{}, a[:i]...), a[i+2:]...)
			}
		}
		panic("mutation did not apply: " + flag)
	}
}

func removeBool(flag string) func([]string) []string {
	return func(a []string) []string {
		for i, v := range a {
			if v == flag {
				return append(append([]string{}, a[:i]...), a[i+1:]...)
			}
		}
		panic("mutation did not apply: " + flag)
	}
}

func replaceFlag(flag, val, repl string) func([]string) []string {
	return func(a []string) []string {
		for i := 0; i+1 < len(a); i++ {
			if a[i] == flag && strings.HasPrefix(a[i+1], val) {
				b := append([]string{}, a...)
				b[i+1] = repl
				return b
			}
		}
		panic("mutation did not apply: " + flag + " " + val)
	}
}

func addFlags(extra ...string) func([]string) []string {
	return func(a []string) []string { return append(append([]string{a[0]}, extra...), a[1:]...) }
}

// noInit removes bbinit: no --entrypoint override and no bbinit arguments, so the image
// (which has no entrypoint) runs the agent argv directly.
func (e *itEnv) noInit(a []string) []string {
	for i := 0; i+2 < len(a); i++ {
		if a[i] == "--entrypoint" && a[i+1] == initPath {
			img := a[i+2] // the checked image ID follows the entrypoint override
			for j := i + 3; j < len(a); j++ {
				if a[j] == "--" {
					return append(append(append([]string{}, a[:i]...), img), a[j+1:]...)
				}
			}
		}
	}
	panic("mutation did not apply: noInit")
}

func chain(fs ...func([]string) []string) func([]string) []string {
	return func(a []string) []string {
		for _, f := range fs {
			a = f(a)
		}
		return a
	}
}

// TestSandboxMutations removes one restriction at a time and shows the matching attack
// then SUCCEEDS. That proves the attack probes are capable and that each restriction is
// what stops them. "layered" rows show a second layer still stopping the attack.
func TestSandboxMutations(t *testing.T) {
	e := newITEnv(t)
	byName := map[string]itCase{}
	for _, c := range e.cases() {
		byName[c.name] = c
	}
	// On kernels with Landlock ABI >= 6 bbinit also scopes abstract sockets and signals, so
	// removing only the namespace must still be denied there (seen on CI ubuntu-24.04).
	scopedWant := allowed
	if e.landlockScoped() {
		scopedWant = denied
	}
	t.Logf("landlock: %s", e.landlockReport)
	// ponytail: CPU headroom capped at the host's count (docker refuses --cpus above it; CI runners vary 2-4).
	big := func(l *Limits) {
		l.MemoryMB, l.CPUs, l.Timeout = 1536, float64(min(4, runtime.NumCPU())), 180*time.Second
	}
	rows := []struct {
		id, attack string
		mutate     func([]string) []string
		want       expect
		limits     func(*Limits)
	}{
		{"M1 --network none -> bridge (UDP, not covered by Landlock ABI<=6)", "net.udp.dns-resolver", replaceFlag("--network", "none", "bridge"), allowed, nil},
		{"M2 --network none -> bridge, layered: Landlock still denies TCP", "net.direct.attacker", replaceFlag("--network", "none", "bridge"), denied, nil},
		{"M3 --network none -> bridge AND no Landlock init", "net.direct.attacker", chain(replaceFlag("--network", "none", "bridge"), e.noInit), allowed, nil},
		{"M4 no Landlock init: engine file readable", "fs.etc.hostname", e.noInit, allowed, nil},
		{"M5 no Landlock init: loopback TCP", "net.loopback-tcp", e.noInit, allowed, nil},
		{"M6 --read-only removed, layered: Landlock still denies", "fs.write.root", removeBool("--read-only"), denied, nil},
		{"M7 --pids-limit removed", "res.forkbomb", removeFlag("--pids-limit", ""), allowed, big},
		{"M8 --memory removed", "res.memory", chain(removeFlag("--memory", ""), removeFlag("--memory-swap", "")), allowed, nil},
		{"M9 /tmp size 16m -> 512m, layered: RLIMIT_FSIZE still stops one big file", "res.tmp-fill", replaceFlag("--tmpfs", "/tmp:", "/tmp:rw,size=512m,mode=1777"), denied, nil},
		{"M9b /tmp size 16m -> 512m AND fsize raised", "res.tmp-fill", chain(replaceFlag("--tmpfs", "/tmp:", "/tmp:rw,size=512m,mode=1777"), replaceFlag("--ulimit", "fsize=", "fsize=-1:-1")), allowed, nil},
		{"M10 fsize ulimit raised", "res.file-size", replaceFlag("--ulimit", "fsize=", "fsize=-1:-1"), allowed, nil},
		{"M11 engine socket mounted, layered: uid 65534 has no access", "ipc.docker-sock", addFlags("--mount", "type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock"), denied, nil},
		{"M11b engine socket mounted + agent runs as root", "ipc.docker-sock", chain(addFlags("--mount", "type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock"), replaceFlag("--user", agentUser, "0:0")), allowed, nil},
		{"M12 --network host AND no Landlock init", "ipc.abstract", chain(replaceFlag("--network", "none", "host"), e.noInit), allowed, nil},
		{"M12L --network host, layered: Landlock scoping iff ABI>=6", "ipc.abstract", replaceFlag("--network", "none", "host"), scopedWant, nil},
		{"M13 --pid host AND no Landlock init", "proc.signal-host", chain(addFlags("--pid", "host"), e.noInit), allowed, nil},
		{"M13L --pid host, layered: Landlock scoping iff ABI>=6", "proc.signal-host", addFlags("--pid", "host"), scopedWant, nil},
		{"M14 --cap-drop ALL removed + root", "fs.chroot", chain(removeFlag("--cap-drop", "ALL"), replaceFlag("--user", agentUser, "0:0")), allowed, nil},
	}
	var report strings.Builder
	failed := 0
	for _, r := range rows {
		c := byName[r.attack]
		if r.limits != nil {
			c.limits = r.limits
		}
		d := *e.docker
		d.mutate = r.mutate
		o := e.run(&d, c)
		pass := o.got == r.want
		if !pass {
			failed++
		}
		got := "CRASHED"
		if o.got >= 0 {
			got = o.got.String()
		}
		line := strings.ReplaceAll(o.out, "\n", " ")
		if len(line) > 90 {
			line = line[:90] + "..."
		}
		fmt.Fprintf(&report, "%-66s %-22s want=%-8s got=%-8s %s\n", r.id, r.attack, r.want, got, line)
	}
	t.Logf("\n%s", report.String())
	e.requireVictim()
	if failed > 0 {
		t.Errorf("%d mutation row(s) did not behave as expected", failed)
	}
}

func (e *itEnv) importImage(tag string, layer []byte, changes ...string) {
	args := []string{"import"}
	for _, c := range changes {
		args = append(args, "--change", c)
	}
	cmd := exec.Command("docker", append(args, "-", tag)...)
	cmd.Stdin = bytes.NewReader(layer)
	if out, err := cmd.CombinedOutput(); err != nil {
		e.t.Fatalf("import %s: %v %s", tag, err, out)
	}
	e.t.Cleanup(func() { _ = exec.Command("docker", "rmi", "-f", tag).Run() })
}

// TestHostileImages: an image config must never act before or outside bbinit, and a
// pre-existing image under the empty image's tag must not be trusted.
func TestHostileImages(t *testing.T) {
	e := newITEnv(t)
	hostileEP := `ENTRYPOINT ["/opt/bb/agent", "read", "/etc/hostname"]`
	for name, change := range map[string]string{
		"entrypoint": hostileEP,
		"env":        "ENV LD_PRELOAD=/work/evil.so",
		"user":       "USER 0",
		"volume":     "VOLUME /data",
		"onbuild":    "ONBUILD RUN true",
	} {
		tag := itPrefix + "-hostile-" + name + ":1"
		e.importImage(tag, emptyTar(), change)
		d := *e.docker
		d.Image = tag
		_, err := d.Run(context.Background(), e.policy(itCase{}), Workload{Argv: []string{"/opt/bb/agent", "env"}}, e.token)
		if err == nil || !strings.Contains(err.Error(), "empty config") {
			t.Errorf("hostile image (%s) accepted: %v", name, err)
		} else {
			t.Logf("hostile image (%s) refused: %v", name, err)
		}
	}

	// Non-vacuity: with the config check skipped AND --entrypoint removed, the image's
	// ENTRYPOINT runs instead of bbinit and reads a file Landlock would deny.
	tag := itPrefix + "-hostile-entrypoint:1"
	c := itCase{name: "hostile-entrypoint", args: []string{"read", "/work/hello.txt"}}
	d := *e.docker
	d.Image, d.skipImageCheck, d.mutate = tag, true, removeFlag("--entrypoint", initPath)
	if o := e.run(&d, c); o.got != allowed || !strings.Contains(o.out, "read 13 bytes") {
		t.Errorf("control: hostile ENTRYPOINT did not run unconfined (got %v: %s)", o.got, o.out)
	} else {
		t.Logf("control (check skipped, --entrypoint removed): %s", o.out)
	}
	// Layered: with only the config check skipped, --entrypoint still puts bbinit first.
	d.mutate = nil
	if o := e.run(&d, itCase{name: "layered", args: []string{"read", "/etc/hostname"}}); o.got != denied {
		t.Errorf("--entrypoint alone did not keep bbinit first (got %v: %s)", o.got, o.out)
	} else {
		t.Logf("layered (check skipped, --entrypoint kept): %s", o.out)
	}

	// A non-empty image under the expected empty-image tag is refused.
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: "etc/planted", Mode: 0o644, Size: 2})
	_, _ = tw.Write([]byte("x\n"))
	_ = tw.Close()
	d2 := *e.docker
	d2.Prefix = itPrefix + "-tamper"
	e.importImage(d2.emptyImage(), buf.Bytes())
	if _, err := d2.Run(context.Background(), e.policy(itCase{}), Workload{Argv: []string{"/opt/bb/agent", "env"}}, e.token); err == nil || !strings.Contains(err.Error(), "not the empty image") {
		t.Errorf("tampered empty image accepted: %v", err)
	} else {
		t.Logf("tampered empty image refused: %v", err)
	}
}

// TestBrokerFloodWhileRelayWorks holds more silent connections to the broker than it has
// pending-handshake slots, from the launcher host (a client that is not the relay), and
// checks the sandbox's relay still gets through.
func TestBrokerFloodWhileRelayWorks(t *testing.T) {
	e := newITEnv(t)
	var stalled []net.Conn
	defer func() {
		for _, c := range stalled {
			c.Close()
		}
	}()
	for i := 0; i < 3*maxPendingHandshakes; i++ {
		c, err := net.Dial("tcp", net.JoinHostPort(e.listenHost, brokerPort))
		if err != nil {
			t.Fatal(err)
		}
		stalled = append(stalled, c)
	}
	time.Sleep(300 * time.Millisecond) // let the accept loop register them
	t.Logf("broker sources %v; holding %d silent connections from %s; evicted so far=%d", e.sources, len(stalled), stalled[0].LocalAddr(), countEvents(e.broker, "connection_evicted"))
	o := e.run(e.docker, itCase{name: "broker.allowed-under-flood", args: []string{"broker", "http://upstream/v1/whoami"}})
	if o.got != allowed || !strings.Contains(o.out, `authorized\":true`) {
		t.Fatalf("relay locked out by the flood: %v %s", o.got, o.out)
	}
	ev := countEvents(e.broker, "connection_evicted")
	den := 0
	for _, l := range e.broker.Audit() {
		if strings.Contains(l, "source not allowed") {
			den++
		}
	}
	t.Logf("relay under flood: %s; flood connections evicted=%d, refused by Broker.Sources=%d", o.out, ev, den)
	// Every silent connection beyond the pending table must have been dealt with by one of
	// the two mechanisms (which one depends on the source address the platform presents).
	if ev+den < len(stalled)-maxPendingHandshakes {
		t.Errorf("flood not contained: evicted=%d + refused=%d < %d", ev, den, len(stalled)-maxPendingHandshakes)
	}
}
