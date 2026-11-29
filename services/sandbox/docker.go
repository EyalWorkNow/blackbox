package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

// UIDs inside the sandbox. The agent and the relay never share a uid.
const (
	agentUser = "65534:65534"
	relayUID  = "65533"
)

// Docker runs workloads with a Docker-compatible engine. On Linux the engine is local; on
// macOS it is the engine inside a Colima/Lima VM (Virtualization.framework), so every
// container, including the agent's, runs on the VM's Linux kernel.
type Docker struct {
	Bin          string // docker CLI; default "docker"
	Prefix       string // name prefix for containers, volumes and the base image
	Image        string // agent image; "" = an empty image (only the mounted binaries exist)
	InitBinary   string // host path of a linux build of cmd/bbinit
	RelayBinary  string // host path of a linux build of cmd/bbfwd
	BrokerTarget string // broker address as dialled from a bridge container (ip:port)
	OCIRuntime   string // optional OCI runtime, e.g. "runsc" (gVisor); "" = engine default

	mutate func(agentArgs []string) []string // tests only: remove one restriction
}

// Workload is what runs inside. Argv[0] is a path inside the sandbox.
type Workload struct{ Argv []string }

// Result of one sandboxed run.
type Result struct {
	ExitCode  int
	OOMKilled bool
	TimedOut  bool
	Output    []byte // stdout+stderr, capped at 1 MiB
}

func (d *Docker) bin() string {
	if d.Bin == "" {
		return "docker"
	}
	return d.Bin
}

func (d *Docker) docker(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, d.bin(), args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if err != nil {
		return out.Bytes(), fmt.Errorf("docker %s: %w: %s", args[0], err, strings.TrimSpace(out.String()))
	}
	return out.Bytes(), nil
}

// Mechanism describes the boundary actually in force, for audit and UI (ISO-7).
func (d *Docker) Mechanism(ctx context.Context) (string, error) {
	out, err := d.docker(ctx, "info", "--format", "{{.OperatingSystem}} | kernel {{.KernelVersion}} | runtime {{.DefaultRuntime}} | cgroup v{{.CgroupVersion}}")
	if err != nil {
		return "", err
	}
	rt := ""
	if d.OCIRuntime != "" {
		rt = " | OCI runtime override " + d.OCIRuntime
	}
	return "container (" + strings.TrimSpace(string(out)) + rt + ") + Landlock init", nil
}

func (d *Docker) emptyImage() string { return d.Prefix + "-empty:1" }

// ensureEmptyImage imports an image with no files at all, so the agent sees only what the
// policy mounts. It needs no registry and no third-party base image.
func (d *Docker) ensureEmptyImage(ctx context.Context) error {
	if _, err := d.docker(ctx, "image", "inspect", d.emptyImage()); err == nil {
		return nil
	}
	var buf bytes.Buffer
	if err := tar.NewWriter(&buf).Close(); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, d.bin(), "import", "-", d.emptyImage())
	cmd.Stdin = &buf
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("docker import: %w: %s", err, out)
	}
	return nil
}

func randomID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// agentArgs is the complete `docker run` for the agent. Every line is a restriction the
// adversarial suite exercises (services/sandbox/sandbox_integration_test.go).
func (d *Docker) agentArgs(p Policy, w Workload, name, vol string) []string {
	l := p.Limits
	a := []string{"run", "--name", name, "--label", "blackbox.sandbox=agent",
		"--network", "none", // no interface except loopback: no direct IP, DNS or IPv6 egress
		"--ipc", "none", // no shared SysV IPC or /dev/shm
		"--cgroupns", "private",
		"--read-only", // root filesystem is read-only
		"--tmpfs", fmt.Sprintf("%s:rw,nosuid,nodev,noexec,size=%dm,mode=1777", TmpDir, l.TmpMB),
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges=true",
		"--user", agentUser,
		"--pids-limit", strconv.Itoa(l.PIDs),
		"--memory", fmt.Sprintf("%dm", l.MemoryMB),
		"--memory-swap", fmt.Sprintf("%dm", l.MemoryMB), // no swap
		"--cpus", strconv.FormatFloat(l.CPUs, 'f', 2, 64),
		"--ulimit", fmt.Sprintf("nofile=%d:%d", l.NoFile, l.NoFile),
		"--ulimit", fmt.Sprintf("fsize=%d:%d", int64(l.FileSizeMB)<<20, int64(l.FileSizeMB)<<20),
		"--ulimit", "core=0:0",
		"--mount", "type=bind,src=" + p.Workspace + ",dst=" + WorkspaceDir,
		"--mount", "type=bind,src=" + d.InitBinary + ",dst=" + initPath + ",readonly",
		"--mount", "type=volume,src=" + vol + ",dst=" + BrokerDir + ",readonly,volume-nocopy",
		"--workdir", WorkspaceDir,
		"--env", "PATH=/opt/bb:/usr/local/bin:/usr/bin:/bin",
		"--env", "HOME=" + WorkspaceDir,
		"--env", "TMPDIR=" + TmpDir,
		"--env", "BB_PROXY_SOCK=" + BrokerSock,
	}
	for _, m := range p.ReadOnly {
		a = append(a, "--mount", "type=bind,src="+m.Host+",dst="+m.Container+",readonly")
	}
	keys := make([]string, 0, len(p.Env))
	for k := range p.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a = append(a, "--env", k+"="+p.Env[k])
	}
	if d.OCIRuntime != "" {
		a = append(a, "--runtime", d.OCIRuntime)
	}
	img := d.Image
	if img == "" {
		img = d.emptyImage()
	}
	a = append(a, img, initPath)
	// Landlock: read+exec on the declared read-only paths, read-write on /work and /tmp.
	// /proc is the sandbox's own (PID namespace); /dev entries are the harmless ones.
	for _, m := range p.ReadOnly {
		a = append(a, "--ro", m.Container)
	}
	a = append(a, "--ro", initPath, "--ro", "/proc", "--ro", "/dev/urandom", "--ro", "/dev/zero",
		"--rw", "/dev/null", "--rw", WorkspaceDir, "--rw", TmpDir, "--")
	a = append(a, w.Argv...)
	if d.mutate != nil {
		a = d.mutate(a)
	}
	return a
}

func (d *Docker) relayArgs(name, vol, token string) []string {
	a := []string{"run", "-d", "--name", name, "--label", "blackbox.sandbox=relay",
		"--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true",
		"--user", relayUID + ":" + relayUID, "--pids-limit", "64", "--memory", "64m", "--memory-swap", "64m",
		"--mount", "type=volume,src=" + vol + ",dst=" + BrokerDir + ",volume-nocopy",
		"--mount", "type=bind,src=" + d.RelayBinary + ",dst=/opt/bb/fwd,readonly",
		"--env", "BB_SESSION=" + token,
	}
	return append(a, d.emptyImage(), "/opt/bb/fwd", "-listen", BrokerSock, "-target", d.BrokerTarget)
}

// Run executes w under p and always removes what it created. token is the broker session
// token (Broker.Serve); the relay presents it, the agent never sees it.
func (d *Docker) Run(ctx context.Context, p Policy, w Workload, token string) (*Result, error) {
	if d.Prefix == "" || d.InitBinary == "" || d.RelayBinary == "" || d.BrokerTarget == "" || token == "" || len(w.Argv) == 0 {
		return nil, errors.New("sandbox: Prefix, InitBinary, RelayBinary, BrokerTarget, token and Argv are required")
	}
	p, err := p.Validate()
	if err != nil {
		return nil, err
	}
	if err := d.ensureEmptyImage(ctx); err != nil {
		return nil, err
	}
	id := d.Prefix + "-" + randomID()
	agent, relay, vol := id, id+"-relay", id+"-sock"
	cleanup := func() {
		c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, _ = d.docker(c, "rm", "-f", agent, relay)
		_, _ = d.docker(c, "volume", "rm", "-f", vol)
	}
	defer cleanup()

	if _, err := d.docker(ctx, "volume", "create", "--driver", "local", "--opt", "type=tmpfs", "--opt", "device=tmpfs",
		"--opt", "o=size=1m,uid="+relayUID+",gid="+relayUID+",mode=0755", vol); err != nil {
		return nil, err
	}
	if _, err := d.docker(ctx, d.relayArgs(relay, vol, token)...); err != nil {
		return nil, err
	}
	if err := d.waitReady(ctx, relay); err != nil {
		return nil, err
	}

	runCtx, cancel := context.WithTimeout(ctx, p.Limits.Timeout)
	defer cancel()
	cmd := exec.Command(d.bin(), d.agentArgs(p, w, agent, vol)...)
	out := &capped{max: 1 << 20}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	res := &Result{}
	select {
	case <-done:
	case <-runCtx.Done():
		res.TimedOut = true
		k, kc := context.WithTimeout(context.Background(), 15*time.Second)
		_, _ = d.docker(k, "kill", agent)
		kc()
		<-done
	}
	res.Output = out.buf.Bytes()
	st, err := d.docker(ctx, "inspect", "--format", "{{json .State}}", agent)
	if err != nil {
		return res, fmt.Errorf("%w (agent output: %s)", err, bytes.TrimSpace(res.Output))
	}
	var s struct {
		ExitCode  int
		OOMKilled bool
	}
	if err := json.Unmarshal(st, &s); err != nil {
		return res, err
	}
	res.ExitCode, res.OOMKilled = s.ExitCode, s.OOMKilled
	return res, nil
}

func (d *Docker) waitReady(ctx context.Context, relay string) error {
	for i := 0; i < 100; i++ {
		out, _ := d.docker(ctx, "logs", relay)
		if bytes.Contains(out, []byte("bbfwd ready")) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	out, _ := d.docker(ctx, "logs", relay)
	return fmt.Errorf("broker relay did not start: %s", out)
}

type capped struct {
	buf bytes.Buffer
	max int
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); room > 0 {
		if len(p) > room {
			c.buf.Write(p[:room])
		} else {
			c.buf.Write(p)
		}
	}
	return len(p), nil
}
