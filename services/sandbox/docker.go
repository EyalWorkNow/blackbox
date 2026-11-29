package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"runtime"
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
	Roots        Roots  // allowed host roots for the workspace and read-only mounts
	// AllowLandlockBelowABI4 lets bbinit start on kernels without Landlock TCP rules
	// (ABI 1-3). Off by default: bbinit then refuses to start the agent.
	AllowLandlockBelowABI4 bool

	mutate         func(agentArgs []string) []string // tests only: remove one restriction
	skipImageCheck bool                              // tests only: show what the image check stops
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
	return d.dockerEnv(ctx, nil, args...)
}

// dockerEnv runs the CLI with extra environment variables. Values passed this way (the
// session token) never appear in any process's argv.
func (d *Docker) dockerEnv(ctx context.Context, env []string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, d.bin(), args...)
	if env != nil {
		cmd.Env = append(os.Environ(), env...)
	}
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

func emptyTar() []byte {
	var buf bytes.Buffer
	_ = tar.NewWriter(&buf).Close()
	return buf.Bytes()
}

// emptyLayer is the diff ID of a layer with no files (the tar end-of-archive marker).
func emptyLayer() string {
	h := sha256.Sum256(emptyTar())
	return "sha256:" + hex.EncodeToString(h[:])
}

// imageConfig is the part of an image's config that could run or change anything before
// bbinit applies Landlock, or outside it.
type imageConfig struct {
	ID     string `json:"Id"`
	Config struct {
		User        string
		Env         []string
		Entrypoint  []string
		Cmd         []string
		Volumes     map[string]any
		Healthcheck any
		OnBuild     []string
		Shell       []string
	}
	RootFS struct{ Layers []string }
}

// checkImage refuses an image whose config would act before or outside bbinit: an
// entrypoint, healthcheck, user, env, volumes, onbuild or shell. --entrypoint and
// --no-healthcheck override two of these anyway; refusing them is the second layer. When
// wantEmpty is set the image must also consist of exactly the empty layer, so a
// pre-existing image under the expected tag cannot smuggle files in.
// It returns the image ID from that same inspect; containers are started by that ID, so a
// tag re-pointed after the check cannot substitute another image.
func (d *Docker) checkImage(ctx context.Context, img string, wantEmpty, check bool) (string, error) {
	out, err := d.docker(ctx, "image", "inspect", "--format", "{{json .}}", img)
	if err != nil {
		return "", err
	}
	var c imageConfig
	if err := json.Unmarshal(out, &c); err != nil {
		return "", err
	}
	if !strings.HasPrefix(c.ID, "sha256:") {
		return "", fmt.Errorf("image %s: unexpected ID %q", img, c.ID)
	}
	if !check {
		return c.ID, nil
	}
	k := c.Config
	if k.User != "" || len(k.Env) > 0 || len(k.Entrypoint) > 0 || len(k.Volumes) > 0 || k.Healthcheck != nil || len(k.OnBuild) > 0 || len(k.Shell) > 0 {
		return "", fmt.Errorf("image %s: config sets user/env/entrypoint/volumes/healthcheck/onbuild/shell; the sandbox image must have an empty config", img)
	}
	if wantEmpty && !reflect.DeepEqual(c.RootFS.Layers, []string{emptyLayer()}) {
		return "", fmt.Errorf("image %s is not the empty image (layers %v); refusing it", img, c.RootFS.Layers)
	}
	return c.ID, nil
}

// ensureEmptyImage imports an image with no files at all, so the agent sees only what the
// policy mounts. It needs no registry and no third-party base image. An existing image
// under the tag is used only if it is exactly that.
func (d *Docker) ensureEmptyImage(ctx context.Context) (string, error) {
	if _, err := d.docker(ctx, "image", "inspect", d.emptyImage()); err == nil {
		return d.checkImage(ctx, d.emptyImage(), true, true)
	}
	buf := bytes.NewReader(emptyTar())
	cmd := exec.CommandContext(ctx, d.bin(), "import", "-", d.emptyImage())
	cmd.Stdin = buf
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("docker import: %w: %s", err, out)
	}
	return d.checkImage(ctx, d.emptyImage(), true, true)
}

func randomID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// agentArgs is the complete `docker run` for the agent. Every line is a restriction the
// adversarial suite exercises (services/sandbox/sandbox_integration_test.go).
// images are the checked image IDs a run uses.
type images struct{ agent, empty string }

func (d *Docker) agentArgs(p Policy, w Workload, name, vol string, img images) []string {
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
	// bbinit is always the entrypoint, so nothing from the image runs before Landlock, and
	// no healthcheck process runs outside it.
	a = append(a, "--no-healthcheck", "--entrypoint", initPath, img.agent)
	// Landlock: read+exec on the declared read-only paths, read-write on /work and /tmp.
	// /proc is the sandbox's own (PID namespace); /dev entries are the harmless ones.
	if d.AllowLandlockBelowABI4 {
		a = append(a, "--min-abi", "1")
	}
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

// relayArgs passes BB_SESSION by name only; the value comes from the CLI's environment.
func (d *Docker) relayArgs(name, vol string, img images) []string {
	a := []string{"run", "-d", "--name", name, "--label", "blackbox.sandbox=relay",
		"--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true",
		"--user", relayUID + ":" + relayUID, "--pids-limit", "64", "--memory", "64m", "--memory-swap", "64m",
		"--mount", "type=volume,src=" + vol + ",dst=" + BrokerDir + ",volume-nocopy",
		"--mount", "type=bind,src=" + d.RelayBinary + ",dst=/opt/bb/fwd,readonly",
		"--env", "BB_SESSION",
		"--no-healthcheck", "--entrypoint", "/opt/bb/fwd",
	}
	return append(a, img.empty, "-listen", BrokerSock, "-target", d.BrokerTarget)
}

// Run executes w under p and always removes what it created. token is the broker session
// token (Broker.Serve); the relay presents it, the agent never sees it.
func (d *Docker) Run(ctx context.Context, p Policy, w Workload, token string) (*Result, error) {
	if d.Prefix == "" || d.InitBinary == "" || d.RelayBinary == "" || d.BrokerTarget == "" || token == "" || len(w.Argv) == 0 {
		return nil, errors.New("sandbox: Prefix, InitBinary, RelayBinary, BrokerTarget, token and Argv are required")
	}
	orig := p
	p, img, err := d.validate(ctx, orig)
	if err != nil {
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
	if _, err := d.dockerEnv(ctx, []string{"BB_SESSION=" + token}, d.relayArgs(relay, vol, img)...); err != nil {
		return nil, err
	}
	if err := d.waitReady(ctx, relay); err != nil {
		return nil, err
	}
	// Validate again immediately before the agent container is created, and refuse if
	// anything changed. A residual window remains between this check and runc's mounts.
	if p2, img2, err := d.validate(ctx, orig); err != nil || !reflect.DeepEqual(p, p2) || img2 != img {
		return nil, fmt.Errorf("policy changed or became invalid before start: %v", err)
	}

	runCtx, cancel := context.WithTimeout(ctx, p.Limits.Timeout)
	defer cancel()
	cmd := exec.Command(d.bin(), d.agentArgs(p, w, agent, vol, img)...)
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
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			// The engine did not stop the container; stop waiting on the CLI, then report.
			_ = cmd.Process.Kill()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
			}
			return res, fmt.Errorf("sandbox %s did not stop after the timeout; cleanup was attempted", agent)
		}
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

// validate checks the launcher config, the binaries it mounts, the image and the policy.
func (d *Docker) validate(ctx context.Context, p Policy) (Policy, images, error) {
	var img images
	if runtime.GOOS == "windows" {
		// Path, permission and owner checks are POSIX-only; there is no Windows backend.
		return p, img, errors.New("sandbox: no Windows launcher backend (ADR-0012: design only)")
	}
	for _, b := range []string{d.InitBinary, d.RelayBinary} {
		if err := validateBinary(b, d.Roots); err != nil {
			return p, img, err
		}
	}
	var err error
	if img.empty, err = d.ensureEmptyImage(ctx); err != nil {
		return p, img, err
	}
	img.agent = img.empty
	if d.Image != "" {
		if img.agent, err = d.checkImage(ctx, d.Image, false, !d.skipImageCheck); err != nil {
			return p, img, err
		}
	}
	p, err = p.Validate(d.Roots)
	return p, img, err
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
