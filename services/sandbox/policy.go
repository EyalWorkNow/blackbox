// Package sandbox launches an agent workload inside an isolation boundary that the agent
// does not control (Protected Workspace, docs/security/sandbox.md).
//
// The primary boundary is a Linux container runtime on a Linux kernel. On macOS that kernel
// is a lightweight Linux VM (Apple Virtualization.framework via Colima/Lima), so agent code
// never runs on the macOS kernel. Inside the container a trusted init (cmd/bbinit) applies
// Landlock before the agent's first instruction. All network egress goes through the
// Network broker (Broker), reached only via a Unix socket.
package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Paths inside the sandbox. They are fixed by the launcher, never by the agent.
const (
	WorkspaceDir = "/work"
	TmpDir       = "/tmp"
	BrokerDir    = "/run/bb"
	BrokerSock   = BrokerDir + "/proxy.sock"
	initPath     = "/opt/bb/init"
)

// Mount is one read-only host path made visible to the agent.
type Mount struct {
	Host      string // absolute host path (on macOS: a path the VM shares)
	Container string // absolute path inside the sandbox
}

// Limits are enforced by the kernel (cgroups v2, rlimits) and by the launcher (Timeout).
type Limits struct {
	CPUs       float64       // CPU quota, e.g. 1.0
	MemoryMB   int           // hard memory limit; swap is disabled
	PIDs       int           // max tasks (processes + threads) in the sandbox
	NoFile     int           // RLIMIT_NOFILE
	TmpMB      int           // size of the private /tmp tmpfs
	Timeout    time.Duration // wall-clock limit; the sandbox is killed when it expires
	FileSizeMB int           // RLIMIT_FSIZE: largest single file the agent may write
}

// Policy is everything the agent is allowed. Anything not listed is denied.
type Policy struct {
	Workspace string            // host directory mounted read-write at /work
	ReadOnly  []Mount           // extra read-only paths (toolchain, the agent binary)
	Env       map[string]string // the complete environment; nothing is inherited
	Limits    Limits
	// Egress is enforced by the Broker, which is the only reachable network endpoint.
	// The sandbox itself has no network interface except loopback.
}

// DefaultLimits are conservative values for a coding agent.
func DefaultLimits() Limits {
	return Limits{CPUs: 1, MemoryMB: 512, PIDs: 128, NoFile: 1024, TmpMB: 64, Timeout: 10 * time.Minute, FileSizeMB: 256}
}

// secretEnvKey matches variable names that conventionally carry credentials. The env is
// already built from scratch; this refuses a policy that would hand one in explicitly.
var secretEnvKey = regexp.MustCompile(`(?i)(TOKEN|SECRET|PASSW|PASSWD|CREDENTIAL|API_?KEY|PRIVATE|SESSION|COOKIE|AUTH|^AWS_|^GOOGLE_APPLICATION|^AZURE_|^GH_|^GITHUB_|^SSH_|^GPG_|^DOCKER_|^KUBECONFIG$|^HTTPS?_PROXY$|^ALL_PROXY$|^NO_PROXY$)`)

// reserved env keys are set by the launcher.
var reservedEnv = map[string]bool{"HOME": true, "TMPDIR": true, "BB_PROXY_SOCK": true, "PATH": true}

// sensitiveHost lists host paths that must never be mounted, even read-only.
func sensitiveHost(p string) bool {
	base := filepath.Base(p)
	for _, s := range []string{"docker.sock", "containerd.sock", "podman.sock", "agent.sock", ".ssh", ".gnupg", ".aws", ".kube", ".docker", ".netrc", ".npmrc", ".pypirc", ".git-credentials", "Keychains"} {
		if base == s {
			return true
		}
	}
	for _, s := range []string{"/var/run", "/run", "/private/var/run", "/proc", "/sys", "/dev", "/etc", "/private/etc"} {
		if p == s || strings.HasPrefix(p, s+"/") {
			return true
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		if h, err := filepath.EvalSymlinks(home); err == nil && (p == h || p == home) {
			return true
		}
	}
	return p == "/" || p == "/Users" || p == "/home" || p == "/root"
}

// Validate resolves host paths and refuses anything that could widen the boundary. It
// returns a copy with resolved paths; Run uses only that copy.
func (p Policy) Validate() (Policy, error) {
	var err error
	if p.Workspace, err = hostDir(p.Workspace); err != nil {
		return p, fmt.Errorf("workspace: %w", err)
	}
	if sensitiveHost(p.Workspace) {
		return p, fmt.Errorf("workspace %q is a sensitive host path", p.Workspace)
	}
	used := map[string]bool{WorkspaceDir: true, TmpDir: true, BrokerDir: true, "/opt/bb": true}
	ro := make([]Mount, 0, len(p.ReadOnly))
	for _, m := range p.ReadOnly {
		h, err := filepath.Abs(m.Host)
		if err != nil {
			return p, err
		}
		if h, err = filepath.EvalSymlinks(h); err != nil {
			return p, fmt.Errorf("read-only mount: %w", err)
		}
		fi, err := os.Stat(h)
		if err != nil {
			return p, err
		}
		if !fi.IsDir() && !fi.Mode().IsRegular() {
			// Sockets, devices and FIFOs are IPC endpoints to the host (docker.sock, ssh-agent).
			return p, fmt.Errorf("read-only mount %q is not a regular file or directory", m.Host)
		}
		if sensitiveHost(h) {
			return p, fmt.Errorf("read-only mount %q is a sensitive host path", m.Host)
		}
		if rel, err := filepath.Rel(h, p.Workspace); err == nil && !strings.HasPrefix(rel, "..") {
			return p, fmt.Errorf("read-only mount %q contains the workspace", m.Host)
		}
		c := path.Clean(m.Container)
		if !path.IsAbs(c) || c == "/" || used[c] || strings.HasPrefix(c, "/proc") || strings.HasPrefix(c, "/sys") || strings.HasPrefix(c, "/dev") || strings.HasPrefix(c, BrokerDir) || strings.HasPrefix(c, WorkspaceDir+"/") {
			return p, fmt.Errorf("read-only mount target %q not allowed", m.Container)
		}
		if strings.ContainsAny(h+c, ",\n\x00") {
			return p, fmt.Errorf("mount path %q contains a reserved character", h)
		}
		used[c] = true
		ro = append(ro, Mount{Host: h, Container: c})
	}
	p.ReadOnly = ro
	env := make(map[string]string, len(p.Env))
	for k, v := range p.Env {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.ContainsRune(v, 0) {
			return p, fmt.Errorf("invalid env key %q", k)
		}
		if reservedEnv[k] {
			return p, fmt.Errorf("env %q is set by the launcher", k)
		}
		if secretEnvKey.MatchString(k) {
			return p, fmt.Errorf("env %q looks like a credential; credentials are injected by the broker, never passed to the agent", k)
		}
		env[k] = v
	}
	p.Env = env
	l := p.Limits
	if l.CPUs <= 0 || l.MemoryMB < 16 || l.PIDs < 4 || l.NoFile < 16 || l.TmpMB < 1 || l.Timeout <= 0 || l.FileSizeMB < 1 {
		return p, errors.New("every limit must be set (no unlimited defaults)")
	}
	return p, nil
}

func hostDir(p string) (string, error) {
	a, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	r, err := filepath.EvalSymlinks(a)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(r)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("%q is not a directory", p)
	}
	if strings.ContainsAny(r, ",\n\x00") {
		return "", fmt.Errorf("path %q contains a reserved character", r)
	}
	return r, nil
}

// ReadWorkspaceFile reads a file the agent produced, without following any symlink or ".."
// out of the workspace (the host side is the confused deputy, not the sandbox).
func ReadWorkspaceFile(workspace, name string) ([]byte, error) {
	root, err := os.OpenRoot(workspace)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.ReadFile(name)
}
