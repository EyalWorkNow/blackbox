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
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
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

// Roots is the launcher's allowlist: a workspace must be strictly inside a Workspace root
// and every read-only mount strictly inside a ReadOnly root. Roots are trusted launcher
// configuration (e.g. a dedicated per-user sandbox directory), never agent input.
type Roots struct {
	Workspace []string
	ReadOnly  []string
}

// DefaultLimits are conservative values for a coding agent.
func DefaultLimits() Limits {
	return Limits{CPUs: 1, MemoryMB: 512, PIDs: 128, NoFile: 1024, TmpMB: 64, Timeout: 10 * time.Minute, FileSizeMB: 256}
}

// secretEnvKey matches variable names that conventionally carry credentials, and
// secretEnvValue values that look like well-known credential formats. Both are heuristics
// (names and formats outside the lists pass); the real control is that credentials are
// injected by the broker and the env is built from scratch.
var (
	secretEnvKey   = regexp.MustCompile(`(?i)(TOKEN|SECRET|PASSW|CREDENTIAL|API_?KEY|ACCESS_?KEY|PRIVATE|SESSION|COOKIE|AUTH|BEARER|JWT|_PAT$|_KEY$|^KEY$|CERT|PGPASS|_DSN$|DATABASE_URL|CONN(ECTION)?_?STR|WEBHOOK|OAUTH|SIGNING|^AWS_|^GOOGLE_APPLICATION|^AZURE_|^GH_|^GITHUB_|^GITLAB_|^NPM_|^PYPI_|^TWINE_|^ANTHROPIC_|^OPENAI_|^SLACK_|^SSH_|^GPG_|^DOCKER_|^KUBECONFIG$|^HTTPS?_PROXY$|^ALL_PROXY$|^NO_PROXY$)`)
	secretEnvValue = regexp.MustCompile(`(ghp_|gho_|ghs_|ghu_|github_pat_|glpat-|xox[abposr]-|sk-[A-Za-z0-9_-]{16,}|sk_live_|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|-----BEGIN|eyJ[A-Za-z0-9_-]{10,}\.)`)
)

// reserved env keys are set by the launcher.
var reservedEnv = map[string]bool{"HOME": true, "TMPDIR": true, "BB_PROXY_SOCK": true, "PATH": true}

// sensitiveNames may not appear as any path component below a root (compared
// case-insensitively: macOS APFS is case-insensitive by default).
var sensitiveNames = []string{".ssh", ".gnupg", ".aws", ".azure", ".gcloud", ".kube", ".docker", ".colima", ".lima", ".claude", ".codex",
	".config", ".local", "Library", "Keychains", ".netrc", ".npmrc", ".pypirc", ".git-credentials", ".bash_history", ".zsh_history",
	".history", ".psql_history", ".python_history", "docker.sock", "containerd.sock", "podman.sock"}

// forbiddenRoot is refused as a root itself (too broad to be a sandbox area).
func forbiddenRoot(p string) bool {
	switch p {
	case "/", "/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/var", "/private/var", "/Users", "/home", "/root", "/etc", "/private/etc", "/var/lib/docker", "/Volumes":
		return true
	}
	for _, d := range []string{os.TempDir(), userHome()} {
		if d == "" {
			continue
		}
		d = filepath.Clean(d)
		r, _ := filepath.EvalSymlinks(d)
		if samePath(p, d) || samePath(p, r) {
			return true
		}
	}
	return false
}

func userHome() string { h, _ := os.UserHomeDir(); return h }

func foldCase() bool { return runtime.GOOS == "darwin" || runtime.GOOS == "windows" }

func samePath(a, b string) bool {
	if foldCase() {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// below returns p relative to root if p is strictly inside root.
func below(root, p string) (string, bool) {
	if len(p) <= len(root)+1 || !samePath(p[:len(root)], root) || p[len(root)] != filepath.Separator {
		return "", false
	}
	return p[len(root)+1:], true
}

func resolveRoots(rs []string) ([]string, error) {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		if !filepath.IsAbs(r) {
			return nil, fmt.Errorf("root %q must be absolute", r)
		}
		rr, err := filepath.EvalSymlinks(filepath.Clean(r))
		if err != nil {
			return nil, fmt.Errorf("root %q: %w", r, err)
		}
		if forbiddenRoot(filepath.Clean(r)) || forbiddenRoot(rr) {
			return nil, fmt.Errorf("root %q is too broad (/, /tmp, home, /Users, …)", r)
		}
		out = append(out, rr, filepath.Clean(r))
	}
	return out, nil
}

// resolveUnder maps p to a real path strictly inside one of roots (given as pairs of
// resolved, configured). No component below the root may be a symlink (Lstat walk) or a
// sensitive name, and the path may contain no reserved characters.
func resolveUnder(roots []string, p string) (string, error) {
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("path %q must be absolute", p)
	}
	p = filepath.Clean(p)
	if strings.ContainsAny(p, ",\n\r\x00\\") && runtime.GOOS != "windows" {
		return "", fmt.Errorf("path %q contains a reserved character", p)
	}
	for i := 0; i+1 < len(roots); i += 2 {
		resolved := roots[i]
		var rel string
		var ok bool
		for _, r := range []string{roots[i], roots[i+1]} {
			if rel, ok = below(r, p); ok {
				break
			}
		}
		if !ok {
			continue
		}
		cur := resolved
		for _, c := range strings.Split(rel, string(filepath.Separator)) {
			for _, s := range sensitiveNames {
				if strings.EqualFold(c, s) {
					return "", fmt.Errorf("path %q contains the sensitive component %q", p, c)
				}
			}
			cur = filepath.Join(cur, c)
			fi, err := os.Lstat(cur)
			if err != nil {
				return "", err
			}
			if fi.Mode()&fs.ModeSymlink != 0 {
				return "", fmt.Errorf("path %q has a symlink component %q", p, cur)
			}
		}
		return cur, nil
	}
	return "", fmt.Errorf("path %q is not strictly inside an allowed root", p)
}

// maxScanEntries bounds the content scan of mounts. A tree larger than this is refused
// rather than mounted unverified.
const maxScanEntries = 100000

// scanSpecial refuses trees containing sockets, devices or FIFOs. A Unix socket inode in a
// bind-mounted tree is reachable from inside the sandbox (connect() works across mount
// namespaces), so a host listener there would be an IPC channel out of the sandbox.
func scanSpecial(root string) error {
	n := 0
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if n++; n > maxScanEntries {
			return fmt.Errorf("%q has more than %d entries; refusing to mount it unverified", root, maxScanEntries)
		}
		t := d.Type()
		if t&(fs.ModeSocket|fs.ModeDevice|fs.ModeCharDevice|fs.ModeNamedPipe|fs.ModeIrregular) != 0 {
			return fmt.Errorf("%q contains a socket, device or FIFO (%s)", root, p)
		}
		return nil
	})
}

// Validate resolves host paths against roots and refuses anything that could widen the
// boundary. It returns a copy with resolved paths; Run uses only that copy and validates
// again right before starting the container (residual TOCTOU: docs/security/sandbox.md §5).
func (p Policy) Validate(roots Roots) (Policy, error) {
	wsRoots, err := resolveRoots(roots.Workspace)
	if err != nil {
		return p, err
	}
	roRoots, err := resolveRoots(roots.ReadOnly)
	if err != nil {
		return p, err
	}
	if p.Workspace, err = resolveUnder(wsRoots, p.Workspace); err != nil {
		return p, fmt.Errorf("workspace: %w", err)
	}
	if fi, err := os.Lstat(p.Workspace); err != nil || !fi.IsDir() {
		return p, fmt.Errorf("workspace %q is not a directory", p.Workspace)
	}
	if err := scanSpecial(p.Workspace); err != nil {
		return p, fmt.Errorf("workspace: %w", err)
	}
	used := map[string]bool{WorkspaceDir: true, TmpDir: true, BrokerDir: true, "/opt/bb": true}
	ro := make([]Mount, 0, len(p.ReadOnly))
	for _, m := range p.ReadOnly {
		h, err := resolveUnder(roRoots, m.Host)
		if err != nil {
			return p, fmt.Errorf("read-only mount: %w", err)
		}
		fi, err := os.Lstat(h)
		if err != nil {
			return p, err
		}
		if !fi.IsDir() && !fi.Mode().IsRegular() {
			return p, fmt.Errorf("read-only mount %q is not a regular file or directory", m.Host)
		}
		if fi.IsDir() {
			if err := scanSpecial(h); err != nil {
				return p, fmt.Errorf("read-only mount: %w", err)
			}
		}
		if _, in := below(h, p.Workspace); in || samePath(h, p.Workspace) {
			return p, fmt.Errorf("read-only mount %q contains the workspace", m.Host)
		}
		if _, in := below(p.Workspace, h); in {
			return p, fmt.Errorf("read-only mount %q is inside the workspace (the agent could replace it)", m.Host)
		}
		c := path.Clean(m.Container)
		if !path.IsAbs(c) || c == "/" || used[c] || strings.HasPrefix(c, "/proc") || strings.HasPrefix(c, "/sys") || strings.HasPrefix(c, "/dev") || strings.HasPrefix(c, BrokerDir) || strings.HasPrefix(c, WorkspaceDir+"/") || strings.ContainsAny(c, ",\n\x00") {
			return p, fmt.Errorf("read-only mount target %q not allowed", m.Container)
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
		if secretEnvKey.MatchString(k) || secretEnvValue.MatchString(v) {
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

// validateBinary checks a host binary the launcher mounts into the sandbox (bbinit, bbfwd):
// an absolute path without symlinks, a regular file owned by the launcher's user and not
// writable by group or others, and outside every workspace root.
func validateBinary(p string, roots Roots) error {
	if !filepath.IsAbs(p) || strings.ContainsAny(p, ",\n\x00") {
		return fmt.Errorf("binary %q: must be absolute without reserved characters", p)
	}
	if r, err := filepath.EvalSymlinks(p); err != nil || r != filepath.Clean(p) {
		return fmt.Errorf("binary %q: path must not contain symlinks", p)
	}
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("binary %q: must be a regular file not writable by group/others", p)
	}
	if err := ownedByMe(fi, false); err != nil {
		return fmt.Errorf("binary %q: %w", p, err)
	}
	// Every parent directory must be owned by the launcher or root and not writable by
	// group/others unless sticky (like /tmp), or someone else could swap the binary.
	for d := filepath.Dir(p); ; d = filepath.Dir(d) {
		di, err := os.Lstat(d)
		if err != nil {
			return err
		}
		if err := ownedByMe(di, true); err != nil {
			return fmt.Errorf("binary %q: parent %q: %w", p, d, err)
		}
		if di.Mode().Perm()&0o022 != 0 && di.Mode()&fs.ModeSticky == 0 {
			return fmt.Errorf("binary %q: parent %q is writable by group/others without the sticky bit", p, d)
		}
		if d == filepath.Dir(d) {
			break
		}
	}
	wr, _ := resolveRoots(roots.Workspace)
	for _, r := range wr {
		if _, in := below(r, p); in {
			return fmt.Errorf("binary %q is inside a workspace root", p)
		}
	}
	return nil
}

// maxWorkspaceRead caps ReadWorkspaceFile.
const maxWorkspaceRead = 64 << 20

// ReadWorkspaceFile reads a file the agent produced. It never follows a symlink or ".." out
// of the workspace, never blocks on a FIFO (O_NONBLOCK, then fstat must say regular file)
// and reads at most 64 MiB. Other host-side hazards of agent-written trees (git hooks,
// fsmonitor, .envrc, editor configs) are listed in docs/security/sandbox.md §5.
func ReadWorkspaceFile(workspace, name string) ([]byte, error) {
	root, err := os.OpenRoot(workspace)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", name)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxWorkspaceRead+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxWorkspaceRead {
		return nil, fmt.Errorf("%q is larger than %d bytes", name, maxWorkspaceRead)
	}
	return b, nil
}
