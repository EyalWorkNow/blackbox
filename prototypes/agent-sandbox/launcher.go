package sbx

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
)

// Spec describes one Protected Workspace child.
type Spec struct {
	Workspace string   // the only read-write directory
	Exe       string   // absolute path of the program to run (must be a regular file)
	Args      []string // argv[1:]
	ProxySock string   // Unix socket of the Network broker (outside Workspace)
	// ReadOnly lists extra read-only paths (e.g. a toolchain). Keep it minimal.
	ReadOnly []string
}

// ChildProxyPath is where the child finds the broker socket.
// On macOS it is the real path (Seatbelt filters on it); on Linux it is bind-mounted.
func (s Spec) ChildProxyPath() string { return childProxyPath(s) }

// ChildWorkspace is the workspace path as seen by the child.
func (s Spec) ChildWorkspace() string { return childWorkspace(s) }

func (s Spec) validate() (Spec, error) {
	var err error
	if s.Workspace, err = realDir(s.Workspace); err != nil {
		return s, err
	}
	if s.Exe, err = filepath.EvalSymlinks(s.Exe); err != nil {
		return s, err
	}
	if fi, err := os.Stat(s.Exe); err != nil || !fi.Mode().IsRegular() {
		return s, errors.New("exe must be a regular file")
	}
	if s.ProxySock, err = filepath.Abs(s.ProxySock); err != nil {
		return s, err
	}
	if d, err := realDir(filepath.Dir(s.ProxySock)); err == nil {
		s.ProxySock = filepath.Join(d, filepath.Base(s.ProxySock))
	} else {
		return s, err
	}
	if rel, err := filepath.Rel(s.Workspace, s.ProxySock); err == nil && !startsWithDotDot(rel) {
		return s, errors.New("broker socket must live outside the workspace")
	}
	for i, p := range s.ReadOnly {
		if s.ReadOnly[i], err = filepath.EvalSymlinks(p); err != nil {
			return s, err
		}
	}
	return s, nil
}

func startsWithDotDot(rel string) bool {
	return rel == ".." || len(rel) > 2 && rel[:3] == ".."+string(filepath.Separator)
}

func realDir(p string) (string, error) {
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
		return "", errors.New(p + " is not a directory")
	}
	return r, nil
}

// Command returns the sandboxed command. The environment is built from scratch: nothing
// from the launcher's environment (tokens, HOME, SSH_AUTH_SOCK, proxies) is inherited.
func Command(s Spec) (*exec.Cmd, error) {
	s, err := s.validate()
	if err != nil {
		return nil, err
	}
	cmd, err := platformCommand(s)
	if err != nil {
		return nil, err
	}
	cmd.Env = []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + childWorkspace(s),
		"TMPDIR=" + childWorkspace(s),
		"BB_PROXY_SOCK=" + childProxyPath(s),
		"LANG=C",
	}
	cmd.Dir = s.Workspace
	return cmd, nil
}

// Unconfined returns the same child without any sandbox. Used only by tests as a negative
// control, to prove the probes are capable of the attacks the sandbox must stop.
func Unconfined(s Spec) (*exec.Cmd, error) {
	s, err := s.validate()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(s.Exe, s.Args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + s.Workspace, "BB_PROXY_SOCK=" + s.ProxySock}
	cmd.Dir = s.Workspace
	return cmd, nil
}

const (
	sandboxExec = "/usr/bin/sandbox-exec" // macOS
	bwrap       = "bwrap"                 // Linux
)
