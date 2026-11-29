package sbx

import (
	"os/exec"
	"path/filepath"
)

// Linux mechanism: Bubblewrap (bwrap). Unprivileged user + mount + net + pid + ipc + uts
// namespaces; an empty mount tree with only the declared paths bound in; a network
// namespace with loopback only, so the broker is reachable solely through its bind-mounted
// Unix socket. Production would add a seccomp filter (bwrap --seccomp) and Landlock; see
// docs/security/agent-isolation.md §4.

const (
	linuxWorkspace = "/work"
	linuxSock      = "/run/bb/proxy.sock"
	linuxExe       = "/opt/bb/agent"
)

func childProxyPath(Spec) string { return linuxSock }
func childWorkspace(Spec) string { return linuxWorkspace }

// BwrapArgs is exported so tests and docs can show it verbatim.
func BwrapArgs(s Spec) []string {
	a := []string{
		"--unshare-all", // user, ipc, pid, net, uts, cgroup
		"--die-with-parent",
		"--new-session", // CVE-2017-5226: no TIOCSTI into the launcher's terminal
		"--cap-drop", "ALL",
		"--ro-bind", "/usr", "/usr",
		"--symlink", "usr/bin", "/bin",
		"--symlink", "usr/lib", "/lib",
		"--proc", "/proc",
		"--dev", "/dev",
		"--tmpfs", "/tmp",
		"--dir", "/run/bb",
		"--ro-bind", s.Exe, linuxExe,
		"--bind", s.ProxySock, linuxSock,
		"--bind", s.Workspace, linuxWorkspace,
		"--chdir", linuxWorkspace,
	}
	if _, err := filepath.EvalSymlinks("/lib64"); err == nil {
		a = append(a, "--symlink", "usr/lib64", "/lib64")
	}
	for _, p := range s.ReadOnly {
		a = append(a, "--ro-bind", p, p)
	}
	return append(append(a, "--", linuxExe), s.Args...)
}

func platformCommand(s Spec) (*exec.Cmd, error) {
	return exec.Command(bwrap, BwrapArgs(s)...), nil
}

func Mechanism() string {
	return "Linux Bubblewrap (unprivileged user/mount/net/pid namespaces, loopback-only netns, cap-drop ALL)"
}

// bwrap has no exec allowlist; tools in the read-only /usr are runnable but stay inside the same namespaces.
const execOfUnlistedTool = Allowed
