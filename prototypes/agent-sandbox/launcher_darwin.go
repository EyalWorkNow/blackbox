package sbx

import (
	"fmt"
	"os/exec"
	"strings"
)

// macOS mechanism: Seatbelt via /usr/bin/sandbox-exec with an SBPL profile.
//
// HONESTY NOTE: sandbox-exec(1) is marked DEPRECATED in its man page and SBPL is not a
// documented public API. It still ships on macOS 26 and is what Chromium, Anthropic's
// sandbox-runtime and OpenAI's Codex CLI use today. The production path is discussed in
// docs/security/agent-isolation.md §2.6 (a VM via Virtualization.framework for strong
// isolation, or an App-Sandboxed helper; plus a Network Extension filter for egress).

func childProxyPath(s Spec) string { return s.ProxySock }
func childWorkspace(s Spec) string { return s.Workspace }

// sbplString quotes a path for an SBPL string literal.
func sbplString(p string) (string, error) {
	if strings.ContainsAny(p, "\"\\\x00\n") {
		return "", fmt.Errorf("path not representable in profile: %q", p)
	}
	return `"` + p + `"`, nil
}

// Profile renders the Seatbelt profile. Exported so tests and docs can show it verbatim.
func Profile(s Spec) (string, error) {
	q := map[string]string{}
	for k, v := range map[string]string{"ws": s.Workspace, "exe": s.Exe, "sock": s.ProxySock} {
		var err error
		if q[k], err = sbplString(v); err != nil {
			return "", err
		}
	}
	var ro strings.Builder
	for _, p := range s.ReadOnly {
		qp, err := sbplString(p)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&ro, "  (subpath %s)\n", qp)
	}
	return fmt.Sprintf(`(version 1)
(deny default)
; --- process: only the declared program may be exec'd ---
(allow process-fork)
(allow process-exec (literal %[2]s))
(allow signal (target self))
; --- runtime: dyld, libSystem, the program itself, a few devices ---
; dyld aborts the process (SIGABRT) unless it can read the root directory itself; this
; exposes the names of top-level entries in / only, not their contents.
(allow file-read* file-test-existence
  (literal "/")
  (literal %[2]s)
  (subpath "/usr/lib")
  (subpath "/System/Library")
  (subpath "/System/Cryptexes")
  (literal "/dev/null") (literal "/dev/urandom") (literal "/dev/random")
%[4]s)
(allow file-read-metadata (literal "/private") (literal "/private/var")
  (literal "/var") (literal "/usr") (literal "/System"))
(allow file-write-data (literal "/dev/null"))
(allow sysctl-read)
; --- the workspace: the only read-write location ---
(allow file-read* file-write* (subpath %[1]s))
; --- network: nothing except the broker's Unix socket ---
(allow network-outbound (remote unix-socket (path-literal %[3]s)))
`, q["ws"], q["exe"], q["sock"], ro.String()), nil
}

func platformCommand(s Spec) (*exec.Cmd, error) {
	prof, err := Profile(s)
	if err != nil {
		return nil, err
	}
	args := append([]string{"-p", prof, s.Exe}, s.Args...)
	return exec.Command(sandboxExec, args...), nil
}

// Mechanism names the isolation primitive for reports.
func Mechanism() string {
	return "macOS Seatbelt via /usr/bin/sandbox-exec (DEPRECATED CLI, SBPL deny-default profile)"
}

// Seatbelt allowlists exec by path.
const execOfUnlistedTool = Denied
