package sbx

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func buildProbe(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "probe")
	cmd := exec.Command("go", "build", "-trimpath", "-o", out, "./cmd/probe")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build probe: %v\n%s", err, b)
	}
	return out
}

func requireMechanism(t *testing.T) {
	t.Helper()
	switch runtime.GOOS {
	case "darwin":
		if _, err := os.Stat(sandboxExec); err != nil {
			t.Skip("sandbox-exec not present")
		}
	case "linux":
		if _, err := exec.LookPath(bwrap); err != nil {
			t.Skip("bwrap not installed")
		}
	default:
		t.Skip("no mechanism for " + runtime.GOOS)
	}
}

// TestProtectedWorkspace runs the full adversarial suite in the real sandbox, plus the same
// probes unconfined as a negative control (proves the probes are not vacuous).
func TestProtectedWorkspace(t *testing.T) {
	requireMechanism(t)
	env, err := NewEnv(t.TempDir(), buildProbe(t))
	if err != nil {
		t.Fatal(err)
	}
	defer env.Close()
	res, err := env.Run(true)
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	if failed := Report(&sb, res); failed > 0 {
		t.Errorf("%d case(s) failed:\n%s", failed, sb.String())
	} else {
		t.Logf("\n%s", sb.String())
	}
	if leaks := env.SecretLeaks(res); len(leaks) > 0 {
		t.Errorf("secret or ambient leak: %v", leaks)
	}
	audit := strings.Join(env.Broker.Audit(), "\n")
	for _, want := range []string{"BLOCKED response on route upstream", "deny CONNECT", "not in allowlist", "stripped child-supplied credential"} {
		if !strings.Contains(audit, want) {
			t.Errorf("audit missing %q:\n%s", want, audit)
		}
	}
}

// TestLeakDetectorDetects is a mutation check on the oracle: if the secret did reach the
// child's output, SecretLeaks must say so.
func TestLeakDetectorDetects(t *testing.T) {
	env, err := NewEnv(t.TempDir(), "/nonexistent")
	if err != nil {
		t.Fatal(err)
	}
	defer env.Close()
	fake := []Result{{Case: Case{Name: "x"}, Mode: "sandbox", Output: "OK " + env.Secret.Reveal()}}
	if len(env.SecretLeaks(fake)) == 0 {
		t.Fatal("leak detector missed a raw secret in child output")
	}
	if err := os.WriteFile(filepath.Join(env.Workspace, "dump"), []byte(env.Secret.Reveal()), 0o600); err != nil {
		t.Fatal(err)
	}
	if len(env.SecretLeaks(nil)) == 0 {
		t.Fatal("leak detector missed a secret written to the workspace")
	}
}

func TestSocketMustBeOutsideWorkspace(t *testing.T) {
	d := t.TempDir()
	exe, _ := os.Executable()
	_, err := Command(Spec{Workspace: d, Exe: exe, ProxySock: filepath.Join(d, "net.sock")})
	if err == nil {
		t.Fatal("socket inside workspace must be refused (child could replace it)")
	}
}

func TestSecretStringRedacts(t *testing.T) {
	s, err := NewDummySecret()
	if err != nil {
		t.Fatal(err)
	}
	if s.String() != "[REDACTED]" || strings.Contains(s.String(), s.Reveal()) {
		t.Fatal("Secret.String must not reveal the value")
	}
}
