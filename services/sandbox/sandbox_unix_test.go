//go:build !windows

package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A FIFO planted in the workspace must not hang the host-side reader.
func TestReadWorkspaceFileFIFO(t *testing.T) {
	ws := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(ws, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := ReadWorkspaceFile(ws, "fifo"); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO read as a file")
		}
		t.Logf("refused: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("ReadWorkspaceFile blocked on a FIFO")
	}
}

// A FIFO (or socket) nested in the workspace is refused at Validate time.
func TestPolicyRejectsNestedFIFO(t *testing.T) {
	f := newFixture(t)
	if err := os.MkdirAll(filepath.Join(f.ws, "a", "b"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(f.ws, "a", "b", "p"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, "workspace containing a FIFO", f.policy(), f.roots)
}

// POSIX path semantics and permission bits: not meaningful on Windows, where Run refuses
// to start (no Windows backend, ADR-0012; see sandbox_windows_test.go).
func TestPolicyAllowlistRoots(t *testing.T) {
	f := newFixture(t)
	outside := filepath.Join(f.base, "outside")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	p := f.policy()
	p.Workspace = outside
	mustRefuse(t, "workspace outside every root", p, f.roots)

	p = f.policy()
	p.Workspace = f.wsRoot
	mustRefuse(t, "workspace equal to its root", p, f.roots)

	home, _ := os.UserHomeDir()
	for _, r := range []string{"/", "/tmp", os.TempDir(), home} {
		if _, err := resolveRoots([]string{r}); err == nil || !strings.Contains(err.Error(), "too broad") {
			t.Errorf("root %s accepted (%v)", r, err)
		}
	}
	// Case-insensitive sensitive names (APFS is case-insensitive: ~/.SSH is ~/.ssh).
	for _, n := range []string{".SSH", ".Config", "library", ".claude", ".colima", ".zsh_history"} {
		d := filepath.Join(f.wsRoot, n, "ws")
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		p := f.policy()
		p.Workspace = d
		mustRefuse(t, "workspace below "+n, p, f.roots)
	}
}

func TestValidateBinary(t *testing.T) {
	f := newFixture(t)
	bin := filepath.Join(f.base, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	base, _ := filepath.EvalSymlinks(bin) // the check itself refuses symlinked paths
	good := filepath.Join(base, "bbinit")
	if err := os.WriteFile(good, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := validateBinary(good, f.roots); err != nil {
		t.Fatalf("good binary refused: %v", err)
	}
	// Parent directories: writable by group/others only with the sticky bit (like /tmp).
	for _, c := range []struct {
		name string
		mode os.FileMode
		ok   bool
	}{{"world-writable", 0o777, false}, {"group-writable", 0o775, false}, {"sticky", 0o777 | os.ModeSticky, true}, {"plain", 0o755, true}} {
		d := filepath.Join(base, "parent-"+c.name)
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		b := filepath.Join(d, "bbinit")
		if err := os.WriteFile(b, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, c.mode); err != nil {
			t.Fatal(err)
		}
		if err := validateBinary(b, f.roots); (err == nil) != c.ok {
			t.Errorf("parent %s: err=%v, want ok=%t", c.name, err, c.ok)
		}
	}
	gw := filepath.Join(base, "gw")
	if err := os.WriteFile(gw, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(gw, 0o775)
	link := filepath.Join(base, "link")
	_ = os.Symlink(good, link)
	linkDir := filepath.Join(f.base, "linkdir") // a symlinked directory component
	_ = os.Symlink(base, linkDir)
	viaDir := filepath.Join(linkDir, "bbinit")
	inWs := filepath.Join(f.ws, "bbinit")
	if err := os.WriteFile(inWs, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	inWsReal, _ := filepath.EvalSymlinks(inWs)
	for name, p := range map[string]string{"group-writable": gw, "symlink": link, "symlinked directory": viaDir, "inside workspace root": inWsReal, "comma": good + ",x"} {
		if err := validateBinary(p, f.roots); err == nil {
			t.Errorf("%s binary accepted", name)
		}
	}
}
