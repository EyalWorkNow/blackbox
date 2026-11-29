//go:build !windows

package sandbox

import (
	"os"
	"path/filepath"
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
