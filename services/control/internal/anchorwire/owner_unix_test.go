//go:build unix

package anchorwire

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

type fakeInfo struct{ uid uint32 }

func (fakeInfo) Name() string       { return "f" }
func (fakeInfo) Size() int64        { return 0 }
func (fakeInfo) Mode() fs.FileMode  { return 0o600 }
func (fakeInfo) ModTime() time.Time { return time.Time{} }
func (fakeInfo) IsDir() bool        { return false }
func (f fakeInfo) Sys() any         { return &syscall.Stat_t{Uid: f.uid} }

// A secret file owned by another user is refused (shared-host plant/swap).
func TestSecretFileOwner(t *testing.T) {
	if !ownedBySelf(fakeInfo{uint32(os.Geteuid())}) {
		t.Fatal("own file refused")
	}
	if ownedBySelf(fakeInfo{uint32(os.Geteuid()) + 1}) {
		t.Fatal("file of another uid accepted")
	}
	// The real path: O_NOFOLLOW refuses a symlink even to a valid file.
	p := filepath.Join(t.TempDir(), "s")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	l := p + ".lnk"
	if err := os.Symlink(p, l); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(l); err == nil {
		t.Fatal("symlink followed")
	}
	if b, err := readSecretFile(p); err != nil || string(b) != "x" {
		t.Fatalf("regular file: %q %v", b, err)
	}
	// A FIFO planted at the path is refused at once, not waited on.
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := readSecretFile(fifo); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO accepted")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("open of a FIFO hung")
	}
}
