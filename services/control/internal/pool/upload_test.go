package pool

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPrepareTempDir(t *testing.T) {
	d := t.TempDir()
	if err := os.Chmod(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareTempDir(d); err == nil && runtime.GOOS != "windows" { // no POSIX modes on Windows
		t.Fatal("group/world-readable temp dir accepted")
	}
	if _, err := PrepareTempDir(filepath.Join(d, "missing")); err == nil {
		t.Fatal("missing temp dir accepted")
	}
	_ = os.Chmod(d, 0o700)
	left := filepath.Join(d, "bb-upload-123")
	keep := filepath.Join(d, "other")
	for _, f := range []string{left, keep} {
		_ = os.WriteFile(f, []byte("x"), 0o600)
	}
	if got, err := PrepareTempDir(d); err != nil || got != d {
		t.Fatal(got, err)
	}
	if _, err := os.Stat(left); err == nil {
		t.Fatal("stale spool file not swept")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("unrelated file removed")
	}
}

func TestPrepareTempDirDefaultIsPrivate(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	shared := filepath.Join(os.TempDir(), "bb-upload-other-process")
	_ = os.WriteFile(shared, []byte("x"), 0o600)
	d, err := PrepareTempDir("")
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(d); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700) || filepath.Dir(d) != filepath.Clean(os.TempDir()) {
		t.Fatalf("default spool dir %s %v", d, err)
	}
	if _, err := os.Stat(shared); err != nil {
		t.Fatal("the shared OS temp dir was swept")
	}
}

func TestDownloadCap(t *testing.T) {
	u := &UploadConfig{MaxDownloads: [2]int{3, 2}}
	r1, ok1 := u.acquireDownload("a")
	_, ok2 := u.acquireDownload("a")
	_, ok3 := u.acquireDownload("a")
	_, ok4 := u.acquireDownload("b")
	_, ok5 := u.acquireDownload("c")
	if !ok1 || !ok2 || ok3 || !ok4 || ok5 {
		t.Fatalf("caps: %v %v %v %v %v", ok1, ok2, ok3, ok4, ok5)
	}
	r1()
	r1() // idempotent
	if _, ok := u.acquireDownload("c"); !ok {
		t.Fatal("slot not released")
	}
	if _, ok := u.acquireDownload("c"); ok {
		t.Fatal("double release freed two slots")
	}
}
