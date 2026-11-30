package pool

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrepareTempDir(t *testing.T) {
	d := t.TempDir()
	if err := os.Chmod(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if PrepareTempDir(d) == nil {
		t.Fatal("group/world-readable temp dir accepted")
	}
	if PrepareTempDir(filepath.Join(d, "missing")) == nil {
		t.Fatal("missing temp dir accepted")
	}
	_ = os.Chmod(d, 0o700)
	left := filepath.Join(d, "bb-upload-123")
	keep := filepath.Join(d, "other")
	for _, f := range []string{left, keep} {
		_ = os.WriteFile(f, []byte("x"), 0o600)
	}
	if err := PrepareTempDir(d); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(left); err == nil {
		t.Fatal("stale spool file not swept")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("unrelated file removed")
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
