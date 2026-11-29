package grants

import (
	"path/filepath"
	"testing"
)

func TestGrantRevokePersist(t *testing.T) {
	p := filepath.Join(t.TempDir(), "g.json")
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if s.Allowed("u", "t") {
		t.Fatal("empty store allowed")
	}
	if c, err := s.Grant("u", "t"); err != nil || !c {
		t.Fatal(c, err)
	}
	if c, _ := s.Grant("u", "t"); c {
		t.Fatal("grant not idempotent")
	}
	if !s.Allowed("u", "t") || s.Allowed("u", "t2") || s.Allowed("u2", "t") {
		t.Fatal("wrong decision")
	}
	if n, err := s.Revoke("u", "t"); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if s.Allowed("u", "t") {
		t.Fatal("revoked grant still allowed")
	}
	s2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if s2.Allowed("u", "t") || len(s2.grants) != 1 || s2.grants[0].RevokedAt == nil {
		t.Fatal("revocation not persisted as a recorded state")
	}
}
