package db

import (
	"strings"
	"testing"
	"time"
)

func TestScoperToken(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	fixed := func() time.Time { return time.Unix(1_800_000_000, 0) }
	s := Scoper{Key: key, TTL: time.Minute, Now: fixed}

	tok, err := s.Token("0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d")
	if err != nil {
		t.Fatal(err)
	}
	p := strings.Split(tok, ".")
	if len(p) != 3 || p[1] != "1800000060" || len(p[2]) != 64 {
		t.Fatalf("bad token %q", tok)
	}
	if again, _ := s.Token("0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"); again != tok {
		t.Fatal("token not deterministic for same input")
	}
	other, _ := Scoper{Key: []byte(strings.Repeat("x", 32)), TTL: time.Minute, Now: fixed}.Token("0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d")
	if other == tok {
		t.Fatal("different keys must give different signatures")
	}

	for _, bad := range []string{"", "tenant-a", "0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D", "' OR true --", "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d.1.x"} {
		if _, err := s.Token(bad); err == nil {
			t.Errorf("accepted tenant id %q", bad)
		}
	}
	if _, err := (Scoper{Key: key[:16], TTL: time.Minute}).Token("0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"); err == nil {
		t.Error("short key accepted")
	}
	if _, err := (Scoper{Key: key}).Token("0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"); err == nil {
		t.Error("zero TTL accepted")
	}
}

func TestScoperBoundToken(t *testing.T) {
	s := Scoper{Key: []byte(strings.Repeat("k", 32)), TTL: time.Minute, Now: func() time.Time { return time.Unix(1_800_000_000, 0) }}
	const id = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
	tok, err := s.tokenFor(id, 4242, 1_800_000_000_123456)
	if err != nil {
		t.Fatal(err)
	}
	p := strings.Split(tok, ".")
	if len(p) != 5 || p[1] != "1800000060" || p[2] != "4242" || p[3] != "1800000000123456" || len(p[4]) != 64 {
		t.Fatalf("bad token %q", tok)
	}
	other, _ := s.tokenFor(id, 4243, 1_800_000_000_123456)
	unbound, _ := s.Token(id)
	if other[len(other)-64:] == p[4] || unbound[len(unbound)-64:] == p[4] {
		t.Fatal("binding must change the signature")
	}
	for _, b := range [][2]int64{{0, 1}, {1, 0}, {1, -1}} {
		if _, err := s.tokenFor(id, uint32(b[0]), b[1]); err == nil {
			t.Errorf("accepted binding %v", b)
		}
	}
}

func TestMigrationBlock(t *testing.T) {
	for in, want := range map[string]string{"migrations/0009_x.sql": "00", "migrations/0104_x.sql": "01", "migrations/0201_x.sql": "02"} {
		if got := block(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}
