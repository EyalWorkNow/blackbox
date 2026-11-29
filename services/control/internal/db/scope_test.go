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
