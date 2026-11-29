package pool

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/EyalWorkNow/blackbox/services/control/internal/auth"
)

func TestCursorBoundToTenantActorAndList(t *testing.T) {
	s := &Service{CursorKey: []byte(strings.Repeat("k", 32))}
	a := actor{Membership: auth.Membership{TenantID: "t1", MembershipID: "m1"}}
	id := "0b6f8a1e-4a8c-4c71-9d3e-0e4f1f2a3b4c"
	c := s.makeCursor(a, "assets", id)
	if got, err := s.parseCursor(a, "assets", c); err != nil || got != id {
		t.Fatalf("round trip: %q %v", got, err)
	}
	for name, try := range map[string]func() error{
		"other tenant": func() error {
			_, err := s.parseCursor(actor{Membership: auth.Membership{TenantID: "t2", MembershipID: "m1"}}, "assets", c)
			return err
		},
		"other actor": func() error {
			_, err := s.parseCursor(actor{Membership: auth.Membership{TenantID: "t1", MembershipID: "m2"}}, "assets", c)
			return err
		},
		"other list":  func() error { _, err := s.parseCursor(a, "assets\x00tag", c); return err },
		"tampered id": func() error { _, err := s.parseCursor(a, "assets", "1"+c[1:]); return err },
		"no mac":      func() error { _, err := s.parseCursor(a, "assets", id); return err },
	} {
		if try() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDecodeStrict(t *testing.T) {
	var v struct {
		Name string `json:"name"`
	}
	for body, ok := range map[string]bool{
		`{"name":"x"}`: true, `{"name":"x","tenant_id":"y"}`: false, `{"name":"x"}{}`: false, `[]`: false, ``: false,
	} {
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if err := decode(r, &v); (err == nil) != ok {
			t.Errorf("%q: err=%v", body, err)
		}
	}
	r := httptest.NewRequest("POST", "/", strings.NewReader(`{"name":"x"}`))
	r.Header.Set("Content-Type", "text/plain")
	if decode(r, &v) == nil {
		t.Error("non-JSON content type accepted")
	}
}
