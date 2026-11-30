package pool

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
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

func TestClientAddrTrustedProxies(t *testing.T) {
	s := &Service{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	for _, c := range []struct{ peer, xff, want string }{
		{"203.0.113.9:1234", "", "203.0.113.9"},
		{"203.0.113.9:1234", "198.51.100.1", "203.0.113.9"},                 // untrusted peer: header ignored
		{"10.1.2.3:443", "198.51.100.1", "198.51.100.1"},                    // trusted proxy
		{"10.1.2.3:443", "1.1.1.1, 198.51.100.1, 10.9.9.9", "198.51.100.1"}, // right-most untrusted hop; spoofed left entries ignored
		{"10.1.2.3:443", "", "10.1.2.3"},
		{"10.1.2.3:443", "garbage", "10.1.2.3"},
		{"[2001:db8::1]:443", "", "2001:db8::/64"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.peer
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if got := s.clientAddr(r); got != c.want {
			t.Errorf("peer %s xff %q: %s, want %s", c.peer, c.xff, got, c.want)
		}
	}
	if got := (&Service{}).clientAddr(func() *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "10.1.2.3:443"
		r.Header.Set("X-Forwarded-For", "198.51.100.1")
		return r
	}()); got != "10.1.2.3" {
		t.Errorf("no trusted proxies configured: %s", got)
	}
}

func TestEveryMutatingRouteHasAnAuditAction(t *testing.T) {
	s := &Service{}
	// reads carry none, except the explicitly audited ones (ciphertext download)
	auditedReads := map[string]string{"GET /v1/assets/{id}/versions/{seq}/content": "asset.download"}
	for _, rt := range s.routes() {
		mutating := strings.HasPrefix(rt.pattern, "POST ") || strings.HasPrefix(rt.pattern, "PUT ")
		if want, ok := auditedReads[rt.pattern]; ok {
			if rt.action != want {
				t.Errorf("%s: audited read needs action %q, has %q", rt.pattern, want, rt.action)
			}
			continue
		}
		if mutating != (rt.action != "") {
			t.Errorf("%s: audit action %q (every POST/PUT needs one, reads none)", rt.pattern, rt.action)
		}
	}
}

func TestCanonicalEmail(t *testing.T) {
	for in, want := range map[string]string{
		" Investor-One@Example.TEST ": "investor-one@example.test",
		"İnvestor@example.test":       "İnvestor@example.test", // non-ASCII untouched (no Unicode folding)
		"ǅ@example.test":              "ǅ@example.test",
	} {
		if got := canonicalEmail(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
