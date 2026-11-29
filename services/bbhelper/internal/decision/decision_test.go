package decision

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAllowedFailsClosed(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		allow  bool
		err    error
	}{
		{"allow", 200, `{"allow":true}`, true, nil},
		{"deny", 200, `{"allow":false}`, false, nil},
		{"200 without allow field", 200, `{}`, false, ErrUnavailable},
		{"200 garbage", 200, `not json`, false, ErrUnavailable},
		{"pending", 503, `{"reason":"AUTHZ_PENDING"}`, false, ErrPending},
		{"503 other", 503, `{"reason":"DEPENDENCY_UNAVAILABLE"}`, false, ErrUnavailable},
		{"403", 403, `{"allow":true}`, false, ErrUnavailable},
		{"500 with allow", 500, `{"allow":true}`, false, ErrUnavailable},
	}
	for _, c := range cases {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/kas/decision" || r.Method != http.MethodPost {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.body))
		}))
		cl := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
		ok, err := cl.Allowed(context.Background(), Request{Issuer: "i", Subject: "s", Tenant: "t", Asset: "a", Action: "view"})
		if ok != c.allow || (c.err == nil) != (err == nil) || (c.err != nil && !errors.Is(err, c.err)) {
			t.Errorf("%s: got (%v, %v), want (%v, %v)", c.name, ok, err, c.allow, c.err)
		}
		srv.Close()
	}
	cl := &Client{BaseURL: "https://127.0.0.1:1", HTTP: http.DefaultClient}
	if ok, err := cl.Allowed(context.Background(), Request{}); ok || !errors.Is(err, ErrUnavailable) {
		t.Errorf("unreachable: got (%v, %v)", ok, err)
	}
}
