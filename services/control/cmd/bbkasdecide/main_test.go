package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
)

type fake struct {
	allow   bool
	err     error
	calls   int
	revoked int
}

func (f *fake) Allowed(context.Context, string, string, string, string, string) (bool, error) {
	f.calls++
	return f.allow, f.err
}
func (f *fake) Revoke(context.Context, string, string) (string, error) {
	f.revoked++
	return "change", nil
}

const (
	tA = "a1a1a1a1-0000-4000-8000-00000000000a"
	aA = "c3c3c3c3-0000-4000-8000-00000000000c"
)

func req(path, cn string, dns []string, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	if cn != "" {
		c := &x509.Certificate{Subject: pkix.Name{CommonName: cn}, DNSNames: dns}
		r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{c}}}
	}
	return r
}

func run(h http.Handler, r *http.Request) (int, string) {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	b, _ := io.ReadAll(w.Result().Body)
	return w.Code, strings.TrimSpace(string(b))
}

func TestHandler(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	good := `{"issuer":"https://idp","subject":"s","tenant":"` + tA + `","asset":"` + aA + `","action":"view"}`
	gw := []string{GatewayClient}
	cases := []struct {
		name, path, cn string
		dns            []string
		body           string
		f              *fake
		code           int
		want           string
		calls          int
	}{
		{"allow", "/v1/kas/decision", GatewayClient, gw, good, &fake{allow: true}, 200, `{"allow":true}`, 1},
		{"deny", "/v1/kas/decision", GatewayClient, gw, good, &fake{}, 200, `{"allow":false}`, 1},
		{"pending fails closed", "/v1/kas/decision", GatewayClient, gw, good, &fake{allow: true, err: db.ErrAuthzPending}, 503, "AUTHZ_PENDING", 1},
		{"db error fails closed", "/v1/kas/decision", GatewayClient, gw, good, &fake{allow: true, err: io.ErrUnexpectedEOF}, 503, "DEPENDENCY_UNAVAILABLE", 1},
		{"no client cert", "/v1/kas/decision", "", nil, good, &fake{allow: true}, 403, "ACCESS_DENIED", 0},
		{"admin cert on decision", "/v1/kas/decision", AdminClient, []string{AdminClient}, good, &fake{allow: true}, 403, "ACCESS_DENIED", 0},
		{"CN without matching SAN", "/v1/kas/decision", GatewayClient, []string{"other"}, good, &fake{allow: true}, 403, "ACCESS_DENIED", 0},
		{"gateway cert on revoke", "/v1/admin/grants/revoke", GatewayClient, gw, `{"tenant":"` + tA + `","grant":"` + aA + `"}`, &fake{}, 403, "ACCESS_DENIED", 0},
		{"bad tenant", "/v1/kas/decision", GatewayClient, gw, strings.Replace(good, tA, "A1", 1), &fake{allow: true}, 400, "INVALID_REQUEST", 0},
		{"bad action", "/v1/kas/decision", GatewayClient, gw, strings.Replace(good, `"view"`, `"share"`, 1), &fake{allow: true}, 400, "INVALID_REQUEST", 0},
		{"unknown field", "/v1/kas/decision", GatewayClient, gw, strings.Replace(good, `{`, `{"x":1,`, 1), &fake{allow: true}, 400, "INVALID_REQUEST", 0},
	}
	for _, c := range cases {
		code, body := run(Handler(c.f, nil, "https://idp", log), req(c.path, c.cn, c.dns, c.body))
		if code != c.code || !strings.Contains(body, c.want) || c.f.calls != c.calls {
			t.Errorf("%s: got %d %s calls=%d; want %d %s calls=%d", c.name, code, body, c.f.calls, c.code, c.want, c.calls)
		}
	}
	f := &fake{}
	code, body := run(Handler(f, nil, "https://idp", log), req("/v1/admin/grants/revoke", AdminClient, []string{AdminClient}, `{"tenant":"`+tA+`","grant":"`+aA+`"}`))
	if code != 200 || !strings.Contains(body, "change") || f.revoked != 1 {
		t.Errorf("admin revoke: %d %s revoked=%d", code, body, f.revoked)
	}
}
