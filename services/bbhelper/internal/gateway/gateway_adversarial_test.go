package gateway

// Adversarial cases for docs/security/adversarial-matrix.md: unavailable audit service,
// unavailable authorization service, unavailable key service (upstream KAS).

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/audit"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/decision"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/dpop"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/tokens"
)

// wrappedKey is a recognisable stand-in for the KAS-wrapped DEK share in a permit response
// (built at run time so no credential-shaped literal is committed).
var wrappedKey = base64.StdEncoding.EncodeToString([]byte("WRAPPED-DEK-SHARE-MARKER"))

type failingSink struct{ calls atomic.Int64 }

func (s *failingSink) Emit(audit.Event) error {
	s.calls.Add(1)
	return errors.New("audit disk full")
}

type errDecider struct {
	err   error
	calls int
}

func (d *errDecider) Allowed(context.Context, string) (bool, error) { d.calls++; return false, d.err }
func (d *errDecider) Forward(context.Context, string, any) (int, []byte, error) {
	return 0, nil, d.err
}

// advFixture is newFixture with a chosen sink, decider and upstream (KAS) handler.
func advFixture(t *testing.T, sink audit.Sink, dec interface {
	decision.Decider
	decision.Forwarder
}, kas http.HandlerFunc) (*fixture, *atomic.Int64) {
	f := &fixture{idp: newIssuer(t), cap: newIssuer(t), c: &ctl{allow: true}, upstream: new(int)}
	f.user, _ = dpop.NewKey()
	f.jkt, _ = dpop.Thumbprint(f.user)
	var calls atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		kas(w, r)
	}))
	t.Cleanup(up.Close)
	ctx := context.Background()
	users, _ := tokens.NewValidator(ctx, f.idp.url, "bb-gateway", f.idp.url)
	caps, _ := tokens.NewValidator(ctx, f.cap.url, "bb-kas", f.cap.url)
	u, _ := url.Parse(up.URL)
	if dec == nil {
		dec = f.c
	}
	g, err := New(Config{PublicURL: pub, Upstream: u, Users: users, Caps: caps, Decider: dec, Control: dec, Sink: sink,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	f.g = g
	return f, &calls
}

func permitKAS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"responses":[{"policyId":"policy-0","results":[{"keyAccessObjectId":"kao-0","status":"permit","kasWrappedKey":"` + wrappedKey + `"}]}]}`))
}

func (f *fixture) rewrapResp(tok, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, pub+rewrapPath, strings.NewReader(body))
	p, _ := dpop.Proof(f.user, http.MethodPost, pub+rewrapPath, tok)
	r.Header.Set("Authorization", "DPoP "+tok)
	r.Header.Set("DPoP", p)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.g.ServeHTTP(w, r)
	return w
}

// TestAuditUnavailableWithholdsKeyRelease: KAS permits, but the audit sink fails. The wrapped
// key must not reach the client (a key release that cannot be audited is not delivered).
func TestAuditUnavailableWithholdsKeyRelease(t *testing.T) {
	ok, kasCalls := advFixture(t, &sink{}, nil, permitKAS)
	capTok := ok.cap.mint("bb-kas", ok.jkt, map[string]any{"bb_tenant": tenant, "bb_asset": asset})
	w := ok.rewrapResp(capTok, ok.rewrapBody(asset))
	if w.Code != 200 || !strings.Contains(w.Body.String(), wrappedKey) || kasCalls.Load() != 1 {
		t.Fatalf("control: audited release: %d kas=%d body=%q", w.Code, kasCalls.Load(), w.Body.String())
	}
	fs := &failingSink{}
	bad, kasCalls := advFixture(t, fs, nil, permitKAS)
	capTok = bad.cap.mint("bb-kas", bad.jkt, map[string]any{"bb_tenant": tenant, "bb_asset": asset})
	w = bad.rewrapResp(capTok, bad.rewrapBody(asset))
	t.Logf("audit sink failing, KAS permits -> HTTP %d, KAS called %d, sink attempts %d, wrapped key in body=%v",
		w.Code, kasCalls.Load(), fs.calls.Load(), strings.Contains(w.Body.String(), wrappedKey))
	if w.Code == 200 || strings.Contains(w.Body.String(), wrappedKey) {
		t.Fatalf("UNAUDITED KEY RELEASE delivered: HTTP %d body=%q", w.Code, w.Body.String())
	}
	if kasCalls.Load() != 1 || fs.calls.Load() == 0 {
		t.Fatalf("case not exercised: kas=%d sink=%d", kasCalls.Load(), fs.calls.Load())
	}
}

// TestCapabilityAuditIsBestEffort documents a RESIDUAL: the key.capability audit event is
// written after the control plane's answer has been relayed, so a failing sink does not stop
// a capability from being issued. (Key release itself is fail-closed, test above.)
func TestCapabilityAuditIsBestEffort(t *testing.T) {
	fs := &failingSink{}
	f, _ := advFixture(t, fs, nil, permitKAS)
	code := f.do(http.MethodPost, capPrefix+tenant+"/"+asset, f.idp.mint("bb-gateway", f.jkt, nil), "")
	t.Logf("RESIDUAL: audit sink failing on the capability relay -> HTTP %d (capability relayed), sink attempts %d", code, fs.calls.Load())
	if code != 200 || fs.calls.Load() != 1 {
		t.Fatalf("behaviour changed (update adversarial-matrix.md): HTTP %d sink=%d", code, fs.calls.Load())
	}
}

// TestAuthorizationServiceUnavailableFailsClosed: the execution-time re-check (control plane)
// errors or is pending -> 503, KAS never asked.
func TestAuthorizationServiceUnavailableFailsClosed(t *testing.T) {
	for name, err := range map[string]error{
		"control plane unreachable": errors.New("dial tcp: connection refused"),
		"authorization pending":     decision.ErrPending,
	} {
		d := &errDecider{err: err}
		f, kasCalls := advFixture(t, &sink{}, d, permitKAS)
		capTok := f.cap.mint("bb-kas", f.jkt, map[string]any{"bb_tenant": tenant, "bb_asset": asset})
		w := f.rewrapResp(capTok, f.rewrapBody(asset))
		t.Logf("%s -> HTTP %d, re-check calls %d, KAS called %d", name, w.Code, d.calls, kasCalls.Load())
		if w.Code != http.StatusServiceUnavailable || kasCalls.Load() != 0 || d.calls != 1 || strings.Contains(w.Body.String(), wrappedKey) {
			t.Errorf("%s: HTTP %d kas=%d recheck=%d", name, w.Code, kasCalls.Load(), d.calls)
		}
		code := f.do(http.MethodPost, capPrefix+tenant+"/"+asset, f.idp.mint("bb-gateway", f.jkt, nil), "")
		if code != http.StatusServiceUnavailable {
			t.Errorf("%s: capability relay with the control plane down: HTTP %d, want 503", name, code)
		}
	}
}

// TestKeyServiceUnavailableFailsClosed: upstream KAS down or erroring -> no key, deny audited.
func TestKeyServiceUnavailableFailsClosed(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"KAS 503": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) },
		"KAS connection dropped": func(w http.ResponseWriter, _ *http.Request) {
			c, _, _ := w.(http.Hijacker).Hijack()
			_ = c.Close()
		},
	} {
		s := &sink{}
		f, kasCalls := advFixture(t, s, nil, h)
		capTok := f.cap.mint("bb-kas", f.jkt, map[string]any{"bb_tenant": tenant, "bb_asset": asset})
		w := f.rewrapResp(capTok, f.rewrapBody(asset))
		deny := false
		for _, e := range s.ev {
			deny = deny || (e.Action == "key.release" && e.Decision == "deny" && e.ReasonCode == "DEPENDENCY_UNAVAILABLE")
		}
		t.Logf("%s -> HTTP %d, KAS called %d, deny audited %v", name, w.Code, kasCalls.Load(), deny)
		if w.Code < 500 || kasCalls.Load() != 1 || !deny || strings.Contains(w.Body.String(), wrappedKey) {
			t.Errorf("%s: HTTP %d kas=%d deny-audited=%v", name, w.Code, kasCalls.Load(), deny)
		}
	}
}
