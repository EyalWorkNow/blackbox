package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReadyz(t *testing.T) {
	fail := errors.New("dial tcp 10.0.0.7:5432: secret-host-detail")
	for _, c := range []struct {
		name   string
		checks []Check
		status int
		want   map[string]string
	}{
		{"no dependencies", nil, 200, map[string]string{}},
		{"all ok + informational", []Check{{Name: "database", Run: func(context.Context) error { return nil }},
			{Name: "rollback_anchor", Info: "disabled-dev-only"}}, 200,
			map[string]string{"database": "ok", "rollback_anchor": "disabled-dev-only"}},
		{"one failing", []Check{{Name: "database", Run: func(context.Context) error { return nil }},
			{Name: "authz_ready", Run: func(context.Context) error { return fail }}}, 503,
			map[string]string{"database": "ok", "authz_ready": "fail"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := &Ops{Log: quiet, Checks: c.checks}
			rec := httptest.NewRecorder()
			o.OpsHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/readyz", nil))
			if rec.Code != c.status {
				t.Fatalf("status %d want %d: %s", rec.Code, c.status, rec.Body)
			}
			if strings.Contains(rec.Body.String(), "secret-host-detail") {
				t.Fatal("error detail leaked into readyz")
			}
			var body struct {
				Status string
				Checks map[string]string
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			wantStatus := map[int]string{200: "ready", 503: "not_ready"}[c.status]
			if body.Status != wantStatus || len(body.Checks) != len(c.want) {
				t.Fatalf("body %+v", body)
			}
			for k, v := range c.want {
				if body.Checks[k] != v {
					t.Fatalf("check %s = %q want %q", k, body.Checks[k], v)
				}
			}
		})
	}
}

func TestMetricsOnlyOnOpsListener(t *testing.T) {
	o := &Ops{Log: quiet, Checks: []Check{{Name: "ledger", Run: func(context.Context) error { return errors.New("down") }}}}
	api := o.Count(Routes(quiet))
	for _, p := range []string{"/v1/healthz", "/v1/healthz", "/v1/nope"} {
		api.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", p, nil))
	}
	for _, p := range []string{"/metrics", "/v1/readyz", "/readyz"} {
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code != 404 {
			t.Fatalf("%s on the API listener: %d", p, rec.Code)
		}
	}
	ops := o.OpsHandler()
	for _, p := range []string{"/", "/v1/healthz", "/v1/readyz", "/metrics/", "/readyz/", "/debug/pprof/"} {
		rec := httptest.NewRecorder()
		ops.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code != 404 {
			t.Fatalf("ops listener %s: %d", p, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	ops.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	out := rec.Body.String()
	for _, want := range []string{`bb_http_responses_total{class="2xx"} 2`, `bb_http_responses_total{class="4xx"} 4`,
		"bb_ready 0", `bb_check_ok{check="ledger"} 0`, "bb_build_info{"} {
		if !strings.Contains(out, want) {
			t.Fatalf("metrics missing %q:\n%s", want, out)
		}
	}
}

func TestConfigCheck(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "scope.key")
	if err := os.WriteFile(key, []byte(strings.Repeat("ab", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loose := filepath.Join(dir, "loose.key")
	if err := os.WriteFile(loose, []byte(strings.Repeat("cd", 32)), 0o644); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state.key")
	if err := os.WriteFile(state, []byte(strings.Repeat("ef", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	short := filepath.Join(dir, "short.key")
	if err := os.WriteFile(short, []byte("abcd"), 0o600); err != nil {
		t.Fatal(err)
	}
	cred := filepath.Join(dir, "worm.cred")
	if err := os.WriteFile(cred, []byte("access_key_id="+strings.Repeat("a", 8)+"\nsecret_access_key="+strings.Repeat("b", 16)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(ed25519.NewKeyFromSeed(make([]byte, 32)).Public())
	const lid = "4b1f6c2e-0000-4000-8000-000000000001"
	pool := func(env string) map[string]string {
		ssl := "sslmode=verify-full"
		anchor := map[string]string{"BLACKBOX_ROLLBACK_ANCHOR": "worm", "BLACKBOX_LEDGER_ID": lid,
			"BLACKBOX_ANCHOR_WORM_ENDPOINT": "https://s3.example", "BLACKBOX_ANCHOR_WORM_BUCKET": "bb-anchor",
			"BLACKBOX_ANCHOR_WORM_PREFIX": "ledger/" + lid + "/", "BLACKBOX_ANCHOR_WORM_CREDENTIALS_FILE": cred,
			"BLACKBOX_ANCHOR_PUBLIC_KEY": base64.StdEncoding.EncodeToString(der)}
		// outside dev the pool API requires DPoP-bound tokens (DATAPOOL-UI, ADV-6)
		anchor["BLACKBOX_DPOP"], anchor["BLACKBOX_PUBLIC_URL"] = "required", "https://pool.example"
		if env == "dev" {
			ssl = "sslmode=disable"
			anchor = map[string]string{"BLACKBOX_ROLLBACK_ANCHOR": "disabled-dev-only"}
		}
		m := map[string]string{"BLACKBOX_ENV": env, "BLACKBOX_LISTEN_ADDR": "127.0.0.1:8080", "BLACKBOX_DATAPOOL": "enabled",
			"BLACKBOX_LEDGER_STATE_KEY_FILE": state,
			"BLACKBOX_PG_DSN":                "postgres://app@db/bb?" + ssl, "BLACKBOX_LEDGER_DSN": "postgres://lw@db/ledger?" + ssl,
			"BLACKBOX_SCOPE_KEY_FILE": key, "BLACKBOX_OIDC_ISSUER": "https://idp.example/realms/bb", "BLACKBOX_OIDC_AUDIENCE": "bb-control",
			"BLACKBOX_OIDC_ALLOWED_AZP": "bb-portal", "BLACKBOX_REDEEM_STEPUP_AMR": "otp", "BLACKBOX_REDEEM_STEPUP_MAX_AGE": "15m"}
		for k, v := range anchor {
			m[k] = v
		}
		return m
	}
	with := func(m map[string]string, kv ...string) map[string]string {
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	cases := []struct {
		name string
		env  map[string]string
		want string // "" = OK, else a substring of the error
	}{
		{"dev pool ok", pool("dev"), ""},
		{"prod pool ok", pool("prod"), ""},
		{"prod without DPoP refused", with(pool("prod"), "BLACKBOX_DPOP", ""), "BLACKBOX_DPOP"},
		{"dev anchor opt-out ok", with(pool("dev"), "BLACKBOX_ROLLBACK_ANCHOR", "disabled-dev-only"), ""},
		{"prod anchor opt-out refused", with(pool("prod"), "BLACKBOX_ROLLBACK_ANCHOR", "disabled-dev-only"), "BLACKBOX_ROLLBACK_ANCHOR"},
		{"unknown anchor value refused", with(pool("dev"), "BLACKBOX_ROLLBACK_ANCHOR", "off"), "BLACKBOX_ROLLBACK_ANCHOR"},
		{"prod anchor http WORM refused (anchorwire)", with(pool("prod"), "BLACKBOX_ANCHOR_WORM_ENDPOINT", "http://s3.example"), "WORM_ENDPOINT"},
		{"prod anchor missing ledger id (anchorwire)", with(pool("prod"), "BLACKBOX_LEDGER_ID", ""), "LEDGER_ID"},
		{"prod plaintext DB refused", with(pool("prod"), "BLACKBOX_PG_DSN", "postgres://app@db/bb?sslmode=require"), "verify-full"},
		{"prod owner DSN plaintext refused", with(pool("prod"), "BLACKBOX_PG_OWNER_DSN", "postgres://o@db/bb?sslmode=disable"), "BLACKBOX_PG_OWNER_DSN"},
		{"prod http issuer refused", with(pool("prod"), "BLACKBOX_OIDC_ISSUER", "http://idp.example/realms/bb"), "https"},
		{"short key refused", with(pool("dev"), "BLACKBOX_SCOPE_KEY_FILE", short), ">= 32 bytes"},
		{"missing key file refused", with(pool("dev"), "BLACKBOX_LEDGER_KEY_FILE", filepath.Join(dir, "nope")), "BLACKBOX_LEDGER_KEY_FILE"},
		{"dev public bind refused", with(pool("dev"), "BLACKBOX_LISTEN_ADDR", "0.0.0.0:8080"), "loopback"},
		{"no MFA refused", with(pool("prod"), "BLACKBOX_REDEEM_STEPUP_AMR", ""), "MFA"},
		{"missing env refused", map[string]string{}, "BLACKBOX_ENV is required"},
		{"dev issuer same-uid tolerated", with(pool("dev"), "BLACKBOX_IDISSUER_ALLOW_SAME_UID", "dev-only"), ""},
		{"prod issuer same-uid refused", with(pool("prod"), "BLACKBOX_IDISSUER_ALLOW_SAME_UID", "dev-only"), "BLACKBOX_IDISSUER_ALLOW_SAME_UID"},
		{"prod issuer DSN plaintext refused", with(pool("prod"), "BLACKBOX_IDISSUER_PG_DSN", "postgres://i@db/sup?sslmode=disable"), "BLACKBOX_IDISSUER_PG_DSN"},
		{"missing issuer key refused", with(pool("dev"), "BLACKBOX_IDISSUER_AGENT_KEY_FILE", filepath.Join(dir, "none.pem")), "BLACKBOX_IDISSUER_AGENT_KEY_FILE"},
	}
	if runtime.GOOS != "windows" {
		cases = append(cases, struct {
			name string
			env  map[string]string
			want string
		}{"prod world-readable key refused", with(pool("prod"), "BLACKBOX_SCOPE_KEY_FILE", loose), "readable by group/other"},
			struct {
				name string
				env  map[string]string
				want string
			}{"dev world-readable key tolerated", with(pool("dev"), "BLACKBOX_SCOPE_KEY_FILE", loose), ""})
	}
	for _, c := range cases {
		if runtime.GOOS == "windows" && c.want == "" && c.env["BLACKBOX_ANCHOR_WORM_CREDENTIALS_FILE"] != "" {
			// anchorwire supports rollback-anchor secret files on Linux/macOS only: there the
			// production configuration must be refused, not accepted.
			c.want = "unsupported on this OS"
		}
		t.Run(c.name, func(t *testing.T) {
			msg, err := configCheck(env(c.env))
			if c.want == "" {
				if err != nil || !strings.HasPrefix(msg, "config OK") {
					t.Fatalf("want OK, got %q %v", msg, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error containing %q, got %v", c.want, err)
			}
		})
	}
}

func TestReconcileRefusesAnchorOptOutOutsideDev(t *testing.T) {
	m := map[string]string{"BLACKBOX_PG_OWNER_DSN": "postgres://o@127.0.0.1:1/x", "BLACKBOX_SCOPE_KEY_FILE": "/nonexistent",
		"BLACKBOX_LEDGER_READER_DSN": "postgres://r@127.0.0.1:1/l", "BLACKBOX_LEDGER_KEY_FILE": "/nonexistent",
		"BLACKBOX_LEDGER_ID": "00000000-0000-0000-0000-000000000000", "BLACKBOX_RECONCILE_EVERY": "10s",
		"BLACKBOX_ROLLBACK_ANCHOR": "disabled-dev-only", "BLACKBOX_ENV": "prod"}
	// Key files are read first; give it real ones so the anchor rule is what refuses.
	dir := t.TempDir()
	k := filepath.Join(dir, "k")
	if err := os.WriteFile(k, []byte(strings.Repeat("ab", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	m["BLACKBOX_SCOPE_KEY_FILE"], m["BLACKBOX_LEDGER_KEY_FILE"] = k, k
	err := reconcileLoop(context.Background(), env(m), quiet)
	if err == nil || !strings.Contains(err.Error(), "dev or test") {
		t.Fatalf("prod reconcile with the anchor opt-out: %v", err)
	}
}

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

// A probe flood costs one evaluation per CacheTTL; callers share the result.
func TestReadinessCached(t *testing.T) {
	var calls atomic.Int64
	o := &Ops{Log: quiet, CacheTTL: 200 * time.Millisecond, Checks: []Check{{Name: "database", Run: func(context.Context) error {
		calls.Add(1)
		time.Sleep(20 * time.Millisecond)
		return nil
	}}}}
	h := o.OpsHandler()
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest("GET", "/readyz", nil))
			if rec.Code != 200 {
				t.Errorf("status %d", rec.Code)
			}
		}()
	}
	wg.Wait()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/metrics", nil)) // metrics share the cache
	if n := calls.Load(); n != 1 {
		t.Fatalf("51 probes within the TTL ran the checks %d times, want 1", n)
	}
	time.Sleep(250 * time.Millisecond)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/readyz", nil))
	if n := calls.Load(); n != 2 {
		t.Fatalf("after the TTL: %d evaluations, want 2", n)
	}
}

// Checks run under context.Background(): a caller whose request context is
// already canceled must not turn the shared (cached) result into a failure.
func TestReadinessIgnoresCallerContext(t *testing.T) {
	o := &Ops{Log: quiet, Checks: []Check{{Name: "database", Run: func(ctx context.Context) error { return ctx.Err() }}}}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	rec := httptest.NewRecorder()
	o.OpsHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/readyz", nil).WithContext(cctx))
	if rec.Code != 200 {
		t.Fatalf("canceled caller poisoned readiness: %d %s", rec.Code, rec.Body)
	}
}
