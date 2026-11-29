//go:build integration

// Fixes from the independent review of PR #8 (see docs/work/evidence/POOL.md).
package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/EyalWorkNow/blackbox/services/control/internal/auth"
	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
	"github.com/EyalWorkNow/blackbox/services/control/internal/pool"
)

// A scope token is no principal assertion and vice versa, even when both were
// signed for this very transaction with the same key.
func TestPoolScopeAndPrincipalAreNotInterchangeable(t *testing.T) {
	e := setupE2E(t)
	ctx := context.Background()
	acme, _ := e.provision(t, "acme", "acme-admin")
	err := e.sc.InTenant(ctx, e.app, acme, func(tx pgx.Tx) error {
		if err := e.sc.BindPrincipal(ctx, tx, db.Principal{SubjectID: e.subject(t, "acme-admin"), Email: "acme-admin@example.test", EmailVerified: true, StepUp: true}); err != nil {
			return err
		}
		var scope, principal string
		var n int
		if err := tx.QueryRow(ctx, `SELECT current_setting('bb.scope'), current_setting('bb.principal'), (SELECT count(*) FROM pool.subject_tenant_ids())`).
			Scan(&scope, &principal, &n); err != nil {
			return err
		}
		if n != 1 {
			t.Fatalf("control: valid assertion enumerates %d tenants", n)
		}
		var tenant *string
		if err := tx.QueryRow(ctx, `SELECT set_config('bb.scope', $1, true), set_config('bb.principal', $2, true)`, principal, scope).Scan(new(string), new(string)); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT bb.current_tenant()::text, (SELECT count(*) FROM pool.subject_tenant_ids())`).Scan(&tenant, &n); err != nil {
			return err
		}
		if tenant != nil || n != 0 {
			t.Fatalf("swapped: principal accepted as scope (%v) or scope as principal (%d tenants)", tenant, n)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Failed verifications from one address cannot lock out valid tokens from it,
// and behind a trusted proxy each forwarded client has its own bucket.
func TestPoolAuthFailureLimitBehindTrustedProxy(t *testing.T) {
	e := setupE2E(t)
	ctx := context.Background()
	e.provision(t, "acme", "acme-admin")
	v, err := auth.NewVerifier(ctx, auth.Config{Issuer: e.idp.Issuer(), Audience: "bb-control", AllowedAZP: []string{"bb-portal", "bb-desktop"}})
	if err != nil {
		t.Fatal(err)
	}
	svc := &pool.Service{DB: e.svc.DB, Scoper: e.svc.Scoper, Verifier: v, CursorKey: e.svc.CursorKey, Log: quiet, StepUp: e.svc.StepUp, Life: e.svc.Life,
		AuthFailPerAddr: pool.Limit{Burst: 3, Every: time.Hour, FailOpen: true},
		TrustedProxies:  []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}}
	srv := httptest.NewServer(Routes(quiet, svc.Register))
	defer srv.Close()
	get := func(tok string, xff string) int {
		req, _ := http.NewRequest("GET", srv.URL+"/v1/rooms", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	for i := range 3 {
		if st := get("garbage", "198.51.100.1"); st != 401 {
			t.Fatalf("failure %d: %d", i, st)
		}
	}
	if st := get("garbage", "198.51.100.1"); st != 429 {
		t.Fatalf("4th failure from the same forwarded client: %d, want 429", st)
	}
	if st := get("garbage", "198.51.100.2"); st != 401 {
		t.Fatalf("another client behind the proxy is throttled: %d", st)
	}
	if st := get("garbage", "203.0.113.7, 198.51.100.1"); st != 429 {
		t.Fatalf("a spoofed left-most entry escaped the bucket: %d", st)
	}
	if st := get(e.token(t, "acme-admin"), "198.51.100.1"); st != 200 {
		t.Fatalf("valid token from the throttled client: %d, want 200", st)
	}
}

// The guest limit must not need a second connection while the request holds
// one: with a 2-connection pool, 16 concurrent guest requests all succeed.
func TestPoolGuestLimiterDoesNotStarveThePool(t *testing.T) {
	e := setupE2E(t)
	ctx := context.Background()
	acme, ws := e.provision(t, "acme", "acme-admin")
	room := e.do(t, "acme-admin", "POST", "/v1/rooms", map[string]any{"workspace_id": ws, "name": "r", "template": "empty", "nda_required": false})
	e.want(t, room, 201, "")
	e.want(t, e.do(t, "acme-admin", "POST", "/v1/rooms/"+room.str("id")+"/publish", nil), 200, "")
	inv := e.do(t, "acme-admin", "POST", "/v1/rooms/"+room.str("id")+"/invitations", map[string]any{"email": "investor-one@example.test", "expires_in_hours": 1})
	e.want(t, e.do(t, "investor-one", "POST", "/v1/invitations/redeem", map[string]any{"token": inv.str("token"), "accept_nda": false}), 200, "")

	small, err := db.NewPool(ctx, e.app.Config().ConnString()+"&pool_max_conns=2")
	if err != nil {
		t.Fatal(err)
	}
	defer small.Close()
	v, err := auth.NewVerifier(ctx, auth.Config{Issuer: e.idp.Issuer(), Audience: "bb-control", AllowedAZP: []string{"bb-portal", "bb-desktop"}})
	if err != nil {
		t.Fatal(err)
	}
	svc := &pool.Service{DB: small, Scoper: e.svc.Scoper, Verifier: v, CursorKey: e.svc.CursorKey, Log: quiet, StepUp: e.svc.StepUp, Life: e.svc.Life}
	srv := httptest.NewServer(Routes(quiet, svc.Register))
	defer srv.Close()
	tok := e.token(t, "investor-one")
	var mu sync.Mutex
	got := map[int]int{}
	var wg sync.WaitGroup
	start := time.Now()
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, _ := e.rawDo(srv.URL, tok, "GET", "/v1/rooms/"+room.str("id"), nil, pool.TenantHeader, acme)
			mu.Lock()
			got[st]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	t.Logf("16 concurrent guest requests on a 2-connection pool: %v in %v", got, time.Since(start).Round(time.Millisecond))
	if got[200] != 16 {
		t.Fatalf("statuses %v, want 16 x 200 (503 = the limiter starved the pool)", got)
	}
}

// `control migrate` refuses a schema owner that is a superuser or BYPASSRLS.
func TestMigrateRefusesPrivilegedOwner(t *testing.T) {
	dsn := os.Getenv("BLACKBOX_TEST_PG_OWNER_DSN") // the container's superuser
	if dsn == "" {
		t.Fatal("BLACKBOX_TEST_PG_OWNER_DSN not set")
	}
	dir := t.TempDir()
	kf := filepath.Join(dir, "k")
	if err := os.WriteFile(kf, []byte(strings.Repeat("ab", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"BLACKBOX_PG_OWNER_DSN": dsn, "BLACKBOX_APP_ROLE": "nobody", "BLACKBOX_SCOPE_KEY_FILE": kf, "BLACKBOX_LEDGER_KEY_FILE": kf}
	err := migrate(context.Background(), func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	if err == nil || !strings.Contains(err.Error(), "NOSUPERUSER NOBYPASSRLS") {
		t.Fatalf("superuser owner: %v", err)
	}
}
