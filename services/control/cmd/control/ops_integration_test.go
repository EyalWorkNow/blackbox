//go:build integration

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/EyalWorkNow/blackbox/services/control/internal/config"
)

// OPS: /v1/readyz reflects the real dependencies of a data-pool server: the
// database, the revocation ledger, the authorization state (reconciled with
// the ledger, same check every request makes) and the rollback anchor.
func TestReadyzReflectsDependencies(t *testing.T) {
	e := setupE2E(t)
	ctx := context.Background()
	get := func(o *Ops) (int, map[string]string) {
		t.Helper()
		o.CacheTTL = time.Nanosecond // every probe re-evaluates (state changes between probes)
		srv := httptest.NewServer(o.OpsHandler())
		defer srv.Close()
		resp, err := http.Get(srv.URL + "/readyz")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		var body struct{ Checks map[string]string }
		if err := json.Unmarshal(b, &body); err != nil {
			t.Fatalf("%s: %v", b, err)
		}
		t.Logf("readyz %d %s", resp.StatusCode, b)
		return resp.StatusCode, body.Checks
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil)) // check errors are logged, never returned
	slow := time.Minute                                  // shared, heavily loaded test hosts; production uses the 5 s default
	dev := &Ops{Log: log, Checks: poolChecks(e.svc, config.EnvDev, nil), Timeout: slow}
	if code, c := get(dev); code != 200 || c["authz_ready"] != "ok" || c["database"] != "ok" || c["ledger"] != "ok" || c["rollback_anchor"] != "disabled-dev-only" {
		t.Fatalf("reconciled dev server must be ready: %d %v", code, c)
	}
	// Outside dev the unwired anchor keeps the server out of rotation.
	if code, c := get(&Ops{Log: log, Checks: poolChecks(e.svc, config.EnvProd, nil), Timeout: slow}); code != 503 || c["rollback_anchor"] != "fail" || c["authz_ready"] != "ok" {
		t.Fatalf("prod without anchor must not be ready: %d %v", code, c)
	}
	// A wired anchor decides the anchor check in every environment.
	if code, c := get(&Ops{Log: log, Checks: poolChecks(e.svc, config.EnvProd, stubAnchor{nil}), Timeout: slow}); code != 200 || c["rollback_anchor"] != "ok" {
		t.Fatalf("prod with a healthy anchor must be ready: %d %v", code, c)
	}
	if code, c := get(&Ops{Log: log, Checks: poolChecks(e.svc, config.EnvDev, stubAnchor{errors.New("rolled back")}), Timeout: slow}); code != 503 || c["rollback_anchor"] != "fail" {
		t.Fatalf("anchor failure must make dev not ready too: %d %v", code, c)
	}
	// Stale authorization state: not ready, exactly when requests fail closed.
	if _, err := e.owner.Exec(ctx, `UPDATE bb.authz_state SET reconciled_at = now() - interval '2 hours'`); err != nil {
		t.Fatal(err)
	}
	if code, c := get(dev); code != 503 || c["authz_ready"] != "fail" || c["database"] != "ok" {
		t.Fatalf("stale authz state must be not ready: %d %v", code, c)
	}
	e.reconcile(t)
	if code, _ := get(dev); code != 200 {
		t.Fatal("ready again after reconcile")
	}
	// Ledger unreachable.
	down, err := pgxpool.New(ctx, pgURL(t, e.ledger.Pool.Config().ConnString(), "no_such_ledger_db", e.ledger.Pool.Config().ConnConfig.User, e.ledger.Pool.Config().ConnConfig.Password))
	if err != nil {
		t.Fatal(err)
	}
	defer down.Close()
	checks := poolChecks(e.svc, config.EnvDev, nil)
	for i := range checks {
		if checks[i].Name == "ledger" {
			checks[i].Run = down.Ping
		}
	}
	if code, c := get(&Ops{Log: log, Checks: checks, Timeout: slow}); code != 503 || c["ledger"] != "fail" {
		t.Fatalf("ledger down must be not ready: %d %v", code, c)
	}
}

type stubAnchor struct{ err error }

func (s stubAnchor) Status(context.Context) error { return s.err }
