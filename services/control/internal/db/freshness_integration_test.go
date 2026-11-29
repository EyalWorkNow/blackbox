//go:build integration

package db

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DATA-04 freshness (master directive §9): the revocation ledger is consulted
// online at every key-release decision, so restores of the main database that
// keep its fingerprint and look freshly reconciled still cannot resurrect access.
func TestRevocationAuthority(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a := l.a
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}
	dbOnly := func(asset, mem string) bool { // the main database's own answer, without the authority
		t.Helper()
		var ok bool
		if err := l.sc.InTenant(ctx, l.appPool, a.id, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT bb.access_allowed($1, $2, 'view')`, asset, mem).Scan(&ok)
		}); err != nil {
			t.Fatalf("db-only decision: %v", err)
		}
		return ok
	}
	decide := func(asset, mem string) bool {
		t.Helper()
		ok, err := l.app.AccessAllowed(ctx, a.id, asset, mem, "view")
		if err != nil {
			t.Fatalf("decision: %v", err)
		}
		return ok
	}
	var grant string
	l.query(t, a.id, []any{&grant}, `SELECT id::text FROM bb.grants WHERE asset_id=$1 AND membership_id=$2`, a.asset, a.mem)
	control, _, _ := l.newAsset(t, a, 0) // never revoked: positive control
	if !decide(a.asset, a.mem) || !decide(control, a.mem) {
		t.Fatal("baseline must allow")
	}

	t.Run("pg_restore into the SAME database (fingerprint unchanged)", func(t *testing.T) {
		pgExec := os.Getenv("BLACKBOX_TEST_PG_EXEC") // e.g. "docker exec -i bb-pg-it": PostgreSQL 18 client tools
		if pgExec == "" {
			t.Fatal("BLACKBOX_TEST_PG_EXEC not set (real pg_dump/pg_restore 18 required; never skipped silently)")
		}
		u, _ := url.Parse(l.dsn)
		super := u.User.Username()
		run := func(stdin []byte, args string) []byte {
			t.Helper()
			cmd := exec.Command("sh", "-c", pgExec+" "+args)
			cmd.Stdin = bytes.NewReader(stdin)
			var out, errb bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &errb
			if err := cmd.Run(); err != nil {
				t.Fatalf("%s: %v\n%s", args, err, errb.String())
			}
			return out.Bytes()
		}
		var fpBefore string
		l.query(t, a.id, []any{&fpBefore}, `SELECT bb.db_fingerprint()`)
		dump := run(nil, fmt.Sprintf("pg_dump -U %s -Fc -d %s", super, l.dbName))

		if _, err := l.app.RevokeGrant(ctx, a.id, grant); err != nil {
			t.Fatal(err)
		}
		if decide(a.asset, a.mem) {
			t.Fatal("revocation not effective")
		}
		if _, err := l.rec.Run(ctx); err != nil { // the DB is now "freshly reconciled"
			t.Fatal(err)
		}

		mustExec(t, l.super, fmt.Sprintf(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='%s' AND pid<>pg_backend_pid()`, l.dbName))
		l.resetPools()
		run(dump, fmt.Sprintf("pg_restore -U %s --clean --if-exists --single-transaction -d %s", super, l.dbName))
		l.resetPools()

		var fpAfter string
		var stillOpen bool
		l.query(t, a.id, []any{&fpAfter, &stillOpen}, `SELECT bb.db_fingerprint(), (SELECT revoked_at IS NULL FROM bb.grants WHERE id=$1)`, grant)
		if fpAfter != fpBefore || !stillOpen {
			t.Fatalf("setup: fingerprint %q→%q, grant still open in restored DB: %v", fpBefore, fpAfter, stillOpen)
		}
		if !dbOnly(a.asset, a.mem) {
			t.Fatal("setup: the restored DB should (wrongly) allow on its own — that is the gap being closed")
		}
		t.Log("restored DB alone: ALLOW (fingerprint unchanged, reconciled recently) — the pre-authority 60 s gap")
		if decide(a.asset, a.mem) {
			t.Fatal("RESURRECTED: key release allowed after same-database restore")
		}
		t.Log("with the online revocation authority: DENY")
		if !decide(control, a.mem) {
			t.Fatal("positive control must still allow")
		}
		if _, err := l.rec.Run(ctx); err != nil {
			t.Fatal(err)
		}
		if dbOnly(a.asset, a.mem) || decide(a.asset, a.mem) {
			t.Fatal("after reconcile the DB itself must deny too")
		}
	})

	t.Run("partial restore of one table (superuser rewinds grants)", func(t *testing.T) {
		g2asset, _, _ := l.newAsset(t, a, 0)
		var g2 string
		l.query(t, a.id, []any{&g2}, `SELECT id::text FROM bb.grants WHERE asset_id=$1`, g2asset)
		if _, err := l.app.RevokeGrant(ctx, a.id, g2); err != nil {
			t.Fatal(err)
		}
		sc, err := pgx.Connect(ctx, onDB(t, l.dsn, l.dbName))
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{`ALTER TABLE bb.grants DISABLE TRIGGER USER`,
			fmt.Sprintf(`UPDATE bb.grants SET revoked_at = NULL WHERE id = '%s'`, g2), `ALTER TABLE bb.grants ENABLE TRIGGER USER`} {
			if _, err := sc.Exec(ctx, s); err != nil {
				t.Fatal(err)
			}
		}
		sc.Close(ctx)
		if !dbOnly(g2asset, a.mem) {
			t.Fatal("setup: rewound row should make the DB allow on its own")
		}
		if decide(g2asset, a.mem) {
			t.Fatal("RESURRECTED: partially restored grant released a key")
		}
	})

	t.Run("phantom revocation (in the ledger, DB commit failed) denies immediately", func(t *testing.T) {
		asset, _, _ := l.newAsset(t, a, 0)
		var g string
		l.query(t, a.id, []any{&g}, `SELECT id::text FROM bb.grants WHERE asset_id=$1`, asset)
		failing := l.app
		failing.afterAppend = func() error { return errors.New("simulated crash") }
		if _, err := failing.RevokeGrant(ctx, a.id, g); !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatal(err)
		}
		if !dbOnly(asset, a.mem) {
			t.Fatal("setup: DB did not commit the revocation")
		}
		if decide(asset, a.mem) {
			t.Fatal("ledger-recorded revocation ignored")
		}
	})

	t.Run("authority unreachable or not authentic → deny", func(t *testing.T) {
		down, err := pgxpool.New(ctx, onDB(t, l.ledgerDSN, "no_such_ledger"))
		if err != nil {
			t.Fatal(err)
		}
		defer down.Close()
		for name, st := range map[string]ledger.Store{
			"unreachable":     {Pool: down, Key: l.ledgerKey, StateKey: l.stateKey},
			"wrong state key": {Pool: l.ledger.Pool, Key: l.ledgerKey, StateKey: []byte(randHex(32))},
		} {
			lc := l.app
			lc.Ledger = st
			if ok, err := lc.AccessAllowed(ctx, a.id, control, a.mem, "view"); ok || !errors.Is(err, ErrAuthzPending) {
				t.Errorf("%s: allowed=%v err=%v", name, ok, err)
			}
		}
	})

	t.Run("race: no key released after revocation returns", func(t *testing.T) {
		asset, _, _ := l.newAsset(t, a, 0)
		var g string
		l.query(t, a.id, []any{&g}, `SELECT id::text FROM bb.grants WHERE asset_id=$1`, asset)
		var revoked atomic.Bool
		var late, post atomic.Int64
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for range 6 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					after := revoked.Load() // read BEFORE deciding: decision started after revoke returned
					ok, err := l.app.AccessAllowed(ctx, a.id, asset, a.mem, "view")
					if after {
						post.Add(1)
						if err == nil && ok {
							late.Add(1)
						}
					}
				}
			}()
		}
		if _, err := l.app.RevokeGrant(ctx, a.id, g); err != nil {
			t.Fatal(err)
		}
		revoked.Store(true)
		for post.Load() < 300 {
			runtime.Gosched()
		}
		close(stop)
		wg.Wait()
		if n := late.Load(); n != 0 {
			t.Fatalf("%d keys released by decisions that started after revocation returned", n)
		}
		t.Logf("%d decisions started after revocation returned: 0 released a key", post.Load())
	})

	// The stated threat-model boundary: if the main DB AND the ledger are rolled
	// back together to the same point, nothing inside them can tell. This test
	// asserts today's behaviour so the limitation stays visible; an external
	// WORM/KMS checkpoint (revocation-recovery.md §5) is the planned fix and will flip it.
	t.Run("KNOWN LIMITATION: combined rollback of main DB and ledger", func(t *testing.T) {
		asset, _, _ := l.newAsset(t, a, 0)
		var g string
		l.query(t, a.id, []any{&g}, `SELECT id::text FROM bb.grants WHERE asset_id=$1`, asset)
		snap := func(src, dst string) {
			mustExec(t, l.super, fmt.Sprintf(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='%s' AND pid<>pg_backend_pid()`, src))
			mustExec(t, l.super, fmt.Sprintf(`CREATE DATABASE %s TEMPLATE %s`, dst, src))
			l.resetPools()
		}
		swap := func(live, bk string) {
			mustExec(t, l.super, fmt.Sprintf(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname IN ('%s','%s') AND pid<>pg_backend_pid()`, live, bk))
			mustExec(t, l.super, fmt.Sprintf(`ALTER DATABASE %s RENAME TO %s_rolled`, live, live))
			mustExec(t, l.super, fmt.Sprintf(`ALTER DATABASE %s RENAME TO %s`, bk, live))
			l.resetPools()
		}
		t.Cleanup(func() {
			for _, d := range []string{l.dbName + "_cb", l.ledgerDB + "_cb", l.dbName + "_rolled", l.ledgerDB + "_rolled"} {
				_, _ = l.super.Exec(ctx, "DROP DATABASE IF EXISTS "+d+" WITH (FORCE)")
			}
		})
		snap(l.dbName, l.dbName+"_cb")
		snap(l.ledgerDB, l.ledgerDB+"_cb")
		if _, err := l.app.RevokeGrant(ctx, a.id, g); err != nil {
			t.Fatal(err)
		}
		if decide(asset, a.mem) {
			t.Fatal("revocation not effective")
		}
		swap(l.dbName, l.dbName+"_cb")
		swap(l.ledgerDB, l.ledgerDB+"_cb")
		if _, err := l.rec.Run(ctx); err != nil {
			t.Fatalf("consistent joint rollback is not detectable, reconcile should pass: %v", err)
		}
		if !decide(asset, a.mem) {
			t.Fatal("limitation no longer reproduces — update revocation-recovery.md and this test")
		}
		t.Log("KNOWN LIMITATION reproduced: joint rollback of DB+ledger resurrects the revoked grant (needs an external anchor)")
	})
}

// AI review r2 of the revocation authority: one test per finding.
func TestAuthorityReviewR2(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a := l.a
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}
	entries := func() int {
		all, err := l.ledger.Since(ctx, 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		return len(all)
	}

	t.Run("H1 separators cannot be smuggled into a fact", func(t *testing.T) {
		asset, _, _ := l.newAsset(t, a, 0)
		if _, err := l.app.Tombstone(ctx, a.id, asset); err != nil {
			t.Fatal(err)
		}
		n0 := entries()
		forged := "x;99|" + a.id + "|asset.restore|" + asset + "|"
		if _, err := l.app.SetMembershipStatus(ctx, a.id, a.mem, forged); err == nil || errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("injected detail must be refused before the ledger: %v", err)
		}
		if n := entries(); n != n0 {
			t.Fatalf("injected request reached the ledger (%d → %d)", n0, n)
		}
		if _, err := l.ledger.Append(ctx, a.id, "membership.status", a.mem, forged); err == nil {
			t.Fatal("ledger accepted a detail with separators")
		}
		// The variant that was actually reachable: ';' alone (the old CHECK only
		// excluded '|'). It made every later answer for that membership
		// "malformed" — a permanent deny, since the ledger is append-only.
		for _, d := range []string{"x;y", "active;"} {
			if _, err := l.app.SetMembershipStatus(ctx, a.id, a.mem, d); err == nil || errors.Is(err, ErrOutcomeUnknown) {
				t.Fatalf("detail %q must be refused before the ledger: %v", d, err)
			}
			if _, err := l.ledger.Append(ctx, a.id, "membership.status", a.mem, d); err == nil {
				t.Fatalf("ledger accepted detail %q", d)
			}
		}
		if n := entries(); n != n0 {
			t.Fatalf("separator payloads reached the ledger (%d → %d)", n0, n)
		}
		if ok, err := l.app.AccessAllowed(ctx, a.id, asset, a.mem, "view"); ok || err != nil {
			t.Fatalf("tombstoned asset: allowed=%v err=%v", ok, err)
		}
	})

	t.Run("H2 non-canonical ids are refused, not silently unmatched", func(t *testing.T) {
		// The DB must say "active" while the ledger says "tombstoned" (as after a
		// restore), otherwise the DB alone would deny and the test would be vacuous.
		asset, _, _ := l.newAsset(t, a, 0)
		failing := l.app
		failing.afterAppend = func() error { return errors.New("simulated crash") }
		if _, err := failing.Tombstone(ctx, a.id, asset); !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatal(err)
		}
		if st, _ := l.state(t, a.id, asset); st != "active" {
			t.Fatalf("setup: DB state %s", st)
		}
		up := strings.ToUpper(asset)
		ok, err := l.app.AccessAllowed(ctx, a.id, up, a.mem, "view")
		if ok || err == nil {
			t.Fatalf("upper-case asset id: allowed=%v err=%v", ok, err)
		}
	})

	t.Run("L2 the scheduler widening is SELECT-only, even for a role given write privileges", func(t *testing.T) {
		role, pass := "bb_purge_"+randHex(4), randHex(16)
		mustExec(t, l.super, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE", role, pass))
		l.extra = append(l.extra, role)
		oc, err := l.owner.Pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer oc.Release()
		if err := GrantPurgeScheduler(ctx, oc.Conn(), role); err != nil {
			t.Fatal(err)
		}
		if _, err := oc.Exec(ctx, "GRANT UPDATE (legal_hold) ON bb.assets TO "+role); err != nil { // a later mistake
			t.Fatal(err)
		}
		c, err := pgx.Connect(ctx, withUser(t, l.dsn, l.dbName, role, pass, ""))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(ctx)
		tag, err := c.Exec(ctx, `UPDATE bb.assets SET legal_hold = true`)
		if err != nil || tag.RowsAffected() != 0 {
			t.Fatalf("scheduler role wrote through the widened policy: rows=%d err=%v", tag.RowsAffected(), err)
		}
		other := "bb_purge_" + randHex(4)
		mustExec(t, l.super, fmt.Sprintf("CREATE ROLE %s NOLOGIN", other))
		l.extra = append(l.extra, other)
		if _, err := oc.Exec(ctx, "GRANT USAGE ON SCHEMA bb TO "+other+"; GRANT SELECT ON bb.grants TO "+other); err != nil {
			t.Fatal(err)
		}
		if err := GrantPurgeScheduler(ctx, oc.Conn(), other); err == nil {
			t.Fatal("role with other bb privileges accepted as scheduler")
		}
	})
}
