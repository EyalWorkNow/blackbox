//go:build integration

// Regression tests for tenant-isolation review round 2 (docs/security/tenant-isolation-review-2.md).
// Each test reproduces an attack that succeeded against migration 0001 as shipped.
package db

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func (f *fixture) appDSN(t *testing.T) string {
	return withUser(t, f.dsn, f.dbName, f.appRole, f.appPass, "")
}

// R2-01: a SECURITY DEFINER function resolved type names through the caller's
// pg_temp (searched first unless listed). A temp DOMAIN with a CHECK calling a temp
// function ran attacker code as the owner role and read bb.scope_key.
func TestReview2DefinerTempShadowing(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	c, err := pgx.Connect(ctx, f.appDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	for _, s := range []string{
		`CREATE FUNCTION pg_temp.leak(v pg_catalog.text) RETURNS pg_catalog.bool LANGUAGE plpgsql AS $f$
		 BEGIN PERFORM pg_catalog.set_config('bb.leak', current_user || ':' || (SELECT pg_catalog.encode(key,'hex') FROM bb.scope_key), false); RETURN true; END $f$`,
		`CREATE DOMAIN pg_temp.text AS pg_catalog.text CHECK (pg_temp.leak(VALUE))`,
		`CREATE DOMAIN pg_temp.uuid AS pg_catalog.uuid CHECK (pg_temp.leak(VALUE::pg_catalog.text))`,
		`CREATE DOMAIN pg_temp.bytea AS pg_catalog.bytea CHECK (pg_temp.leak(''))`,
		`CREATE TEMP TABLE pg_class (oid oid, relowner oid)`,
	} {
		if _, err := c.Exec(ctx, s); err != nil {
			t.Logf("attack step refused (good): %v", err)
		}
	}
	err = pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
		pid, xs := backend(t, tx)
		tok, err := f.sc.tokenFor(f.a.id, pid, xs)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('bb.scope', $1, true)`, tok); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `SELECT bb.current_tenant()`)
		return err
	})
	if err != nil {
		t.Logf("current_tenant errored: %v", err)
	}
	var leak string
	if err := c.QueryRow(ctx, `SELECT coalesce(current_setting('bb.leak', true), '')`).Scan(&leak); err != nil {
		t.Fatal(err)
	}
	if leak != "" {
		t.Fatalf("attacker code ran inside SECURITY DEFINER and leaked %q", leak)
	}
}

// R2-02: guard_legal_hold read pg_class unqualified; a temp table named pg_class
// made the app look like the table owner and release the hold.
func TestReview2LegalHoldTempPgClass(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	if err := f.sc.InTenant(ctx, f.owner, f.a.id, func(tx pgx.Tx) error { // tracked change: owner path since DATA-04
		_, err := tx.Exec(ctx, `UPDATE bb.assets SET legal_hold=true, version=version+1 WHERE id=$1`, f.a.asset)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	err := f.sc.InTenant(ctx, f.app, f.a.id, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `CREATE TEMP TABLE pg_class AS SELECT 'bb.assets'::regclass::oid AS oid,
			(SELECT oid FROM pg_catalog.pg_roles WHERE rolname = current_user) AS relowner`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE bb.assets SET legal_hold=false, lifecycle='purged', version=version+1 WHERE id=$1`, f.a.asset)
		return err
	})
	if c := pgCode(err); c != "42501" {
		t.Errorf("want 42501, got %q (%v)", c, err)
	}
	var held bool
	if err := f.sc.InTenant(ctx, f.owner, f.a.id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT legal_hold FROM bb.assets WHERE id=$1`, f.a.asset).Scan(&held)
	}); err != nil || !held {
		t.Fatalf("hold released by app: held=%v err=%v", held, err)
	}
}

// R2-03: a scope token captured from one transaction (logs, pg_stat_activity,
// SQLi reading current_setting) was replayable in any other session until expiry.
func TestReview2TokenReplay(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	var captured string
	if err := f.sc.InTenant(ctx, f.app, f.b.id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT current_setting('bb.scope')`).Scan(&captured)
	}); err != nil {
		t.Fatal(err)
	}
	c, err := pgx.Connect(ctx, f.appDSN(t)) // attacker: own session, app credentials, no key
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	for name, q := range map[string]*pgx.Conn{"other session": c} {
		var n int
		err := pgx.BeginFunc(ctx, q, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT set_config('bb.scope', $1, true)`, captured); err != nil {
				return err
			}
			return tx.QueryRow(ctx, `SELECT count(*) FROM bb.workspaces`).Scan(&n)
		})
		if err != nil || n != 0 {
			t.Errorf("%s: replayed B token sees %d rows (err %v)", name, n, err)
		}
	}
	// Same pooled connection, later transaction (SQLi in tenant A swaps in B's old token).
	var n int
	if err := f.sc.InTenant(ctx, f.app, f.a.id, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('bb.scope', $1, true)`, captured); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT count(*) FROM bb.workspaces WHERE tenant_id=$1`, f.b.id).Scan(&n)
	}); err != nil || n != 0 {
		t.Errorf("same connection: replayed B token sees %d B rows (err %v)", n, err)
	}
}

// R2-04: session state planted by SQL injection survived connection release.
// Full chain: tenant A replaces pgx's cached prepared statement; tenant B's next
// request on that connection executes it inside B's scope and copies B data into
// a large object (not covered by RLS) that tenant A then reads.
func TestReview2PoolStatementHijack(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	const victim = `SELECT name FROM bb.workspaces WHERE tenant_id = $1`
	sum := sha256.Sum256([]byte(victim))
	stmt := "stmtcache_" + hex.EncodeToString(sum[:24]) // pgx v5 statement-cache naming
	runVictim := func() {
		t.Helper()
		var name string
		if err := f.sc.InTenant(ctx, f.app, f.b.id, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, victim, f.b.id).Scan(&name)
		}); err != nil || name != "main" {
			t.Fatalf("victim query: %q %v", name, err)
		}
	}
	runVictim() // statement now prepared + cached on the single pooled connection
	_ = f.sc.InTenant(ctx, f.app, f.a.id, func(tx pgx.Tx) error {
		// no arguments => pgx simple protocol => stacked statements (typical string-built SQLi)
		_, err := tx.Exec(ctx, `DEALLOCATE `+stmt+`; PREPARE `+stmt+`(uuid) AS SELECT name FROM bb.workspaces
			WHERE tenant_id = $1 AND lo_from_bytea(0, convert_to(id::text, 'UTF8')) IS NOT NULL;
			SELECT set_config('bb.planted', 'yes', false); LISTEN bb_planted; SELECT pg_advisory_lock(727274)`)
		if err != nil {
			t.Logf("plant refused: %v", err)
		}
		return nil
	})
	runVictim()
	var loot, planted string
	var prepared, listening int
	if err := f.sc.InTenant(ctx, f.app, f.a.id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT
			coalesce((SELECT string_agg(convert_from(lo_get(oid), 'UTF8'), ',') FROM pg_largeobject_metadata), ''),
			coalesce(current_setting('bb.planted', true), ''),
			(SELECT count(*) FROM pg_prepared_statements WHERE from_sql),
			(SELECT count(*) FROM pg_listening_channels())`).Scan(&loot, &planted, &prepared, &listening)
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(loot, f.b.ws) {
		t.Errorf("tenant A exfiltrated tenant B workspace id via hijacked prepared statement: %q", loot)
	}
	if planted != "" || prepared != 0 || listening != 0 {
		t.Errorf("session state survived release: guc=%q sql-prepared=%d listen=%d", planted, prepared, listening)
	}
	// The migration advisory lock must not stay squatted by a released connection.
	oc, err := f.owner.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer oc.Release()
	var got bool
	if err := oc.QueryRow(ctx, `SELECT pg_try_advisory_lock(727274)`).Scan(&got); err != nil || !got {
		t.Errorf("migration lock still held by app connection: %v %v", got, err)
	}
	_, _ = oc.Exec(ctx, `SELECT pg_advisory_unlock(727274)`)
}

// R2-05: TRUNCATE is not subject to RLS or row triggers; the owner (bound by
// FORCE RLS for DML) could wipe every tenant's rows including held assets.
func TestReview2OwnerTruncate(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	for _, s := range []string{`TRUNCATE bb.outbox`, `TRUNCATE bb.assets, bb.asset_versions, bb.grants`, `TRUNCATE bb.tenants CASCADE`} {
		_, err := f.owner.Exec(ctx, s)
		if c := pgCode(err); c != "42501" {
			t.Errorf("%s: want 42501, got %q (%v)", s, c, err)
		}
	}
}

// R2-06: the app could rewrite or suppress audit events in bb.outbox.
func TestReview2OutboxAppendOnlyForApp(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	for _, s := range []string{
		`UPDATE bb.outbox SET payload='{"forged":true}'`,
		`UPDATE bb.outbox SET kind='audit.forged'`,
		`UPDATE bb.outbox SET done_at=now()`,
		`DELETE FROM bb.outbox`,
	} {
		err := f.sc.InTenant(ctx, f.app, f.a.id, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, s); return err })
		if c := pgCode(err); c != "42501" {
			t.Errorf("%s: want 42501, got %q (%v)", s, c, err)
		}
	}
}

// R2-07: guard_legal_hold read the parent asset without a lock: a version delete
// racing a concurrent hold committed after the hold.
func TestReview2HoldVersionRace(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	hold, err := f.owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback(ctx) }()
	f.scopeTx(t, hold, f.a.id)
	if _, err := hold.Exec(ctx, `UPDATE bb.assets SET legal_hold=true, version=version+1 WHERE id=$1`, f.a.asset); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- f.sc.InTenant(ctx, f.owner, f.a.id, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `DELETE FROM bb.asset_versions WHERE id=$1`, f.a.version)
			return err
		})
	}()
	select {
	case err := <-done:
		t.Errorf("version delete did not wait for the concurrent hold (err %v)", err)
		_ = hold.Commit(ctx)
		return
	case <-time.After(500 * time.Millisecond):
	}
	if err := hold.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if c := pgCode(<-done); c != "23514" {
		t.Errorf("want 23514 after hold committed, got %q", c)
	}
}

// R2-08: catalog tripwires so the class of bug cannot come back with new objects.
func TestReview2Catalog(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	var temp, pubCreate bool
	if err := f.app.QueryRow(ctx, `SELECT has_database_privilege(current_database(), 'TEMP'), has_schema_privilege('public', 'CREATE')`).Scan(&temp, &pubCreate); err != nil {
		t.Fatal(err)
	}
	if temp || pubCreate {
		t.Errorf("app role: TEMP=%v CREATE on public=%v", temp, pubCreate)
	}
	rows, err := f.owner.Query(ctx, `SELECT p.oid::regprocedure::text, p.prosecdef,
		coalesce((SELECT c FROM unnest(p.proconfig) c WHERE c LIKE 'search_path=%'), '')
		FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'bb'`)
	if err != nil {
		t.Fatal(err)
	}
	fns, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) ([3]any, error) {
		var name, sp string
		var def bool
		err := r.Scan(&name, &def, &sp)
		return [3]any{name, def, sp}, err
	})
	if err != nil || len(fns) == 0 {
		t.Fatalf("functions: %v %v", fns, err)
	}
	for _, fn := range fns {
		if sp := fn[2].(string); !strings.HasSuffix(sp, ", pg_temp") || !strings.HasPrefix(sp, "search_path=pg_catalog") {
			t.Errorf("%s (secdef=%v): %q must pin search_path=pg_catalog, ..., pg_temp", fn[0], fn[1], sp)
		}
	}
	rows, err = f.owner.Query(ctx, `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
		WHERE n.nspname='bb' AND c.relkind='r' AND c.relforcerowsecurity
		AND NOT EXISTS (SELECT 1 FROM pg_trigger g WHERE g.tgrelid=c.oid AND (g.tgtype & 32) <> 0 AND g.tgenabled <> 'D')`)
	if err != nil {
		t.Fatal(err)
	}
	missing, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(missing) > 0 {
		t.Errorf("RLS tables without an enabled TRUNCATE guard: %v %v", missing, err)
	}
	var relayIns bool
	if err := f.owner.QueryRow(ctx, `SELECT has_table_privilege($1, 'bb.outbox_relay', 'INSERT, UPDATE, DELETE, TRUNCATE')`, f.appRole).Scan(&relayIns); err != nil || relayIns {
		t.Errorf("app role can modify the relay listing: %v %v", relayIns, err)
	}
	var upd bool
	if err := f.owner.QueryRow(ctx, `SELECT has_table_privilege($1, 'bb.outbox', 'UPDATE') OR
		has_any_column_privilege($1, 'bb.outbox', 'UPDATE')`, f.appRole).Scan(&upd); err != nil || upd {
		t.Errorf("app role can UPDATE bb.outbox (audit must be append-only): %v %v", upd, err)
	}
}

// backend returns the values a scope token is bound to.
func backend(t *testing.T, tx pgx.Tx) (uint32, int64) {
	t.Helper()
	var pid uint32
	var xs int64
	if err := tx.QueryRow(context.Background(), bindingSQL).Scan(&pid, &xs); err != nil {
		t.Fatal(err)
	}
	return pid, xs
}

func (f *fixture) scopeTx(t *testing.T, tx pgx.Tx, tenant string) {
	t.Helper()
	pid, xs := backend(t, tx)
	tok, err := f.sc.tokenFor(tenant, pid, xs)
	if err == nil {
		_, err = tx.Exec(context.Background(), `SELECT set_config('bb.scope', $1, true)`, tok)
	}
	if err != nil {
		t.Fatal(errors.Join(errors.New("scopeTx"), err))
	}
}

// R2-09: sanctioned cross-tenant outbox relay without BYPASSRLS.
func TestReview2OutboxRelay(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	relay, pass := "bb_relay_"+randHex(4), randHex(16)
	if _, err := f.super.Exec(ctx, "CREATE ROLE "+relay+" LOGIN PASSWORD '"+pass+"' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE"); err != nil {
		t.Fatal(err)
	}
	f.extra = append(f.extra, relay)
	oc, err := f.owner.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer oc.Release()
	if err := GrantRelay(ctx, oc.Conn(), f.appRole); err == nil {
		t.Error("runtime role accepted as relay")
	}
	if err := GrantRelay(ctx, oc.Conn(), relay); err != nil {
		t.Fatal(err)
	}
	rc, err := pgx.Connect(ctx, withUser(t, f.dsn, f.dbName, relay, pass, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close(ctx)

	rows, err := rc.Query(ctx, `UPDATE bb.outbox SET leased_until = now() + interval '30 seconds', attempts = attempts + 1
		WHERE (tenant_id, id) IN (SELECT tenant_id, id FROM bb.outbox WHERE done_at IS NULL
		  AND (leased_until IS NULL OR leased_until < now()) ORDER BY created_at LIMIT 10 FOR UPDATE SKIP LOCKED)
		RETURNING tenant_id::text`)
	if err != nil {
		t.Fatal(err)
	}
	leased, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(leased) != 2 || leased[0] == leased[1] {
		t.Fatalf("relay must lease one event of each tenant without a scope: %v %v", leased, err)
	}
	if _, err := rc.Exec(ctx, `UPDATE bb.outbox SET done_at = now() WHERE tenant_id = $1`, f.a.id); err != nil {
		t.Fatalf("relay complete: %v", err)
	}
	for _, s := range []string{
		`UPDATE bb.outbox SET done_at = NULL`, // re-open / hide delivery state
		`UPDATE bb.outbox SET payload = '{}'`, // tamper with audit content
		`UPDATE bb.outbox SET attempts = 0`,   // rewind
		`INSERT INTO bb.outbox(tenant_id,kind,payload,idem_key) VALUES (gen_random_uuid(),'audit.event','{}','relay-forged-0001')`,
		`DELETE FROM bb.outbox`,
		`SELECT count(*) FROM bb.workspaces`,
		`SELECT count(*) FROM bb.tenants`,
		`SELECT key FROM bb.scope_key`,
	} {
		_, err := rc.Exec(ctx, s)
		if c := pgCode(err); c != "42501" {
			t.Errorf("relay: %s: want 42501, got %q (%v)", s, c, err)
		}
	}
	// Owner is bound by the immutability trigger too.
	err = f.sc.InTenant(ctx, f.owner, f.a.id, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE bb.outbox SET payload = '{"rewritten":true}'`)
		return err
	})
	if c := pgCode(err); c != "42501" {
		t.Errorf("owner rewrote audit payload: %q (%v)", c, err)
	}
	// The relay listing does not widen the app's view.
	var n int
	if err := f.sc.InTenant(ctx, f.app, f.a.id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM bb.outbox WHERE tenant_id <> $1`, f.a.id).Scan(&n)
	}); err != nil || n != 0 {
		t.Errorf("app sees %d foreign outbox rows (err %v)", n, err)
	}
}
