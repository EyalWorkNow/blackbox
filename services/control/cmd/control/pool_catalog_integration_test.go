//go:build integration

// Catalog tripwires for schema pool (workstream D), mirroring the core bb
// checks (TestReview2Catalog, TestTenantIsolation): pinned search_path on every
// function, an explicit SECURITY DEFINER allowlist, a fixed table set, ENABLE +
// FORCE RLS with permissive AND restrictive tenant policies, an enabled
// TRUNCATE guard, no DELETE/TRUNCATE for the runtime role, unreadable global
// index tables, and the fixed set of pool triggers installed on bb tables.
// The test then applies each regression it guards against (inside a rolled-
// back savepoint) and requires the check to report it: a mutation check of the
// test itself.
package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
)

var (
	poolTables       = []string{"answers", "asset_meta", "datasets", "folders", "invitation_tokens", "nda_acceptances", "questions", "room_folders", "room_items", "room_meta", "room_versions", "subject_tenants"}
	poolGlobalTables = []string{"invitation_tokens", "subject_tenants"}
	// Every SECURITY DEFINER function of schema pool. The runtime may execute
	// exactly db.PoolFunctions; the trigger functions run only as triggers.
	poolDefiners = []string{"pool.authz_ready()", "pool.index_invitation_token()", "pool.index_subject_tenant()",
		"pool.redeem_invitation(bytea,uuid,text,boolean,boolean,boolean,text)", "pool.subject_tenant_ids(uuid)"}
	poolTriggersOnBB = []string{"bb.invitations/pool_guard_invitation", "bb.invitations/pool_index_token",
		"bb.memberships/pool_freeze_subject", "bb.memberships/pool_index_subject"}
)

// poolCatalogViolations returns every violated rule (empty = clean).
func poolCatalogViolations(t *testing.T, ctx context.Context, tx pgx.Tx, app string) []string {
	t.Helper()
	var v []string
	add := func(f string, a ...any) { v = append(v, fmt.Sprintf(f, a...)) }
	strs := func(q string, args ...any) []string {
		rows, err := tx.Query(ctx, q, args...)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		out, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return out
	}

	// tables: fixed set
	if got := strs(`SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'pool' AND c.relkind IN ('r', 'p', 'v', 'm', 'f') ORDER BY 1`); !slices.Equal(got, poolTables) {
		add("table set changed (new relation needs an RLS review): %v", got)
	}
	// tenant tables: RLS enabled and forced; one permissive and one restrictive
	// policy, both for ALL commands and PUBLIC, both keyed on bb.current_tenant()
	for _, x := range strs(`SELECT c.relname || ':' || c.relrowsecurity || ':' || c.relforcerowsecurity || ':' ||
		  count(p.oid) FILTER (WHERE p.polpermissive) || ':' || count(p.oid) FILTER (WHERE NOT p.polpermissive) || ':' ||
		  count(p.oid) FILTER (WHERE p.polcmd <> '*' OR p.polroles <> '{0}'
		    OR pg_get_expr(p.polqual, p.polrelid) NOT LIKE '%tenant_id = ( SELECT bb.current_tenant()%'
		    OR pg_get_expr(p.polwithcheck, p.polrelid) NOT LIKE '%tenant_id = ( SELECT bb.current_tenant()%')
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace LEFT JOIN pg_policy p ON p.polrelid = c.oid
		WHERE n.nspname = 'pool' AND c.relkind = 'r' AND NOT c.relname = ANY ($1) GROUP BY c.relname, c.relrowsecurity, c.relforcerowsecurity`, poolGlobalTables) {
		if f := strings.Split(x, ":"); f[1] != "true" || f[2] != "true" || f[3] != "1" || f[4] != "1" || f[5] != "0" {
			add("tenant table %s: rls=%s force=%s permissive=%s restrictive=%s non-tenant-policies=%s", f[0], f[1], f[2], f[3], f[4], f[5])
		}
	}
	// global index tables: no runtime privilege of any kind
	for _, x := range strs(`SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'pool' AND c.relname = ANY ($2) AND (has_table_privilege($1, c.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
		  OR has_any_column_privilege($1, c.oid, 'SELECT, INSERT, UPDATE, REFERENCES'))`, app, poolGlobalTables) {
		add("global index %s is reachable by the runtime role", x)
	}
	// every table: enabled TRUNCATE guard; runtime never DELETE/TRUNCATE/REFERENCES/TRIGGER
	for _, x := range strs(`SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'pool' AND c.relkind = 'r' AND NOT EXISTS (SELECT 1 FROM pg_trigger g WHERE g.tgrelid = c.oid
		  AND (g.tgtype & 32) <> 0 AND g.tgenabled <> 'D' AND g.tgfoid = 'bb.deny_truncate()'::regprocedure)`) {
		add("%s has no enabled TRUNCATE guard", x)
	}
	for _, x := range strs(`SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'pool' AND c.relkind = 'r' AND has_table_privilege($1, c.oid, 'DELETE, TRUNCATE, REFERENCES, TRIGGER')`, app) {
		add("runtime role may DELETE/TRUNCATE/REFERENCES/TRIGGER %s", x)
	}
	// functions: pinned search_path, definer allowlist, execute surface, ownership
	for _, x := range strs(`SELECT p.oid::regprocedure::text || '|' || p.prosecdef || '|' ||
		  coalesce((SELECT c FROM unnest(p.proconfig) c WHERE c LIKE 'search_path=%'), '') || '|' ||
		  has_function_privilege($1, p.oid, 'EXECUTE') || '|' ||
		  EXISTS (SELECT 1 FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a WHERE a.grantee = 0) || '|' ||
		  (p.proowner = (SELECT nspowner FROM pg_namespace WHERE nspname = 'pool'))
		FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'pool' ORDER BY 1`, app) {
		f := strings.Split(x, "|")
		name, def, sp, exec, public, owned := f[0], f[1] == "true", f[2], f[3] == "true", f[4] == "true", f[5] == "true"
		if !strings.HasPrefix(sp, "search_path=pg_catalog") || !strings.HasSuffix(sp, ", pg_temp") {
			add("%s: search_path %q is not pinned (pg_catalog, ..., pg_temp)", name, sp)
		}
		if def != slices.Contains(poolDefiners, name) {
			add("%s: SECURITY DEFINER=%v, allowlist says %v", name, def, !def)
		}
		allowed := slices.ContainsFunc(db.PoolFunctions, func(s string) bool { return strings.ReplaceAll(s, " ", "") == name })
		if exec != allowed {
			add("%s: runtime EXECUTE=%v, expected %v", name, exec, allowed)
		}
		if public {
			add("%s: EXECUTE granted to PUBLIC", name)
		}
		if !owned {
			add("%s: not owned by the schema owner", name)
		}
	}
	// pool triggers on core tables: fixed set, all enabled
	if got := strs(`SELECT c.relnamespace::regnamespace || '.' || c.relname || '/' || g.tgname FROM pg_trigger g JOIN pg_class c ON c.oid = g.tgrelid
		JOIN pg_proc p ON p.oid = g.tgfoid WHERE p.pronamespace = 'pool'::regnamespace AND c.relnamespace = 'bb'::regnamespace AND g.tgenabled <> 'D' ORDER BY 1`); !slices.Equal(got, poolTriggersOnBB) {
		add("pool triggers on bb tables changed or disabled: %v", got)
	}
	// schema: owner-owned, no CREATE for the runtime, no PUBLIC usage
	var create, pubUsage bool
	if err := tx.QueryRow(ctx, `SELECT has_schema_privilege($1, 'pool', 'CREATE'),
		EXISTS (SELECT 1 FROM pg_namespace n, aclexplode(n.nspacl) a WHERE n.nspname = 'pool' AND a.grantee = 0)`, app).Scan(&create, &pubUsage); err != nil {
		t.Fatal(err)
	}
	if create || pubUsage {
		add("schema pool: runtime CREATE=%v PUBLIC usage=%v", create, pubUsage)
	}
	return v
}

func TestPoolCatalog(t *testing.T) {
	e := setupE2E(t)
	ctx := context.Background()
	tx, err := e.owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if v := poolCatalogViolations(t, ctx, tx, e.appRole); len(v) != 0 {
		t.Fatalf("catalog violations:\n%s", strings.Join(v, "\n"))
	}

	// Behaviour, not only metadata: the owner cannot TRUNCATE any pool table.
	for _, tbl := range poolTables {
		if _, err := tx.Exec(ctx, `SAVEPOINT s`); err != nil {
			t.Fatal(err)
		}
		// CASCADE, so an FK reference cannot answer first (0A000): the guard must.
		_, err := tx.Exec(ctx, `TRUNCATE pool.`+tbl+` CASCADE`)
		if err == nil || !strings.Contains(err.Error(), "42501") {
			t.Errorf("owner TRUNCATE pool.%s CASCADE: %v", tbl, err)
		}
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT s`); err != nil {
			t.Fatal(err)
		}
	}

	app := pgx.Identifier{e.appRole}.Sanitize()
	mutations := []struct{ sql, want string }{
		{`ALTER FUNCTION pool.redeem_invitation(bytea, uuid, text, boolean, boolean, boolean, text) RESET search_path`, "redeem_invitation(bytea,uuid,text,boolean,boolean,boolean,text): search_path"},
		{`ALTER FUNCTION pool.audit_event(uuid, text, uuid, text, text, uuid, text) SET search_path = public, pg_temp`, "audit_event(uuid,text,uuid,text,text,uuid,text): search_path"},
		{`ALTER FUNCTION pool.audit_deny(uuid, text, uuid, text, text, uuid, text, text) SECURITY DEFINER`, "audit_deny(uuid,text,uuid,text,text,uuid,text,text): SECURITY DEFINER=true"},
		{`GRANT EXECUTE ON FUNCTION pool.audit_event(uuid, text, uuid, text, text, uuid, text) TO PUBLIC`, "EXECUTE granted to PUBLIC"},
		{`GRANT EXECUTE ON FUNCTION pool.index_invitation_token() TO ` + app, "index_invitation_token(): runtime EXECUTE=true"},
		{`ALTER TABLE pool.datasets NO FORCE ROW LEVEL SECURITY`, "tenant table datasets: rls=true force=false"},
		{`ALTER TABLE pool.room_items DISABLE ROW LEVEL SECURITY`, "tenant table room_items: rls=false"},
		{`DROP POLICY tenant_guard ON pool.folders`, "tenant table folders: rls=true force=true permissive=1 restrictive=0"},
		{`CREATE POLICY leak ON pool.answers AS PERMISSIVE FOR SELECT USING (true)`, "tenant table answers: rls=true force=true permissive=2"},
		{`ALTER TABLE pool.questions DISABLE TRIGGER deny_truncate`, "questions has no enabled TRUNCATE guard"},
		{`CREATE TABLE pool.sneaky (id int)`, "table set changed"},
		{`CREATE VIEW pool.peek AS SELECT * FROM pool.subject_tenants`, "table set changed"},
		{`GRANT SELECT ON pool.invitation_tokens TO ` + app, "global index invitation_tokens is reachable"},
		{`GRANT SELECT (tenant_id) ON pool.subject_tenants TO ` + app, "global index subject_tenants is reachable"},
		{`GRANT DELETE ON pool.answers TO ` + app, "runtime role may DELETE/TRUNCATE/REFERENCES/TRIGGER answers"},
		{`ALTER TABLE bb.invitations DISABLE TRIGGER pool_guard_invitation`, "pool triggers on bb tables changed or disabled"},
		{`GRANT CREATE ON SCHEMA pool TO ` + app, "schema pool: runtime CREATE=true"},
		{`GRANT USAGE ON SCHEMA pool TO PUBLIC`, "PUBLIC usage=true"},
	}
	for _, m := range mutations {
		if _, err := tx.Exec(ctx, `SAVEPOINT m`); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, m.sql); err != nil {
			t.Fatalf("mutation %q: %v", m.sql, err)
		}
		v := poolCatalogViolations(t, ctx, tx, e.appRole)
		if !slices.ContainsFunc(v, func(s string) bool { return strings.Contains(s, m.want) }) {
			t.Errorf("mutation not detected: %s\n  violations: %v", m.sql, v)
		}
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT m`); err != nil {
			t.Fatal(err)
		}
	}
	if v := poolCatalogViolations(t, ctx, tx, e.appRole); len(v) != 0 {
		t.Fatalf("catalog not clean after the mutation run: %v", v)
	}
	t.Logf("catalog clean; %d mutations each detected; owner TRUNCATE refused on %d tables", len(mutations), len(poolTables))
}

// Adversarial calls of pool.redeem_invitation straight through SQL as the
// runtime role (what an injection in the API could do): the function must not
// leave its self-signed scope behind, must not leak another tenant's rows to a
// scoped caller, and must refuse a known token without step-up even when the
// caller lies about everything else.
func TestPoolRedeemFunctionAdversarial(t *testing.T) {
	e := setupE2E(t)
	ctx := context.Background()
	acme, ws := e.provision(t, "acme", "acme-admin")
	globex, _ := e.provision(t, "globex", "globex-admin")
	room := e.do(t, "acme-admin", "POST", "/v1/rooms", map[string]any{"workspace_id": ws, "name": "r", "template": "empty", "nda_required": false})
	e.want(t, room, 201, "")
	inv := e.do(t, "acme-admin", "POST", "/v1/rooms/"+room.str("id")+"/invitations", map[string]any{"email": "investor-one@example.test", "expires_in_hours": 1})
	e.want(t, inv, 201, "")
	hash := sha256Of(inv.str("token"))
	sub := e.subject(t, "investor-one")
	corr := strings.Repeat("a", 32)
	call := func(tx pgx.Tx, strong bool) (n int) {
		t.Helper()
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM pool.redeem_invitation($1, $2, 'investor-one@example.test', true, $3, false, $4)`,
			hash, sub, strong, corr).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	tenantNow := func(tx pgx.Tx) (cur *string) {
		t.Helper()
		if err := tx.QueryRow(ctx, `SELECT bb.current_tenant()::text`).Scan(&cur); err != nil {
			t.Fatal(err)
		}
		return cur
	}

	// 1. unscoped caller: success, but no scope is left behind
	tx, err := e.app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) // releases the connection even when a check fails (pool Close would wait)
	if call(tx, false) != 0 {
		t.Fatal("redeemed without step-up")
	}
	if n := call(tx, true); n != 1 {
		t.Fatalf("rightful redemption: %d rows", n)
	}
	var visible int
	if cur := tenantNow(tx); cur != nil {
		t.Fatalf("function left scope %s behind", *cur)
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM bb.memberships`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("unscoped caller sees %d memberships after redemption (%v)", visible, err)
	}
	_ = tx.Rollback(ctx)

	// 2. caller scoped to globex: still globex afterwards, acme rows invisible
	err = e.sc.InTenant(ctx, e.app, globex, func(tx pgx.Tx) error {
		if n := call(tx, true); n != 1 {
			t.Errorf("redemption from a globex-scoped tx: %d rows", n)
		}
		if cur := tenantNow(tx); cur == nil || *cur != globex {
			t.Errorf("scope after call %v, want globex", cur)
		}
		var foreign int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM bb.memberships WHERE tenant_id = $1`, acme).Scan(&foreign); err != nil || foreign != 0 {
			t.Errorf("globex scope sees %d acme memberships (%v)", foreign, err)
		}
		return errors.New("rollback")
	})
	if err == nil || err.Error() != "rollback" {
		t.Fatal(err)
	}

	// 3. the step-up refusal is audited in acme (committed), the invitation untouched
	tx, err = e.app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if call(tx, false) != 0 {
		t.Fatal("redeemed without step-up")
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range e.outboxEvents(t, acme) {
		found = found || (ev["decision"] == "deny" && ev["reason_code"] == "STEP_UP_REQUIRED")
	}
	if !found {
		t.Fatal("no STEP_UP_REQUIRED deny event")
	}
	if ev := e.outboxEvents(t, globex); len(ev) != 0 {
		t.Fatalf("acme denial landed in globex: %v", ev)
	}
}
