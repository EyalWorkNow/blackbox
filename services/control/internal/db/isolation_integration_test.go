//go:build integration

// Real PostgreSQL. BLACKBOX_TEST_PG_OWNER_DSN must be a superuser on a
// throwaway server; it is used ONLY to create a fresh database plus a
// non-superuser owner role and a runtime role, so FORCE RLS is exercised exactly
// as in production. Everything is dropped afterwards.
package db

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// tenantTables are all RLS-protected tables; each gets ≥1 seeded row per tenant.
var tenantTables = []string{"workspaces", "memberships", "devices", "assets", "asset_versions",
	"policies", "rooms", "grants", "invitations", "outbox"}

type tenantRows struct{ id, ws, mem, asset, version, room string }

type fixture struct {
	owner     *pgxpool.Pool
	app       *pgxpool.Pool // max 1 connection: reuse is deterministic
	ownerRole string
	appRole   string
	sc        Scoper
	a, b      tenantRows
	super     *pgx.Conn // throwaway-server superuser, only for creating extra roles in tests
	dsn       string
	dbName    string
	appPass   string
	ownerPass string
	extra     []string // roles created by individual tests; dropped after the database
}

func randHex(n int) string { b := make([]byte, n); _, _ = rand.Read(b); return hex.EncodeToString(b) }

func withUser(t *testing.T, dsn, db, user, pass, extra string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + db
	u.User = url.UserPassword(user, pass)
	q := u.Query()
	if extra != "" {
		k, v, _ := strings.Cut(extra, "=")
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func setup(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	dsn := os.Getenv("BLACKBOX_TEST_PG_OWNER_DSN")
	if dsn == "" {
		t.Fatal("BLACKBOX_TEST_PG_OWNER_DSN not set (integration tests never skip silently)")
	}
	super, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{ownerRole: "bb_mig_" + randHex(4), appRole: "bb_app_" + randHex(4)}
	dbName := "bb_it_" + randHex(6)
	ownerPass, appPass := randHex(16), randHex(16)
	for _, s := range []string{
		fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE", f.ownerRole, ownerPass),
		fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE", f.appRole, appPass),
		fmt.Sprintf("CREATE DATABASE %s OWNER %s", dbName, f.ownerRole),
	} {
		mustExec(t, super, s)
	}
	f.super, f.dsn, f.dbName, f.appPass = super, dsn, dbName, appPass
	f.ownerPass = ownerPass
	t.Cleanup(func() {
		_, _ = super.Exec(ctx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		for _, r := range f.extra {
			_, _ = super.Exec(ctx, "DROP ROLE IF EXISTS "+r)
		}
		_, _ = super.Exec(ctx, "DROP ROLE IF EXISTS "+f.appRole)
		_, _ = super.Exec(ctx, "DROP ROLE IF EXISTS "+f.ownerRole)
		super.Close(ctx)
	})

	ownerDSN := withUser(t, dsn, dbName, f.ownerRole, ownerPass, "")
	oc, err := pgx.Connect(ctx, ownerDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { oc.Close(ctx) })
	if err := Migrate(ctx, oc); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, oc); err != nil {
		t.Fatalf("second migrate must be a no-op: %v", err)
	}
	if err := GrantApp(ctx, oc, f.appRole); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	if err := SetScopeKey(ctx, oc, key); err != nil {
		t.Fatal(err)
	}
	f.sc = Scoper{Key: key, TTL: time.Minute}
	if err := SetLedgerKey(ctx, oc, []byte(randHex(32))); err != nil { // DATA-04 tests replace it with the ledger's key
		t.Fatal(err)
	}

	if f.owner, err = pgxpool.New(ctx, ownerDSN); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.owner.Close)
	f.a = f.seed(t, "tenant-a")
	f.b = f.seed(t, "tenant-b")

	if f.app, err = NewPool(ctx, withUser(t, dsn, dbName, f.appRole, appPass, "pool_max_conns=1")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.app.Close)
	return f
}

// seed provisions one tenant with ≥1 row in every tenant table, as the
// non-superuser owner (which is itself bound by FORCE RLS).
func (f *fixture) seed(t *testing.T, slug string) (r tenantRows) {
	t.Helper()
	ctx := context.Background()
	if err := f.owner.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&r.id); err != nil {
		t.Fatal(err)
	}
	err := f.sc.InTenant(ctx, f.owner, r.id, func(tx pgx.Tx) error {
		var subj string
		steps := []struct {
			sql  string
			args []any
			dst  *string
		}{
			{`INSERT INTO bb.tenants(id,slug,product) VALUES($1,$2,'data_pool') RETURNING id`, []any{r.id, slug}, new(string)},
			{`SELECT bb.resolve_subject('https://idp.test', $1)`, []any{slug + "-owner"}, &subj},
		}
		for _, s := range steps {
			if err := tx.QueryRow(ctx, s.sql, s.args...).Scan(s.dst); err != nil {
				return fmt.Errorf("%s: %w", s.sql, err)
			}
		}
		q := func(dst *string, sql string, args ...any) error {
			if err := tx.QueryRow(ctx, sql, args...).Scan(dst); err != nil {
				return fmt.Errorf("%s: %w", sql, err)
			}
			return nil
		}
		var x string
		return errors.Join(
			q(&r.ws, `INSERT INTO bb.workspaces(tenant_id,name) VALUES($1,'main') RETURNING id`, r.id),
			q(&r.mem, `INSERT INTO bb.memberships(tenant_id,subject_id,role,display_name) VALUES($1,$2,'owner',$3) RETURNING id`, r.id, subj, slug+" owner"),
			q(&x, `INSERT INTO bb.devices(tenant_id,membership_id,public_key,key_assurance) VALUES($1,$2,'\x01','software') RETURNING id`, r.id, r.mem),
			q(&r.asset, `INSERT INTO bb.assets(tenant_id,workspace_id,owner_id) VALUES($1,$2,$3) RETURNING id`, r.id, r.ws, r.mem),
			q(&r.version, `INSERT INTO bb.asset_versions(tenant_id,asset_id,seq,object_key,sha256,size_bytes,scan_state) VALUES($1,$2,1,$3,decode(repeat('ab',32),'hex'),1,'opaque_unscanned') RETURNING id`, r.id, r.asset, randHex(32)),
			q(&x, `INSERT INTO bb.policies(tenant_id,name,document) VALUES($1,'default','{}') RETURNING id`, r.id),
			q(&r.room, `INSERT INTO bb.rooms(tenant_id,workspace_id,name) VALUES($1,$2,'series-a') RETURNING id`, r.id, r.ws),
			q(&x, `INSERT INTO bb.grants(tenant_id,asset_id,membership_id,actions) VALUES($1,$2,$3,'{view}') RETURNING id`, r.id, r.asset, r.mem),
			q(&x, `INSERT INTO bb.invitations(tenant_id,room_id,invited_email,token_sha256,expires_at) VALUES($1,$2,'investor@example.test',decode($3,'hex'),now()+interval '1 day') RETURNING id`, r.id, r.room, randHex(32)),
			q(&x, `INSERT INTO bb.outbox(tenant_id,kind,payload,idem_key) VALUES($1,'asset.created','{}',$2) RETURNING id`, r.id, randHex(16)),
		)
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func mustExec(t *testing.T, c *pgx.Conn, sql string) {
	t.Helper()
	if _, err := c.Exec(context.Background(), sql); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func pgCode(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

// counts returns per-table (own, foreign) row counts visible under the raw scope
// value built for this transaction's binding (backend pid, transaction start).
func (f *fixture) counts(t *testing.T, scope func(pid uint32, xs int64) string) (own, foreign map[string]int) {
	t.Helper()
	ctx := context.Background()
	own, foreign = map[string]int{}, map[string]int{}
	err := pgx.BeginFunc(ctx, f.app, func(tx pgx.Tx) error {
		var pid uint32
		var xs int64
		if err := tx.QueryRow(ctx, bindingSQL).Scan(&pid, &xs); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('bb.scope', $1, true)`, scope(pid, xs)); err != nil {
			return err
		}
		for _, tbl := range append([]string{"tenants"}, tenantTables...) {
			col := "tenant_id"
			if tbl == "tenants" {
				col = "id"
			}
			var o, x int
			if err := tx.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FILTER (WHERE %[1]s = $1), count(*) FILTER (WHERE %[1]s <> $1) FROM bb.%[2]s`, col, tbl), f.a.id).Scan(&o, &x); err != nil {
				return fmt.Errorf("%s: %w", tbl, err)
			}
			own[tbl], foreign[tbl] = o, x
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return
}

func TestTenantIsolation(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	t.Run("role hardening", func(t *testing.T) {
		var super, bypass, member bool
		var owned int
		err := f.app.QueryRow(ctx, `SELECT r.rolsuper, r.rolbypassrls, pg_has_role(current_user, $1, 'MEMBER'),
			(SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='bb' AND pg_has_role(current_user, c.relowner, 'MEMBER'))
			FROM pg_roles r WHERE r.rolname = current_user`, f.ownerRole).Scan(&super, &bypass, &member, &owned)
		if err != nil || super || bypass || member || owned != 0 {
			t.Fatalf("super=%v bypassrls=%v memberOfOwner=%v ownsOrInherits=%d err=%v", super, bypass, member, owned, err)
		}
	})

	t.Run("catalog: every tenant table has FORCE RLS and a restrictive guard; no app DELETE; no app access to secrets", func(t *testing.T) {
		rows, err := f.owner.Query(ctx, `SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
			EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid=c.oid AND NOT p.polpermissive),
			has_table_privilege($1, c.oid, 'DELETE'), has_table_privilege($1, c.oid, 'SELECT')
			FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='bb' AND c.relkind='r' ORDER BY 1`, f.appRole)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		seen := 0
		for rows.Next() {
			var name string
			var rls, force, restrictive, del, sel bool
			_ = rows.Scan(&name, &rls, &force, &restrictive, &del, &sel)
			seen++
			if del {
				t.Errorf("%s: app role has DELETE", name)
			}
			switch name {
			case "subjects", "scope_key", "authz_state", "ledger_key", "ledger_applied", "grant_legacy_ids", "membership_legacy_ids":
				if sel {
					t.Errorf("%s: app role can SELECT", name)
				}
			case "outbox_relay", "purge_scheduler": // role oids, readable by design (policy input)
			default:
				if !rls || !force || !restrictive {
					t.Errorf("%s: rls=%v force=%v restrictive=%v", name, rls, force, restrictive)
				}
			}
		}
		if seen != len(tenantTables)+10 {
			t.Fatalf("expected %d tables in schema bb, found %d (new table needs RLS review)", len(tenantTables)+10, seen)
		}
	})

	bound := func(sc Scoper, tenant string) func(uint32, int64) string {
		return func(pid uint32, xs int64) string { tok, _ := sc.tokenFor(tenant, pid, xs); return tok }
	}
	tokA := bound(f.sc, f.a.id)

	t.Run("positive control: A sees its own rows in every table and nothing foreign", func(t *testing.T) {
		own, foreign := f.counts(t, tokA)
		for tbl := range own {
			if own[tbl] < 1 || foreign[tbl] != 0 {
				t.Errorf("%s: own=%d foreign=%d", tbl, own[tbl], foreign[tbl])
			}
		}
	})

	// Every one of these must yield zero rows in every table.
	expired := bound(Scoper{Key: f.sc.Key, TTL: time.Minute, Now: func() time.Time { return time.Now().Add(-2 * time.Minute) }}, f.a.id)
	wrongKey := bound(Scoper{Key: []byte(strings.Repeat("k", 32)), TTL: time.Minute}, f.b.id)
	edit := func(i int, v string) func(uint32, int64) string {
		return func(pid uint32, xs int64) string {
			p := strings.Split(tokA(pid, xs), ".")
			p[i] = v
			return strings.Join(p, ".")
		}
	}
	unbound, _ := f.sc.Token(f.a.id)
	for name, scope := range map[string]func(uint32, int64) string{
		"unset":                          func(uint32, int64) string { return "" },
		"raw tenant id (old scheme)":     func(uint32, int64) string { return f.b.id },
		"unbound 0001-format A token":    func(uint32, int64) string { return unbound },
		"B signed with wrong key":        wrongKey,
		"A's signature on B's id":        edit(0, f.b.id),
		"expired A token":                expired,
		"A token with altered expiry":    edit(1, "9999999999"),
		"A token for another backend":    func(pid uint32, xs int64) string { return tokA(pid+1, xs) },
		"A token for another xact":       func(pid uint32, xs int64) string { return tokA(pid, xs-1) },
		"A token with altered pid field": func(pid uint32, xs int64) string { return edit(2, "1")(pid, xs) },
		"garbage":                        func(uint32, int64) string { return "' OR 1=1 --" },
		"A token uppercase (non-canon)":  func(pid uint32, xs int64) string { return strings.ToUpper(tokA(pid, xs)) },
	} {
		t.Run("forged/invalid scope sees nothing: "+name, func(t *testing.T) {
			own, foreign := f.counts(t, scope)
			for tbl := range own {
				if own[tbl]+foreign[tbl] != 0 {
					t.Errorf("%s: %d rows visible", tbl, own[tbl]+foreign[tbl])
				}
			}
		})
	}

	t.Run("injected session-level scope does not survive connection release", func(t *testing.T) {
		tokB, _ := f.sc.Token(f.b.id) // worst case: attacker somehow holds a valid token of its own tenant
		err := f.sc.InTenant(ctx, f.app, f.a.id, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `SELECT set_config('bb.scope', $1, false)`, tokB)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		var n int
		if err := f.app.QueryRow(ctx, `SELECT count(*) FROM bb.workspaces`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%d rows visible on reused connection after release (err %v)", n, err)
		}
		// Same after a rolled-back transaction.
		_ = f.sc.InTenant(ctx, f.app, f.a.id, func(tx pgx.Tx) error {
			_, _ = tx.Exec(ctx, `SELECT set_config('bb.scope', $1, false)`, tokB)
			return errors.New("rollback")
		})
		if err := f.app.QueryRow(ctx, `SELECT count(*) FROM bb.workspaces`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%d rows visible after rollback (err %v)", n, err)
		}
	})

	t.Run("cross-tenant writes refused", func(t *testing.T) {
		for _, c := range []struct {
			name, sql string
			args      []any
			codes     []string // acceptable SQLSTATEs
		}{
			{"insert row labelled B", `INSERT INTO bb.workspaces(tenant_id,name) VALUES($1,'x')`, []any{f.b.id}, []string{"42501"}},
			{"A asset in B workspace", `INSERT INTO bb.assets(tenant_id,workspace_id,owner_id) VALUES($1,$2,$3)`, []any{f.a.id, f.b.ws, f.a.mem}, []string{"23503"}},
			{"A version of B asset", `INSERT INTO bb.asset_versions(tenant_id,asset_id,seq,object_key,sha256,size_bytes,scan_state) VALUES($1,$2,9,$3,decode(repeat('00',32),'hex'),0,'opaque_unscanned')`, []any{f.a.id, f.b.asset, randHex(32)}, []string{"23503", "42501"}}, // FK, or scan guard: B's workspace invisible
			// DATA-05: grants are created only via bb.stage_grant (+ ledger); direct INSERT is not a privilege of the app.
			{"direct grant insert", `INSERT INTO bb.grants(tenant_id,asset_id,membership_id,actions) VALUES($1,$2,$3,'{view}')`, []any{f.a.id, f.a.asset, f.a.mem}, []string{"42501"}},
			{"A grant to B member", `SELECT bb.stage_grant($1,NULL,$2,'{view}',NULL,NULL)`, []any{f.a.asset, f.b.mem}, []string{"BB404"}},
			{"A grant on B asset", `SELECT bb.stage_grant($1,NULL,$2,'{view}',NULL,NULL)`, []any{f.b.asset, f.a.mem}, []string{"BB404"}},
			{"A grant on B room", `SELECT bb.stage_grant(NULL,$1,$2,'{view}',NULL,NULL)`, []any{f.b.room, f.a.mem}, []string{"23503"}},
			{"relabel own row to B", `UPDATE bb.assets SET tenant_id=$1, version=version+1 WHERE id=$2`, []any{f.b.id, f.a.asset}, []string{"42501"}},
			{"create tenant", `INSERT INTO bb.tenants(id,slug,product) VALUES(gen_random_uuid(),'rogue','enterprise')`, nil, []string{"42501"}},
			{"change own tenant", `UPDATE bb.tenants SET product='enterprise'`, nil, []string{"42501"}},
			{"read subjects", `SELECT count(*) FROM bb.subjects`, nil, []string{"42501"}},
			{"rewrite subject", `UPDATE bb.subjects SET subject='attacker'`, nil, []string{"42501"}},
			{"read scope key", `SELECT key FROM bb.scope_key`, nil, []string{"42501"}},
			{"delete own asset", `DELETE FROM bb.assets WHERE id=$1`, []any{f.a.asset}, []string{"42501"}},
		} {
			t.Run(c.name, func(t *testing.T) {
				err := f.sc.InTenant(ctx, f.app, f.a.id, func(tx pgx.Tx) error {
					_, err := tx.Exec(ctx, c.sql, c.args...)
					return err
				})
				code := pgCode(err)
				ok := false
				for _, want := range c.codes {
					ok = ok || code == want
				}
				if !ok {
					t.Fatalf("want SQLSTATE %v, got %q (%v)", c.codes, code, err)
				}
			})
		}
		t.Run("update of B rows affects nothing", func(t *testing.T) {
			var tag pgconn.CommandTag
			err := f.sc.InTenant(ctx, f.app, f.a.id, func(tx pgx.Tx) (err error) {
				tag, err = tx.Exec(ctx, `UPDATE bb.assets SET classification='public' WHERE id=$1`, f.b.asset)
				return err
			})
			if err != nil || tag.RowsAffected() != 0 {
				t.Fatalf("rows=%d err=%v", tag.RowsAffected(), err)
			}
		})
	})

	t.Run("app can resolve subjects only through the function", func(t *testing.T) {
		var id1, id2 string
		if err := f.app.QueryRow(ctx, `SELECT bb.resolve_subject('https://idp.test','new-user')`).Scan(&id1); err != nil {
			t.Fatal(err)
		}
		_ = f.app.QueryRow(ctx, `SELECT bb.resolve_subject('https://idp.test','new-user')`).Scan(&id2)
		if id1 == "" || id1 != id2 {
			t.Fatalf("resolve_subject not stable: %q %q", id1, id2)
		}
	})

	t.Run("lookup_subject is read-only: unknown subjects are never created (TDF-GW)", func(t *testing.T) {
		count := func() (n int) {
			if err := f.owner.QueryRow(ctx, `SELECT count(*) FROM bb.subjects`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		before := count()
		var id *string
		if err := f.app.QueryRow(ctx, `SELECT bb.lookup_subject('https://idp.test','never-seen-by-the-idp')::text`).Scan(&id); err != nil || id != nil {
			t.Fatalf("lookup of an unknown subject: id=%v err=%v", id, err)
		}
		if after := count(); after != before {
			t.Fatalf("lookup_subject created rows: %d -> %d", before, after)
		}
		var known, want string
		_ = f.app.QueryRow(ctx, `SELECT bb.resolve_subject('https://idp.test','new-user')::text`).Scan(&want)
		if err := f.app.QueryRow(ctx, `SELECT bb.lookup_subject('https://idp.test','new-user')::text`).Scan(&known); err != nil || known != want {
			t.Fatalf("lookup of a known subject: %q want %q err=%v", known, want, err)
		}
	})

	t.Run("legal hold", func(t *testing.T) {
		inA := func(sql string, args ...any) error {
			return f.sc.InTenant(ctx, f.app, f.a.id, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err })
		}
		// Placing the hold is a tracked change (bb.apply_entry + ledger, DATA-04); here the owner places it directly.
		if err := f.sc.InTenant(ctx, f.owner, f.a.id, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE bb.assets SET legal_hold=true, version=version+1 WHERE id=$1`, f.a.asset)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if c := pgCode(inA(`UPDATE bb.assets SET legal_hold=false, lifecycle='purged', version=version+1 WHERE id=$1`, f.a.asset)); c != "42501" {
			t.Errorf("clear+purge in one statement: got %q", c)
		}
		if c := pgCode(inA(`UPDATE bb.assets SET legal_hold=false, version=version+1 WHERE id=$1`, f.a.asset)); c != "42501" {
			t.Errorf("app released hold: got %q", c)
		}
		if c := pgCode(inA(`UPDATE bb.assets SET lifecycle='purged', version=version+1 WHERE id=$1`, f.a.asset)); c != "23514" && c != "42501" { // CHECK, or no column privilege since DATA-04
			t.Errorf("purge while held: got %q", c)
		}
		inOwner := func(sql string, args ...any) error {
			return f.sc.InTenant(ctx, f.owner, f.a.id, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err })
		}
		if c := pgCode(inOwner(`DELETE FROM bb.asset_versions WHERE id=$1`, f.a.version)); c != "23514" {
			t.Errorf("owner deleted version of held asset: got %q", c)
		}
		if c := pgCode(inOwner(`DELETE FROM bb.grants WHERE asset_id=$1`, f.a.asset)); c != "" {
			t.Fatalf("setup: %q", c)
		}
		if c := pgCode(inOwner(`DELETE FROM bb.assets WHERE id=$1`, f.a.asset)); c != "23514" {
			t.Errorf("owner deleted held asset: got %q", c)
		}
		// The privileged path (owner) may release the hold.
		if err := inOwner(`UPDATE bb.assets SET legal_hold=false, version=version+1 WHERE id=$1`, f.a.asset); err != nil {
			t.Errorf("owner release failed: %v", err)
		}
	})

	t.Run("modified applied migration is detected", func(t *testing.T) {
		c, err := f.owner.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Release()
		if _, err := c.Exec(ctx, `UPDATE public.bb_schema_migrations SET sha256='tampered'`); err != nil {
			t.Fatal(err)
		}
		if err := Migrate(ctx, c.Conn()); err == nil || !strings.Contains(err.Error(), "modified") {
			t.Fatalf("got %v", err)
		}
	})
}
