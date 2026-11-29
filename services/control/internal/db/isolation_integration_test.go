//go:build integration

// Real PostgreSQL. Requires BLACKBOX_TEST_PG_OWNER_DSN (a superuser/owner on a
// throwaway database). Creates its own database per run so it never touches
// existing data.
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

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type fixture struct {
	app            *pgxpool.Pool
	tA, tB         string // tenant ids
	wsA, wsB       string
	memA, memB     string
	assetA, assetB string
}

func randHex(n int) string { b := make([]byte, n); _, _ = rand.Read(b); return hex.EncodeToString(b) }

func setup(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	dsn := os.Getenv("BLACKBOX_TEST_PG_OWNER_DSN")
	if dsn == "" {
		t.Fatal("BLACKBOX_TEST_PG_OWNER_DSN not set (integration tests never skip silently)")
	}
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbName := "bb_it_" + randHex(6)
	appRole := "bb_app_" + randHex(4)
	appPass := randHex(16)
	mustExec(t, admin, "CREATE DATABASE "+dbName)
	mustExec(t, admin, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE", appRole, appPass))
	t.Cleanup(func() {
		_, _ = admin.Exec(ctx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_, _ = admin.Exec(ctx, "DROP ROLE IF EXISTS "+appRole)
		admin.Close(ctx)
	})

	u, _ := url.Parse(dsn)
	u.Path = "/" + dbName
	owner, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { owner.Close(ctx) })
	if err := Migrate(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, owner); err != nil { // idempotent
		t.Fatalf("second migrate: %v", err)
	}
	if err := GrantApp(ctx, owner, appRole); err != nil {
		t.Fatal(err)
	}

	// Seed two tenants as owner (RLS is FORCEd, so owner must set tenant too).
	f := &fixture{}
	seed := func(slug string) (tenant, ws, mem, asset string) {
		// Provisioning runs as the (superuser) test owner, which bypasses RLS by
		// design in PostgreSQL; isolation is asserted for the runtime role below.
		tenant = newUUID(t, owner)
		err := pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT set_config('bb.tenant_id',$1,true)`, tenant); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO bb.tenants(id,slug,product) VALUES($1,$2,'data_pool')`, tenant, slug); err != nil {
				return err
			}
			var subj string
			if err := tx.QueryRow(ctx, `INSERT INTO bb.subjects(issuer,subject) VALUES('https://idp.test',$1) RETURNING id`, slug+"-user").Scan(&subj); err != nil {
				return err
			}
			if err := tx.QueryRow(ctx, `INSERT INTO bb.workspaces(tenant_id,name) VALUES($1,'main') RETURNING id`, tenant).Scan(&ws); err != nil {
				return err
			}
			if err := tx.QueryRow(ctx, `INSERT INTO bb.memberships(tenant_id,subject_id,role) VALUES($1,$2,'owner') RETURNING id`, tenant, subj).Scan(&mem); err != nil {
				return err
			}
			return tx.QueryRow(ctx, `INSERT INTO bb.assets(tenant_id,workspace_id,owner_id) VALUES($1,$2,$3) RETURNING id`, tenant, ws, mem).Scan(&asset)
		})
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	f.tA, f.wsA, f.memA, f.assetA = seed("tenant-a")
	f.tB, f.wsB, f.memB, f.assetB = seed("tenant-b")

	au, _ := url.Parse(u.String())
	au.User = url.UserPassword(appRole, appPass)
	f.app, err = pgxpool.New(ctx, au.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.app.Close)
	return f
}

func newUUID(t *testing.T, c *pgx.Conn) (id string) {
	if err := c.QueryRow(context.Background(), `SELECT gen_random_uuid()::text`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return
}

func mustExec(t *testing.T, c *pgx.Conn, sql string) {
	t.Helper()
	if _, err := c.Exec(context.Background(), sql); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// Every tenant-scoped table: tenant A sees only its own rows.
var scoped = []string{"workspaces", "memberships", "devices", "assets", "asset_versions", "policies", "rooms", "grants", "invitations", "outbox", "tenants"}

func TestTenantIsolation(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	t.Run("app role cannot bypass RLS", func(t *testing.T) {
		var super, bypass bool
		err := f.app.QueryRow(ctx, `SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&super, &bypass)
		if err != nil || super || bypass {
			t.Fatalf("app role super=%v bypassrls=%v err=%v", super, bypass, err)
		}
		var owned int
		_ = f.app.QueryRow(ctx, `SELECT count(*) FROM pg_tables WHERE schemaname='bb' AND tableowner=current_user`).Scan(&owned)
		if owned != 0 {
			t.Fatalf("app role owns %d tables (owners bypass non-forced RLS)", owned)
		}
	})

	t.Run("app cannot create tenant rows without scope", func(t *testing.T) {
		_, err := f.app.Exec(ctx, `INSERT INTO bb.tenants(slug,product) VALUES('rogue','data_pool')`)
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || pe.Code != "42501" {
			t.Fatalf("expected RLS refusal, got %v", err)
		}
	})

	t.Run("no tenant scope sees nothing", func(t *testing.T) {
		for _, tbl := range scoped {
			var n int
			if err := f.app.QueryRow(ctx, `SELECT count(*) FROM bb.`+tbl).Scan(&n); err != nil {
				t.Fatalf("%s: %v", tbl, err)
			}
			if n != 0 {
				t.Errorf("%s: %d rows visible without tenant scope", tbl, n)
			}
		}
	})

	t.Run("tenant A sees only A", func(t *testing.T) {
		err := InTenant(ctx, f.app, f.tA, func(tx pgx.Tx) error {
			for _, tbl := range scoped {
				col := "tenant_id"
				if tbl == "tenants" {
					col = "id"
				}
				var foreign int
				if err := tx.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FROM bb.%s WHERE %s <> $1`, tbl, col), f.tA).Scan(&foreign); err != nil {
					return fmt.Errorf("%s: %w", tbl, err)
				}
				if foreign != 0 {
					return fmt.Errorf("%s: %d foreign rows visible", tbl, foreign)
				}
			}
			var n int
			_ = tx.QueryRow(ctx, `SELECT count(*) FROM bb.assets WHERE id=$1`, f.assetB).Scan(&n)
			if n != 0 {
				return errors.New("direct lookup of B's asset by id succeeded")
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})

	// Each mutation attempted from tenant A that touches tenant B must fail or affect 0 rows.
	t.Run("cross-tenant mutations refused", func(t *testing.T) {
		attempts := []struct {
			name, sql string
			args      func() []any
		}{
			{"insert row labelled B", `INSERT INTO bb.workspaces(tenant_id,name) VALUES($1,'x')`, func() []any { return []any{f.tB} }},
			{"A row pointing at B workspace", `INSERT INTO bb.assets(tenant_id,workspace_id,owner_id) VALUES($1,$2,$3)`, func() []any { return []any{f.tA, f.wsB, f.memA} }},
			{"A version of B asset", `INSERT INTO bb.asset_versions(tenant_id,asset_id,seq,object_key,sha256,size_bytes,scan_state) VALUES($1,$2,1,$3,decode(repeat('00',32),'hex'),0,'opaque_unscanned')`, func() []any { return []any{f.tA, f.assetB, randHex(32)} }},
			{"A grant to B member", `INSERT INTO bb.grants(tenant_id,asset_id,membership_id,actions) VALUES($1,$2,$3,'{view}')`, func() []any { return []any{f.tA, f.assetA, f.memB} }},
			{"relabel own row to B", `UPDATE bb.assets SET tenant_id=$1 WHERE id=$2`, func() []any { return []any{f.tB, f.assetA} }},
		}
		for _, a := range attempts {
			t.Run(a.name, func(t *testing.T) {
				err := InTenant(ctx, f.app, f.tA, func(tx pgx.Tx) error {
					_, err := tx.Exec(ctx, a.sql, a.args()...)
					return err
				})
				var pe *pgconn.PgError
				if !errors.As(err, &pe) {
					t.Fatalf("expected database refusal, got %v", err)
				}
				// 42501 RLS violation, 23503 FK violation (composite tenant FK).
				if pe.Code != "42501" && pe.Code != "23503" {
					t.Fatalf("unexpected error %s %s", pe.Code, pe.Message)
				}
			})
		}
		for _, a := range []struct{ name, sql string }{
			{"update B asset", `UPDATE bb.assets SET classification='public' WHERE id=$1`},
			{"delete B asset", `DELETE FROM bb.assets WHERE id=$1`},
		} {
			t.Run(a.name, func(t *testing.T) {
				var tag pgconn.CommandTag
				err := InTenant(ctx, f.app, f.tA, func(tx pgx.Tx) (err error) {
					tag, err = tx.Exec(ctx, a.sql, f.assetB)
					return err
				})
				if err != nil || tag.RowsAffected() != 0 {
					t.Fatalf("rows=%d err=%v", tag.RowsAffected(), err)
				}
			})
		}
	})

	t.Run("tenant setting does not leak across pooled transactions", func(t *testing.T) {
		for i := 0; i < 20; i++ {
			_ = InTenant(ctx, f.app, f.tA, func(pgx.Tx) error { return nil })
			var n int
			if err := f.app.QueryRow(ctx, `SELECT count(*) FROM bb.assets`).Scan(&n); err != nil || n != 0 {
				t.Fatalf("iteration %d: %d rows visible after scoped tx ended (err %v)", i, n, err)
			}
		}
	})

	t.Run("malformed tenant id rejected", func(t *testing.T) {
		err := InTenant(ctx, f.app, "' OR true --", func(pgx.Tx) error { return nil })
		if err == nil || !strings.Contains(err.Error(), "uuid") {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("legal hold blocks purge", func(t *testing.T) {
		err := InTenant(ctx, f.app, f.tA, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `UPDATE bb.assets SET legal_hold=true WHERE id=$1`, f.assetA); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `UPDATE bb.assets SET lifecycle='purged' WHERE id=$1`, f.assetA)
			return err
		})
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || pe.Code != "23514" {
			t.Fatalf("expected check violation, got %v", err)
		}
	})
}
