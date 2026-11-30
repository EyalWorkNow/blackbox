package main

// DEV ONLY. bootstrap prepares the Enterprise slice's control-plane database on the
// throwaway dev server (infra/dev/opentdf): roles, main + ledger databases, migrations,
// keys and the demo rows. It mirrors the integration-test fixture (non-superuser owner,
// FORCE RLS exercised, bb_app with exactly db.GrantApp privileges). Every secret comes
// from the environment (generated per run by up.sh, never committed). It prints the
// created ids as shell assignments for the demo.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func dsnFor(base, dbName, user, pass string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	u.Path = "/" + dbName
	u.User = url.UserPassword(user, pass)
	return u.String(), nil
}

func devBootstrap(ctx context.Context, out io.Writer) error {
	e, err := need("BBKD_SUPER_DSN", "BBKD_OWNER_PASSWORD", "BBKD_APP_PASSWORD", "BBKD_LEDGER_OWNER_PASSWORD", "BBKD_LEDGER_WRITER_PASSWORD",
		"BBKD_SCOPE_KEY", "BBKD_LEDGER_KEY", "BBKD_LEDGER_STATE_KEY", "BBKD_IDP_ISSUER", "BB_TENANT_A", "BB_TENANT_B", "BB_ALICE_SUB", "BB_BOB_SUB", "BB_CAROL_SUB", "BB_DAVE_SUB")
	if err != nil {
		return err
	}
	sk, err := hexKey("BBKD_SCOPE_KEY", e["BBKD_SCOPE_KEY"])
	if err != nil {
		return err
	}
	lk, err := hexKey("BBKD_LEDGER_KEY", e["BBKD_LEDGER_KEY"])
	if err != nil {
		return err
	}
	lsk, err := hexKey("BBKD_LEDGER_STATE_KEY", e["BBKD_LEDGER_STATE_KEY"])
	if err != nil {
		return err
	}
	super, err := pgx.Connect(ctx, e["BBKD_SUPER_DSN"])
	if err != nil {
		return err
	}
	defer super.Close(ctx)
	for _, s := range []string{
		fmt.Sprintf("CREATE ROLE bb_owner LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE", e["BBKD_OWNER_PASSWORD"]),
		fmt.Sprintf("CREATE ROLE bb_app LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE", e["BBKD_APP_PASSWORD"]),
		fmt.Sprintf("CREATE ROLE bb_lgown LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE", e["BBKD_LEDGER_OWNER_PASSWORD"]),
		fmt.Sprintf("CREATE ROLE bb_lgw LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE", e["BBKD_LEDGER_WRITER_PASSWORD"]),
		"CREATE DATABASE blackbox OWNER bb_owner",
		"CREATE DATABASE bb_ledger OWNER bb_lgown",
	} {
		if _, err := super.Exec(ctx, s); err != nil {
			return fmt.Errorf("bootstrap (superuser step): %w", err)
		}
	}
	base := e["BBKD_SUPER_DSN"]
	ownerDSN, _ := dsnFor(base, "blackbox", "bb_owner", e["BBKD_OWNER_PASSWORD"])
	lgownDSN, _ := dsnFor(base, "bb_ledger", "bb_lgown", e["BBKD_LEDGER_OWNER_PASSWORD"])
	lgwDSN, _ := dsnFor(base, "bb_ledger", "bb_lgw", e["BBKD_LEDGER_WRITER_PASSWORD"])

	lc, err := pgx.Connect(ctx, lgownDSN)
	if err != nil {
		return err
	}
	if err := errors.Join(ledger.Init(ctx, lc), ledger.SetKey(ctx, lc, lk), ledger.SetStateKey(ctx, lc, lsk), ledger.GrantWriter(ctx, lc, "bb_lgw")); err != nil {
		lc.Close(ctx)
		return err
	}
	var ledgerID string
	if err := lc.QueryRow(ctx, `SELECT ledger_id::text FROM ledger_meta WHERE id = 1`).Scan(&ledgerID); err != nil {
		lc.Close(ctx)
		return err
	}
	lc.Close(ctx)

	oc, err := pgx.Connect(ctx, ownerDSN)
	if err != nil {
		return err
	}
	defer oc.Close(ctx)
	if err := errors.Join(db.Migrate(ctx, oc), db.GrantApp(ctx, oc, "bb_app"), db.SetScopeKey(ctx, oc, sk), db.SetLedgerKey(ctx, oc, lk)); err != nil {
		return err
	}
	// Short staleness so the demo can show fail-closed after the reconciler stops (CHECK: 1 s .. 1 h).
	if _, err := oc.Exec(ctx, `UPDATE bb.authz_state SET max_staleness = interval '10 seconds' WHERE id = 1`); err != nil {
		return err
	}
	owner, err := pgxpool.New(ctx, ownerDSN)
	if err != nil {
		return err
	}
	defer owner.Close()
	sc := db.Scoper{Key: sk, TTL: 30 * time.Second}
	lw, err := pgxpool.New(ctx, lgwDSN)
	if err != nil {
		return err
	}
	defer lw.Close()
	life := db.Lifecycle{Sc: sc, Pool: owner, Ledger: ledger.Store{Pool: lw}} // memberships and grants are created through the ledger (DATA-05, DATA-06)
	iss := e["BBKD_IDP_ISSUER"]
	type seeded struct{ ws, owner, member, admin, asset, grant string }
	seed := func(tenant, slug, ownerSub, memberSub, adminSub string) (s seeded, err error) {
		err = sc.InTenant(ctx, owner, tenant, func(tx pgx.Tx) error {
			q := func(dst *string, sql string, args ...any) error {
				if err := tx.QueryRow(ctx, sql, args...).Scan(dst); err != nil {
					return fmt.Errorf("%s: %w", sql, err)
				}
				return nil
			}
			var x string
			if err := q(&x, `INSERT INTO bb.tenants(id,slug,product) VALUES($1,$2,'enterprise') RETURNING id::text`, tenant, slug); err != nil {
				return err
			}
			if err := q(&s.ws, `INSERT INTO bb.workspaces(tenant_id,name) VALUES($1,'main') RETURNING id::text`, tenant); err != nil {
				return err
			}
			// Memberships are created through the ledger, bound to their person (DATA-06).
			if s.owner, err = life.CreateMembershipTx(ctx, tx, tenant, db.MembershipSpec{Issuer: iss, Subject: ownerSub, Role: "member"}); err != nil {
				return err
			}
			if memberSub != "" { // a member of the tenant WITHOUT any grant
				if s.member, err = life.CreateMembershipTx(ctx, tx, tenant, db.MembershipSpec{Issuer: iss, Subject: memberSub, Role: "member"}); err != nil {
					return err
				}
			}
			if adminSub != "" { // a tenant administrator (approves devices; no grant)
				var sa string
				if err := q(&sa, `SELECT bb.resolve_subject($1,$2)::text`, iss, adminSub); err != nil {
					return err
				}
				if err := q(&s.admin, `INSERT INTO bb.memberships(tenant_id,subject_id,role) VALUES($1,$2,'admin') RETURNING id::text`, tenant, sa); err != nil {
					return err
				}
			}
			if err := q(&s.asset, `INSERT INTO bb.assets(tenant_id,workspace_id,owner_id,classification) VALUES($1,$2,$3,'confidential') RETURNING id::text`, tenant, s.ws, s.owner); err != nil {
				return err
			}
			s.grant, err = life.CreateGrantTx(ctx, tx, tenant, db.GrantSpec{Asset: s.asset, Membership: s.owner, Actions: []string{"view"}})
			return err
		})
		if err != nil {
			return
		}
		// A new tenant has no legacy rows: close both adoption windows (owner pool).
		if _, err = life.CloseAdoption(ctx, tenant); err == nil {
			_, err = life.CloseMembershipAdoption(ctx, tenant)
		}
		return
	}
	a, err := seed(e["BB_TENANT_A"], "ent-tenant-a", e["BB_ALICE_SUB"], e["BB_BOB_SUB"], e["BB_DAVE_SUB"])
	if err != nil {
		return err
	}
	b, err := seed(e["BB_TENANT_B"], "ent-tenant-b", e["BB_CAROL_SUB"], "", e["BB_DAVE_SUB"])
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "BB_LEDGER_ID=%s\nBB_ASSET_A=%s\nBB_ASSET_B=%s\nBB_GRANT_ALICE_A=%s\nBB_GRANT_CAROL_B=%s\nBB_BOB_MEMBERSHIP_A=%s\n",
		ledgerID, a.asset, b.asset, a.grant, b.grant, a.member)
	return nil
}
