// Command demoprovision is the DEV-ONLY account set-up step of `make demo-up` (infra/dev/full/full.sh).
// Against the integrated stack's main database it:
//   - creates erin's tenant-administrator membership in every demo tenant THROUGH THE LEDGER
//     (db.Lifecycle.CreateMembershipTx: membership.create bound to her IdP identity), as a
//     bootstrap does; idempotent;
//   - creates the Data Pool console's Supervisor roles (tenant_kill, tenant_audit: least privilege
//     via supervisor.Grant) and binds them to every demo tenant (sup.bind_tenant_role);
//
// and prints the console DSN passwords as shell assignments. Every input comes from the stack's
// generated state (environment); nothing is hard-coded. Not a production tool.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/EyalWorkNow/blackbox/services/control/internal/supervisor"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	if err := run(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, "demoprovision:", err)
		os.Exit(1)
	}
}

func need(k string) (string, error) {
	if v := os.Getenv(k); v != "" {
		return v, nil
	}
	return "", fmt.Errorf("%s is required", k)
}

func dsn(addr, ca, user, pass, dbName string) string {
	u := url.URL{Scheme: "postgres", User: url.UserPassword(user, pass), Host: addr, Path: "/" + dbName,
		RawQuery: strings.ReplaceAll(url.Values{"sslmode": {"verify-full"}, "sslrootcert": {ca}}.Encode(), "+", "%20")}
	return u.String()
}

func run(ctx context.Context) error {
	e := map[string]string{}
	for _, k := range []string{"BB_DB_ADDR", "BB_CA_FILE", "BB_ENT_DB_PASSWORD", "BB_OWNER_DB_PASSWORD", "BB_LEDGER_WRITER_PASSWORD",
		"BB_SCOPE_KEY", "BB_TENANT_A", "BB_TENANT_B", "BB_IDP_ISSUER", "BB_ERIN_SUB"} {
		v, err := need(k)
		if err != nil {
			return err
		}
		e[k] = v
	}
	key, err := hex.DecodeString(e["BB_SCOPE_KEY"])
	if err != nil {
		return errors.New("BB_SCOPE_KEY must be hex")
	}
	mk := func(user, pass, dbName string) string {
		return dsn(e["BB_DB_ADDR"], e["BB_CA_FILE"], user, pass, dbName)
	}
	owner, err := pgxpool.New(ctx, mk("bb_owner", e["BB_OWNER_DB_PASSWORD"], "blackbox"))
	if err != nil {
		return err
	}
	defer owner.Close()
	lw, err := pgxpool.New(ctx, mk("bb_lgw", e["BB_LEDGER_WRITER_PASSWORD"], "bb_ledger"))
	if err != nil {
		return err
	}
	defer lw.Close()
	sc := db.Scoper{Key: key, TTL: 30 * time.Second}
	life := db.Lifecycle{Sc: sc, Pool: owner, Ledger: ledger.Store{Pool: lw}}
	tenants := []string{e["BB_TENANT_A"], e["BB_TENANT_B"]}
	for _, t := range tenants {
		err := sc.InTenant(ctx, owner, t, func(tx pgx.Tx) error {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM bb.memberships WHERE tenant_id = $1 AND subject_id = bb.lookup_subject($2, $3))`,
				t, e["BB_IDP_ISSUER"], e["BB_ERIN_SUB"]).Scan(&exists); err != nil || exists {
				return err
			}
			_, err := life.CreateMembershipTx(ctx, tx, t, db.MembershipSpec{Issuer: e["BB_IDP_ISSUER"], Subject: e["BB_ERIN_SUB"], Role: "admin"})
			return err
		})
		if err != nil {
			return fmt.Errorf("erin's membership in %s: %w", t, err)
		}
	}
	super, err := pgx.Connect(ctx, mk("postgres", e["BB_ENT_DB_PASSWORD"], "blackbox"))
	if err != nil {
		return err
	}
	defer super.Close(ctx)
	oc, err := pgx.Connect(ctx, mk("bb_owner", e["BB_OWNER_DB_PASSWORD"], "blackbox"))
	if err != nil {
		return err
	}
	defer oc.Close(ctx)
	for _, r := range []struct {
		name, kind string
		role       supervisor.Role
		env        string
	}{{"bbd_sup_kill", "kill", supervisor.RoleTenantKill, "BB_DEMO_SUP_KILL_PASSWORD"}, {"bbd_sup_audit", "audit", supervisor.RoleTenantAudit, "BB_DEMO_SUP_AUDIT_PASSWORD"}} {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		pw := hex.EncodeToString(b)
		var exists bool
		if err := super.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, r.name).Scan(&exists); err != nil {
			return err
		}
		stmt := "CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE"
		if exists {
			stmt = "ALTER ROLE %s PASSWORD '%s'"
		}
		if _, err := super.Exec(ctx, fmt.Sprintf(stmt, pgx.Identifier{r.name}.Sanitize(), pw)); err != nil {
			return err
		}
		if err := supervisor.Grant(ctx, oc, r.role, r.name); err != nil {
			return err
		}
		for _, t := range tenants {
			if _, err := super.Exec(ctx, `SELECT sup.bind_tenant_role($1, $2, $3)`, r.name, t, r.kind); err != nil {
				return fmt.Errorf("bind %s to %s: %w", r.name, t, err)
			}
		}
		fmt.Printf("%s=%s\n", r.env, pw)
	}
	return nil
}
