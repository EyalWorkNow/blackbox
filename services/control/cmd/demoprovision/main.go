// Command demoprovision is the DEV-ONLY account set-up step of `make demo-up` (infra/dev/full/full.sh).
// Against the integrated stack's main database it:
//   - creates erin's tenant-administrator membership in every demo tenant THROUGH THE LEDGER
//     (db.Lifecycle.CreateMembershipTx: membership.create bound to her IdP identity), as a
//     bootstrap does; idempotent. An effective membership must be bound to her (VerifyActorTx); a
//     row that is NOT ledgered (pending, abandoned by a failed create, or a never-adopted legacy row)
//     is repaired through the ledger: abandoned there (membership.status removed) and re-created;
//   - creates the Data Pool console's Supervisor roles (tenant_kill, tenant_audit: least privilege
//     via supervisor.Grant) and binds them to every demo tenant (sup.bind_tenant_role);
//
// and prints the console DSN passwords as shell assignments. Every input comes from the stack's
// generated state (environment); nothing is hard-coded. Not a production tool: it refuses to run
// unless BLACKBOX_ENV is dev or test and BB_DB_ADDR is localhost or a loopback IP.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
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

// devLoopback refuses anything but a dev/test run against a database on this machine.
func devLoopback(env, addr string) error {
	if env != "dev" && env != "test" {
		return errors.New("BLACKBOX_ENV must be dev or test (this is a demo-only tool)")
	}
	h, _, err := net.SplitHostPort(addr)
	if ip := net.ParseIP(h); err != nil || (h != "localhost" && (ip == nil || !ip.IsLoopback())) {
		return fmt.Errorf("BB_DB_ADDR %q must be localhost or a loopback IP, with a port (this is a demo-only tool)", addr)
	}
	return nil
}

func run(ctx context.Context) error {
	if err := devLoopback(os.Getenv("BLACKBOX_ENV"), os.Getenv("BB_DB_ADDR")); err != nil {
		return err
	}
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
	iss, sub := e["BB_IDP_ISSUER"], e["BB_ERIN_SUB"]
	for _, t := range tenants {
		if err := ensureMembership(ctx, life, t, iss, sub); err != nil {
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

// ensureMembership makes (iss, sub) a ledgered admin of tenant t. Only the ledger path is used:
// an existing effective row must already be bound to that identity; an unledgered row is abandoned
// in the ledger (permanent) and re-created under a new id. ponytail: no adoption path for legacy
// rows (whether adoption is still open is a ledger question); re-creating is correct either way.
func ensureMembership(ctx context.Context, life db.Lifecycle, t, iss, sub string) error {
	var id string
	var pending bool
	err := life.Sc.InTenant(ctx, life.Pool, t, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT id, created_seq IS NULL FROM bb.memberships
			WHERE tenant_id = $1 AND subject_id = bb.lookup_subject($2, $3)`, t, iss, sub).Scan(&id, &pending)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			id = ""
			_, err = life.CreateMembershipTx(ctx, tx, t, db.MembershipSpec{Issuer: iss, Subject: sub, Role: "admin"})
			return err
		case err != nil || pending:
			return err
		}
		return life.VerifyActorTx(ctx, tx, t, iss, sub, id)
	})
	if err != nil || !pending {
		return err
	}
	if err := life.AbandonMembership(ctx, t, id); err != nil {
		return fmt.Errorf("abandon unledgered membership %s: %w", id, err)
	}
	return life.Sc.InTenant(ctx, life.Pool, t, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM bb.memberships WHERE tenant_id = $1 AND id = $2 AND created_seq IS NULL`, t, id); err != nil {
			return fmt.Errorf("remove unledgered membership %s (still referenced?): %w", id, err)
		}
		_, err := life.CreateMembershipTx(ctx, tx, t, db.MembershipSpec{Issuer: iss, Subject: sub, Role: "admin"})
		return err
	})
}
