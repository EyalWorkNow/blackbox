// Package db owns schema migrations and the only sanctioned way to run
// tenant-scoped queries (Scoper.InTenant). Runtime code connects as bb_app via NewPool.
package db

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrations embed.FS

const lockID = 727274

// block is the hundred-block of a migration file name ("migrations/0103_x.sql" -> "01").
func block(name string) string {
	b := strings.TrimPrefix(name, "migrations/")
	if len(b) < 2 {
		return b
	}
	return b[:2]
}

// ErrSchemaNewer: the database was migrated by a newer binary.
var ErrSchemaNewer = errors.New("migrate: database schema is newer than this binary")

// Migrate applies pending migrations as the (non-superuser) schema owner, each
// in its own transaction, serialized by an advisory lock. Applied files are
// checksummed; an edited, already-applied migration is an error.
// ponytail: forward-only; expand/contract + rollback drills arrive with INFRA-04.
func Migrate(ctx context.Context, owner *pgx.Conn) error {
	if _, err := owner.Exec(ctx, `SELECT pg_advisory_lock($1)`, lockID); err != nil {
		return err
	}
	defer func() {
		uctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = owner.Exec(uctx, `SELECT pg_advisory_unlock($1)`, lockID)
	}()
	if _, err := owner.Exec(ctx, `CREATE TABLE IF NOT EXISTS public.bb_schema_migrations (
		name text PRIMARY KEY, sha256 text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	// Ordering guards: a database that holds a migration this binary does not
	// embed is NEWER than the binary (app rollback after a schema upgrade):
	// refuse rather than run old code against a newer schema. Numbers are
	// allocated in hundred-blocks per area (0000-0099 core, 0100-0199 pool,
	// 0200-0299 supervisor; docs/work/integration-registry.md §2), so a pending
	// file that sorts before the newest applied file OF ITS OWN BLOCK would run
	// out of order within that area: refuse. Lower blocks may still gain files.
	rows, err := owner.Query(ctx, `SELECT name FROM public.bb_schema_migrations ORDER BY name`)
	if err != nil {
		return err
	}
	applied, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	known := map[string]bool{}
	for _, n := range names {
		known[n] = true
	}
	newest := map[string]string{} // hundred-block -> newest applied name
	for _, a := range applied {
		if !known[a] {
			return fmt.Errorf("%w: %s is applied but not embedded in this binary", ErrSchemaNewer, a)
		}
		newest[block(a)] = max(newest[block(a)], a)
	}
	for _, n := range names {
		sql, _ := migrations.ReadFile(n)
		sum := sha256.Sum256(sql)
		want := hex.EncodeToString(sum[:])
		var have string
		err := owner.QueryRow(ctx, `SELECT sha256 FROM public.bb_schema_migrations WHERE name=$1`, n).Scan(&have)
		switch {
		case err == nil && have == want:
			continue
		case err == nil:
			return fmt.Errorf("migration %s was modified after being applied", n)
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		case n < newest[block(n)]:
			return fmt.Errorf("migration %s is pending but sorts before the applied %s of the same block (out of order): refusing", n, newest[block(n)])
		}
		err = pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, string(sql)); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO public.bb_schema_migrations(name, sha256) VALUES ($1, $2)`, n, want)
			return err
		})
		if err != nil {
			return fmt.Errorf("migration %s: %w", n, err)
		}
	}
	return nil
}

// appPrivileges is the complete runtime surface. No DELETE anywhere; no access
// to bb.subjects (via bb.resolve_subject only) or bb.scope_key; policy edits and
// version publication only through their SECURITY DEFINER functions. bb.outbox is
// append-only for the app (audit delivery path); leasing is the relay's job (GrantRelay).
var appPrivileges = map[string]string{
	"tenants":        "SELECT",
	"workspaces":     "SELECT, INSERT (tenant_id, id, name), UPDATE (name)",                                                            // ingestion_mode: owner only (DATA-03)
	"memberships":    "SELECT, UPDATE (display_name, version)",                                                                         // creation only via bb.stage_membership + bb.apply_entry (DATA-06); status only via bb.apply_entry
	"devices":        "SELECT, INSERT",                                                                                                 // state only via bb.apply_entry
	"assets":         "SELECT, INSERT (tenant_id, id, workspace_id, owner_id, classification), UPDATE (classification, version)",       // lifecycle/hold/retention only via bb.apply_entry (DATA-04)
	"asset_versions": "SELECT, INSERT (tenant_id, id, asset_id, seq, object_key, sha256, size_bytes, scan_state), UPDATE (scan_state)", // publication only via bb.publish_version
	"policies":       "SELECT, INSERT",                                                                                                 // edits only via bb.update_policy (DATA-03)
	"rooms":          "SELECT, INSERT, UPDATE",
	"grants":         "SELECT", // creation only via bb.stage_grant + bb.apply_entry (DATA-05); revocation/expiry only via bb.apply_entry
	"invitations":    "SELECT, INSERT, UPDATE",
	"outbox":         "SELECT, INSERT",
}

// extraAppGrants lets product schemas (e.g. privileges_datapool.go) add their
// own revoke-then-grant statements to GrantApp. Each receives the quoted role.
var extraAppGrants []func(quotedRole string) []string

// GrantApp grants the runtime role exactly appPrivileges (earlier grants on bb
// are revoked first). Re-run after every migration. The role must be NOSUPERUSER
// NOBYPASSRLS and not a member of the owner.
func GrantApp(ctx context.Context, owner *pgx.Conn, role string) error {
	r := pgx.Identifier{role}.Sanitize()
	stmts := []string{
		"REVOKE ALL ON ALL TABLES IN SCHEMA bb FROM " + r,
		"REVOKE ALL ON ALL FUNCTIONS IN SCHEMA bb FROM " + r,
		"DO $$ BEGIN EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM " + strings.ReplaceAll(r, "'", "''") + "', current_database()); END $$",
		"GRANT USAGE ON SCHEMA bb TO " + r,
		"GRANT EXECUTE ON FUNCTION bb.current_tenant(), bb.resolve_subject(text, text), bb.lookup_subject(text, text), bb.update_policy(uuid, integer, jsonb), bb.publish_version(uuid), " +
			"bb.apply_entry(bigint, text, uuid, text, timestamptz, bytea, text), bb.purge_target(uuid), bb.access_allowed(uuid, uuid, text), " +
			"bb.stage_grant(uuid, uuid, uuid, text[], timestamptz, uuid), bb.grantee(uuid), bb.stage_membership(text, text, text, text) TO " + r,
	}
	for tbl, priv := range appPrivileges {
		stmts = append(stmts, fmt.Sprintf("GRANT %s ON bb.%s TO %s", priv, pgx.Identifier{tbl}.Sanitize(), r))
	}
	for _, g := range extraAppGrants {
		stmts = append(stmts, g(r)...)
	}
	return pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
		for _, s := range stmts {
			if _, err := tx.Exec(ctx, s); err != nil {
				return fmt.Errorf("%s: %w", s, err)
			}
		}
		return nil
	})
}

// SetLedgerKey installs the revocation-ledger MAC key (owner only). It must
// equal the ledger database's key (ledger.SetKey); bb.apply_entry accepts a
// tracked change only with a receipt MACed under it.
func SetLedgerKey(ctx context.Context, owner *pgx.Conn, key []byte) error {
	if len(key) < 32 {
		return errors.New("ledger key must be at least 32 bytes")
	}
	_, err := owner.Exec(ctx, `INSERT INTO bb.ledger_key(id, key) VALUES (1, $1) ON CONFLICT (id) DO UPDATE SET key = EXCLUDED.key`, key)
	return err
}

// SetScopeKey installs the scope-signing key (owner only). The same key is
// given to the app process out of band (secret store), never via the database.
func SetScopeKey(ctx context.Context, owner *pgx.Conn, key []byte) error {
	if len(key) < 32 {
		return errors.New("scope key must be at least 32 bytes")
	}
	_, err := owner.Exec(ctx, `INSERT INTO bb.scope_key(id, key) VALUES (1, $1) ON CONFLICT (id) DO UPDATE SET key = EXCLUDED.key`, key)
	return err
}

// NewPool returns a runtime pool that resets ALL session state when a
// connection is returned (DISCARD ALL: settings, temp objects, SQL-level prepared
// statements, LISTEN, advisory locks) and drops pgx's statement cache with it, so
// nothing a transaction plants (e.g. a replaced prepared statement) reaches the
// next tenant on that connection. The connection is discarded if the reset fails.
// Requires direct connections or session pooling; with pgbouncer transaction
// pooling the reset may run on a different server backend (see review-2 doc).
func NewPool(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	cfg.AfterRelease = func(c *pgx.Conn) bool {
		rctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if _, err := c.Exec(rctx, `DISCARD ALL`); err != nil {
			return false
		}
		return c.DeallocateAll(rctx) == nil // clears pgx's client-side statement cache
	}
	return pgxpool.NewWithConfig(ctx, cfg)
}

// hostClock is this process's clock. It bounds scope tokens, and grant expiry
// is judged against the LATER of it and the database clock (AccessAllowed), so
// neither a skewed host nor a DBA-controlled database clock can keep an expired
// grant alive. Tests skew it (TestGrantClockSkew).
var hostClock = time.Now

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Scoper signs tenant scopes. Its key must equal bb.scope_key.
type Scoper struct {
	Key []byte
	TTL time.Duration // upper bound of one scoped transaction
	Now func() time.Time
}

// bindingSQL returns what a scope token is bound to: this backend and this transaction.
const bindingSQL = `SELECT pg_backend_pid(), (extract(epoch FROM transaction_timestamp()) * 1000000)::bigint`

func (s Scoper) sign(tenantID string, binding string) (string, error) {
	if !uuidRe.MatchString(tenantID) {
		return "", errors.New("tenant id must be a lowercase canonical UUID")
	}
	if len(s.Key) < 32 || s.TTL <= 0 {
		return "", errors.New("scoper not configured")
	}
	now := hostClock
	if s.Now != nil {
		now = s.Now
	}
	msg := tenantID + "." + strconv.FormatInt(now().Add(s.TTL).Unix(), 10) + binding
	m := hmac.New(sha256.New, s.Key)
	m.Write([]byte(msg))
	return msg + "." + hex.EncodeToString(m.Sum(nil)), nil
}

// Token returns an UNBOUND "tenant.expiry.hmac" token. Kept for API compatibility
// only: since migration 0002 bb.current_tenant() accepts transaction-bound tokens
// only (see InTenant), so this value grants nothing in the database.
func (s Scoper) Token(tenantID string) (string, error) { return s.sign(tenantID, "") }

// tokenFor returns "tenant.expiry.pid.xact_start_us.hmac", valid only inside the
// transaction running on backend pid that started at xactStartMicros.
func (s Scoper) tokenFor(tenantID string, pid uint32, xactStartMicros int64) (string, error) {
	if pid == 0 || xactStartMicros <= 0 {
		return "", errors.New("invalid transaction binding")
	}
	return s.sign(tenantID, "."+strconv.FormatUint(uint64(pid), 10)+"."+strconv.FormatInt(xactStartMicros, 10))
}

// InTenant runs fn in a transaction scoped to tenantID. The scope is
// transaction-local and the token is bound to this transaction, so it cannot be
// replayed in another one. tenantID must come from verified membership (IAM),
// never from a client-supplied value.
func (s Scoper) InTenant(ctx context.Context, pool *pgxpool.Pool, tenantID string, fn func(pgx.Tx) error) error {
	if _, err := s.sign(tenantID, ""); err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var pid uint32
		var xs int64
		if err := tx.QueryRow(ctx, bindingSQL).Scan(&pid, &xs); err != nil {
			return err
		}
		tok, err := s.tokenFor(tenantID, pid, xs)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('bb.scope', $1, true)`, tok); err != nil {
			return err
		}
		return fn(tx)
	})
}

// GrantRelay makes role the outbox relay: it may read and lease (leased_until,
// attempts, done_at) outbox rows of every tenant, and nothing else in bb. This is
// the sanctioned cross-tenant worker path; never give a worker BYPASSRLS or the
// owner role. The role must not also be the runtime role.
func GrantRelay(ctx context.Context, owner *pgx.Conn, role string) error {
	r := pgx.Identifier{role}.Sanitize()
	return pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
		var bad bool
		if err := tx.QueryRow(ctx, `SELECT rolsuper OR rolbypassrls OR has_table_privilege(oid, 'bb.workspaces', 'SELECT')
			FROM pg_roles WHERE rolname = $1`, role).Scan(&bad); err != nil {
			return fmt.Errorf("relay role %q: %w", role, err)
		}
		if bad {
			return fmt.Errorf("relay role %q must be NOSUPERUSER NOBYPASSRLS and hold no tenant-table privileges", role)
		}
		for _, s := range []string{
			"REVOKE ALL ON ALL TABLES IN SCHEMA bb FROM " + r,
			"DO $$ BEGIN EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM " + strings.ReplaceAll(r, "'", "''") + "', current_database()); END $$",
			"GRANT USAGE ON SCHEMA bb TO " + r,
			"GRANT EXECUTE ON FUNCTION bb.current_tenant() TO " + r, // evaluated by the outbox policies
			"GRANT SELECT, UPDATE (leased_until, attempts, done_at) ON bb.outbox TO " + r,
		} {
			if _, err := tx.Exec(ctx, s); err != nil {
				return fmt.Errorf("%s: %w", s, err)
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO bb.outbox_relay(role_oid) SELECT oid FROM pg_roles WHERE rolname = $1 ON CONFLICT DO NOTHING`, role)
		return err
	})
}
