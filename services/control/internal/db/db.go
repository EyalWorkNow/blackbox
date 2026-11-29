// Package db owns schema migrations and the only sanctioned way to run
// tenant-scoped queries (InTenant). Runtime code must connect as bb_app.
package db

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"sort"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Migrate applies pending migrations as the schema owner, each in its own
// transaction, serialized by an advisory lock so concurrent deploys are safe.
// ponytail: forward-only runner; expand/contract + rollback drills arrive with INFRA-04.
func Migrate(ctx context.Context, owner *pgx.Conn) error {
	if _, err := owner.Exec(ctx, `SELECT pg_advisory_lock(727274)`); err != nil {
		return err
	}
	defer owner.Exec(ctx, `SELECT pg_advisory_unlock(727274)`) //nolint:errcheck
	if _, err := owner.Exec(ctx, `CREATE TABLE IF NOT EXISTS public.bb_schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	for _, n := range names {
		var done bool
		if err := owner.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM public.bb_schema_migrations WHERE name=$1)`, n).Scan(&done); err != nil {
			return err
		}
		if done {
			continue
		}
		sql, _ := migrations.ReadFile(n)
		err := pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, string(sql)); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO public.bb_schema_migrations(name) VALUES ($1)`, n)
			return err
		})
		if err != nil {
			return fmt.Errorf("migration %s: %w", n, err)
		}
	}
	return nil
}

// GrantApp gives the runtime role DML on the bb schema and nothing else.
// The role must already exist with NOSUPERUSER NOBYPASSRLS and must not own tables.
func GrantApp(ctx context.Context, owner *pgx.Conn, role string) error {
	r := pgx.Identifier{role}.Sanitize()
	_, err := owner.Exec(ctx, fmt.Sprintf(`
		GRANT USAGE ON SCHEMA bb TO %[1]s;
		GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA bb TO %[1]s;
		GRANT USAGE ON ALL SEQUENCES IN SCHEMA bb TO %[1]s;
		GRANT EXECUTE ON FUNCTION bb.current_tenant() TO %[1]s;`, r))
	return err
}

// InTenant runs fn in a transaction whose RLS scope is tenantID. The setting is
// transaction-local (set_config(..., true)) so it cannot leak across pooled
// connections. tenantID must come from verified membership, never from a client.
func InTenant(ctx context.Context, pool *pgxpool.Pool, tenantID string, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('bb.tenant_id', $1::uuid::text, true)`, tenantID); err != nil {
			return err
		}
		return fn(tx)
	})
}
