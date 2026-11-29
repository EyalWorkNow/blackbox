package db

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// GrantPurgeScheduler makes role the purge scheduler: it may read the
// lifecycle columns of assets of every tenant and nothing else in bb. Never
// the runtime role, the owner, or a BYPASSRLS role.
func GrantPurgeScheduler(ctx context.Context, owner *pgx.Conn, role string) error {
	r := pgx.Identifier{role}.Sanitize()
	return pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
		var bad bool
		// Refuse any role that already holds anything in bb (beyond the two
		// PUBLIC-readable role listings): the scheduler must be dedicated.
		if err := tx.QueryRow(ctx, `SELECT r.rolsuper OR r.rolbypassrls
			OR pg_has_role(r.oid, (SELECT relowner FROM pg_class WHERE oid = 'bb.assets'::regclass), 'MEMBER')
			OR EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
			           WHERE n.nspname = 'bb' AND c.relkind = 'r' AND c.relname NOT IN ('outbox_relay', 'purge_scheduler')
			             AND (has_table_privilege(r.oid, c.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
			                  OR has_any_column_privilege(r.oid, c.oid, 'SELECT, INSERT, UPDATE, REFERENCES')))
			FROM pg_roles r WHERE r.rolname = $1`, role).Scan(&bad); err != nil {
			return err
		}
		if bad {
			return errors.New("purge scheduler must be a dedicated non-privileged role")
		}
		for _, s := range []string{
			"GRANT USAGE ON SCHEMA bb TO " + r,
			"GRANT EXECUTE ON FUNCTION bb.current_tenant(), bb.is_purge_scheduler() TO " + r,
			"GRANT SELECT (tenant_id, id, lifecycle, legal_hold, purge_after, retain_until) ON bb.assets TO " + r,
		} {
			if _, err := tx.Exec(ctx, s); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO bb.purge_scheduler(role_oid) SELECT oid FROM pg_roles WHERE rolname = $1 ON CONFLICT DO NOTHING`, role)
		return err
	})
}

// PurgeScheduler starts purges of due assets across tenants.
//   - Lister connects as the GrantPurgeScheduler role (finds candidates only).
//   - Life starts each purge through the ledger, per tenant; the database
//     re-validates under the lock, so a stale candidate list is harmless.
//   - Max bounds one run; DryRun only reports. Re-running is idempotent.
type PurgeScheduler struct {
	Lister *pgxpool.Pool
	Life   Lifecycle
	Max    int
	DryRun bool
}

type PurgeCandidate struct{ TenantID, AssetID string }

type PurgeReport struct {
	Due     []PurgeCandidate
	Started int
	Skipped map[string]string // asset → reason (state changed since listing, hold, retention…)
	Failed  map[string]string // asset → error (retried next run)
}

func (s PurgeScheduler) Run(ctx context.Context) (rep PurgeReport, err error) {
	if s.Max < 1 || s.Max > 1000 {
		return rep, errors.New("purge scheduler: Max must be 1..1000")
	}
	rows, err := s.Lister.Query(ctx, `SELECT tenant_id::text, id::text FROM bb.assets
		WHERE lifecycle = 'tombstoned' AND NOT legal_hold AND purge_after <= now()
		  AND (retain_until IS NULL OR retain_until <= now())
		ORDER BY purge_after, id LIMIT $1`, s.Max)
	if err != nil {
		return rep, err
	}
	if rep.Due, err = pgx.CollectRows(rows, pgx.RowToStructByPos[PurgeCandidate]); err != nil || s.DryRun {
		return rep, err
	}
	rep.Skipped, rep.Failed = map[string]string{}, map[string]string{}
	for _, c := range rep.Due {
		st, err := s.Life.BeginPurge(ctx, c.TenantID, c.AssetID)
		switch {
		case err == nil && st == "change":
			rep.Started++
		case err == nil:
			rep.Skipped[c.AssetID] = "already purging"
		case errors.Is(err, ErrLegalHold), errors.Is(err, ErrRetained), errors.Is(err, ErrWrongState):
			rep.Skipped[c.AssetID] = err.Error()
		default:
			rep.Failed[c.AssetID] = fmt.Sprint(err)
		}
	}
	return rep, nil
}
