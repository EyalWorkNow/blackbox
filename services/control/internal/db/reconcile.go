package db

import (
	"context"
	"errors"
	"fmt"

	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Reconciler makes the main database agree with the revocation ledger and
// then (only then) marks authorization ready. Run it at startup before serving
// decisions and at least every max_staleness/2 afterwards. If it cannot run —
// ledger unreachable, ledger identity or hash chain wrong, an entry cannot be
// applied — it returns an error and decisions fail closed once the previous
// mark expires (immediately on a restored database: its fingerprint differs).
type Reconciler struct {
	Owner  *pgxpool.Pool // schema owner: bound by RLS, so every entry is applied under its tenant's scope
	Sc     Scoper
	Ledger ledger.Store
}

var ErrWrongLedger = errors.New("reconcile: database was reconciled against a different ledger")

type ReconcileReport struct {
	FromSeq, ToSeq int64
	Entries        int
	// Conflicts are ledger entries that could not be honoured safely and were
	// skipped (e.g. purge_started for an asset that is now under legal hold).
	Conflicts []string
}

// Run reconciles everything after the recorded position in ONE transaction:
// readers never see a half-applied history. Per target, only the final state
// of the replayed suffix is applied (asset lifecycle/hold are "set state"
// records); revocations are monotonic and always applied.
func (r Reconciler) Run(ctx context.Context) (rep ReconcileReport, err error) {
	ledgerID, err := r.Ledger.ID(ctx)
	if err != nil {
		return rep, fmt.Errorf("ledger unavailable: %w", err)
	}
	err = pgx.BeginFunc(ctx, r.Owner, func(tx pgx.Tx) error {
		// Wait for in-flight asset changes (they append to the ledger before
		// committing) and block new ones while we read and apply: otherwise a
		// change committed after our ledger read could be overwritten with the
		// older state we read (a wrong ALLOW until the next run).
		if _, err := tx.Exec(ctx, `LOCK TABLE bb.assets IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return err
		}
		var have *string
		var hash []byte
		// FOR UPDATE: concurrent reconcilers serialize.
		if err := tx.QueryRow(ctx, `SELECT ledger_id::text, reconciled_seq, reconciled_hash FROM bb.authz_state WHERE id = 1 FOR UPDATE`).
			Scan(&have, &rep.FromSeq, &hash); err != nil {
			return err
		}
		if have != nil && *have != ledgerID {
			return ErrWrongLedger
		}
		entries, err := r.Ledger.Since(ctx, rep.FromSeq, hash)
		if err != nil {
			return err
		}
		rep.Entries, rep.ToSeq = len(entries), rep.FromSeq
		if len(entries) > 0 {
			rep.ToSeq, hash = entries[len(entries)-1].Seq, entries[len(entries)-1].Hash
		}
		if rep.Conflicts, err = r.apply(ctx, tx, entries); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE bb.authz_state SET ledger_id = $1, reconciled_seq = $2, reconciled_hash = $3,
			reconciled_at = now(), fingerprint = bb.db_fingerprint() WHERE id = 1`, ledgerID, rep.ToSeq, hash)
		return err
	})
	if errors.Is(err, ErrWrongLedger) || errors.Is(err, ledger.ErrGap) || errors.Is(err, ledger.ErrTampered) {
		// Integrity failure: close decisions now instead of after max_staleness.
		// (An unreachable ledger only stops refreshing; decisions close when stale.)
		if _, cerr := r.Owner.Exec(ctx, `UPDATE bb.authz_state SET reconciled_at = NULL WHERE id = 1`); cerr != nil {
			err = errors.Join(err, cerr)
		}
	}
	return rep, err
}

type assetFinal struct {
	tenant          string
	lifecycle, hold *ledger.Entry
}

func (r Reconciler) apply(ctx context.Context, tx pgx.Tx, entries []ledger.Entry) (conflicts []string, err error) {
	pid, xs, err := bindingOf(ctx, tx)
	if err != nil {
		return nil, err
	}
	scope := func(tenant string) error {
		tok, err := r.Sc.tokenFor(tenant, pid, xs)
		if err == nil {
			_, err = tx.Exec(ctx, `SELECT set_config('bb.scope', $1, true)`, tok)
		}
		return err
	}
	exec := func(e ledger.Entry, sql string, args ...any) error {
		if err := scope(e.TenantID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			return fmt.Errorf("apply seq %d %s %s: %w", e.Seq, e.Kind, e.TargetID, err)
		}
		return nil
	}
	assets := map[string]*assetFinal{}
	var order []string
	for i := range entries {
		e := entries[i]
		switch e.Kind {
		case ledger.GrantRevoked:
			err = exec(e, `UPDATE bb.grants SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL`, e.TargetID, e.At)
		case ledger.MembershipRemoved:
			err = exec(e, `UPDATE bb.memberships SET status = 'removed', version = version + 1 WHERE id = $1 AND status <> 'removed'`, e.TargetID)
		case ledger.DeviceRevoked:
			err = exec(e, `UPDATE bb.devices SET state = 'revoked', version = version + 1 WHERE id = $1 AND state <> 'revoked'`, e.TargetID)
		case ledger.TenantOffboarded:
			err = exec(e, `SELECT bb.offboard_tenant()`)
		case ledger.AssetTombstoned, ledger.AssetRestored, ledger.AssetPurgeStarted, ledger.AssetPurged, ledger.AssetHeld, ledger.AssetHoldReleased:
			a := assets[e.TargetID]
			if a == nil {
				a = &assetFinal{tenant: e.TenantID}
				assets[e.TargetID] = a
				order = append(order, e.TargetID)
			}
			if e.Kind == ledger.AssetHeld || e.Kind == ledger.AssetHoldReleased {
				a.hold = &entries[i]
			} else if a.lifecycle == nil || !(a.lifecycle.Kind == ledger.AssetPurged && e.Kind == ledger.AssetPurgeStarted) {
				a.lifecycle = &entries[i] // purged stays purged
			}
		default:
			err = fmt.Errorf("apply seq %d: unknown kind %q — refusing to mark reconciled", e.Seq, e.Kind)
		}
		if err != nil {
			return nil, err
		}
	}
	for _, id := range order {
		a := assets[id]
		if h := a.hold; h != nil {
			if err := exec(*h, `UPDATE bb.assets SET legal_hold = $2, version = version + 1
				WHERE id = $1 AND legal_hold <> $2 AND lifecycle NOT IN ('purging', 'purged')`, id, h.Kind == ledger.AssetHeld); err != nil {
				return nil, err
			}
		}
		e := a.lifecycle
		if e == nil {
			continue
		}
		var l string
		var held bool
		if err := scope(a.tenant); err != nil {
			return nil, err
		}
		if err := tx.QueryRow(ctx, `SELECT lifecycle, legal_hold FROM bb.assets WHERE id = $1 FOR UPDATE`, id).Scan(&l, &held); errors.Is(err, pgx.ErrNoRows) {
			continue // created after the backup: nothing to reconcile
		} else if err != nil {
			return nil, err
		}
		tombstone := `UPDATE bb.assets SET lifecycle = 'tombstoned', tombstoned_at = $2, purge_after = $2, version = version + 1
			WHERE id = $1 AND lifecycle IN ('active', 'archived')`
		switch e.Kind {
		case ledger.AssetTombstoned:
			err = exec(*e, tombstone, id, e.At)
		case ledger.AssetRestored:
			err = exec(*e, `UPDATE bb.assets SET lifecycle = 'active', tombstoned_at = NULL, purge_after = NULL, version = version + 1
				WHERE id = $1 AND lifecycle = 'tombstoned'`, id)
		case ledger.AssetPurgeStarted, ledger.AssetPurged:
			if l == "purged" || (l == "purging" && e.Kind == ledger.AssetPurgeStarted) {
				continue
			}
			if held {
				conflicts = append(conflicts, fmt.Sprintf("seq %d: %s skipped, asset %s is under legal hold", e.Seq, e.Kind, id))
				continue
			}
			if err = exec(*e, tombstone, id, e.At); err != nil {
				return nil, err
			}
			if err = exec(*e, `UPDATE bb.assets SET lifecycle = 'purging', version = version + 1 WHERE id = $1 AND lifecycle = 'tombstoned'`, id); err != nil {
				return nil, err
			}
			if e.Kind == ledger.AssetPurgeStarted {
				// Re-drive deletion of objects the restored state still references.
				err = exec(*e, `INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)
					SELECT x.tenant_id, 'object.delete_requested', jsonb_build_object('asset_id', x.asset_id, 'version_id', x.id), x.id::text
					  FROM bb.asset_versions x WHERE x.asset_id = $1 AND x.object_deleted_at IS NULL
					ON CONFLICT (tenant_id, kind, idem_key) DO NOTHING`, id)
			} else {
				// The ledger is the authority that the objects are gone.
				if err = exec(*e, `UPDATE bb.asset_versions SET object_deleted_at = $2 WHERE asset_id = $1 AND object_deleted_at IS NULL`, id, e.At); err != nil {
					return nil, err
				}
				err = exec(*e, `UPDATE bb.assets SET lifecycle = 'purged', purged_at = $2, version = version + 1 WHERE id = $1 AND lifecycle = 'purging'`, id, e.At)
			}
		}
		if err != nil {
			return nil, err
		}
	}
	return conflicts, nil
}

func bindingOf(ctx context.Context, tx pgx.Tx) (pid uint32, xs int64, err error) {
	err = tx.QueryRow(ctx, bindingSQL).Scan(&pid, &xs)
	return
}
