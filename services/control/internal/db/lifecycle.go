package db

import (
	"context"
	"errors"
	"fmt"

	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DATA-04 lifecycle. Every state change that removes access or destroys data
// is decided and locked in the main database, then appended to the revocation
// ledger, and only then committed. A crash between the two leaves the ledger
// ahead; Reconciler re-applies it. The ledger is never behind a commit.

var (
	ErrLegalHold    = errors.New("db: legal hold")
	ErrRetained     = errors.New("db: retention period or tombstone window not over")
	ErrWrongState   = errors.New("db: wrong lifecycle state")
	ErrAuthzPending = errors.New("db: authorization state not reconciled — failing closed")
)

var lifecycleCodes = map[string]error{"BB423": ErrLegalHold, "BB425": ErrRetained, "BB503": ErrAuthzPending}

func mapLifecycleErr(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		if e, ok := lifecycleCodes[pe.Code]; ok {
			return fmt.Errorf("%w: %s", e, pe.Message)
		}
		if pe.Code == "BB422" {
			return fmt.Errorf("%w: %s", ErrWrongState, pe.Message)
		}
	}
	return mapErr(err)
}

// Lifecycle runs lifecycle operations for one pool (bb_app for user actions,
// the owner pool for privileged ones: hold release, offboarding).
type Lifecycle struct {
	Sc     Scoper
	Pool   *pgxpool.Pool
	Ledger ledger.Store
}

// do runs fn in a tenant transaction; if fn reports a change, the ledger entry
// is appended (and durable) before the transaction commits.
func (l Lifecycle) do(ctx context.Context, tenant, kind, target string, fn func(pgx.Tx) (bool, error)) (bool, error) {
	var changed bool
	err := l.Sc.InTenant(ctx, l.Pool, tenant, func(tx pgx.Tx) (err error) {
		if changed, err = fn(tx); err != nil || !changed {
			return err
		}
		_, err = l.Ledger.Append(ctx, tenant, kind, target)
		return err
	})
	return changed, mapLifecycleErr(err)
}

func scalarBool(ctx context.Context, sql string, args ...any) func(pgx.Tx) (bool, error) {
	return func(tx pgx.Tx) (b bool, err error) { err = tx.QueryRow(ctx, sql, args...).Scan(&b); return }
}

func rowsChanged(ctx context.Context, sql string, args ...any) func(pgx.Tx) (bool, error) {
	return func(tx pgx.Tx) (bool, error) {
		tag, err := tx.Exec(ctx, sql, args...)
		return tag.RowsAffected() > 0, err
	}
}

// Tombstone soft-deletes an asset (restorable until purge). Idempotent.
func (l Lifecycle) Tombstone(ctx context.Context, tenant, asset string) (bool, error) {
	return l.do(ctx, tenant, ledger.AssetTombstoned, asset, scalarBool(ctx, `SELECT bb.tombstone_asset($1)`, asset))
}

// Restore undoes a tombstone. ErrConflict once purge has started. Idempotent.
func (l Lifecycle) Restore(ctx context.Context, tenant, asset string) (bool, error) {
	return l.do(ctx, tenant, ledger.AssetRestored, asset, scalarBool(ctx, `SELECT bb.restore_asset($1)`, asset))
}

// BeginPurge starts irreversible destruction of a due, unheld, tombstoned
// asset. Returns "noop", "purging" (object deletions queued) or "purged".
func (l Lifecycle) BeginPurge(ctx context.Context, tenant, asset string) (state string, err error) {
	err = l.Sc.InTenant(ctx, l.Pool, tenant, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT bb.begin_purge($1)`, asset).Scan(&state); err != nil {
			return err
		}
		switch state {
		case "purging":
			_, err = l.Ledger.Append(ctx, tenant, ledger.AssetPurgeStarted, asset)
		case "purged":
			if _, err = l.Ledger.Append(ctx, tenant, ledger.AssetPurgeStarted, asset); err == nil {
				_, err = l.Ledger.Append(ctx, tenant, ledger.AssetPurged, asset)
			}
		}
		return err
	})
	return state, mapLifecycleErr(err)
}

// ObjectStore deletes an object and every stored version / delete marker of
// it. Deleting an absent object must succeed (idempotent).
type ObjectStore interface {
	DeleteAllVersions(ctx context.Context, key string) error
}

// DeleteObject is the storage worker step for one object.delete_requested
// event. The object key comes from the database (bb.purge_target), never from
// the event, so a stale or forged event cannot delete a live object. Safe to
// run any number of times. Returns the asset state: "noop", "pending", "purged".
func (l Lifecycle) DeleteObject(ctx context.Context, tenant, version string, store ObjectStore) (string, error) {
	var key *string
	if err := l.Sc.InTenant(ctx, l.Pool, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT bb.purge_target($1)`, version).Scan(&key)
	}); err != nil {
		return "", mapLifecycleErr(err)
	}
	if key != nil {
		if err := store.DeleteAllVersions(ctx, *key); err != nil {
			return "", fmt.Errorf("object store: %w", err) // retried via outbox redelivery
		}
	}
	var state, asset string
	err := l.Sc.InTenant(ctx, l.Pool, tenant, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT bb.confirm_object_deleted($1), (SELECT asset_id::text FROM bb.asset_versions WHERE id = $1)`,
			version).Scan(&state, &asset); err != nil {
			return err
		}
		if state == "purged" {
			_, err := l.Ledger.Append(ctx, tenant, ledger.AssetPurged, asset)
			return err
		}
		return nil
	})
	return state, mapLifecycleErr(err)
}

// SetLegalHold places a hold (bb_app may; release is owner-only — use an owner Lifecycle).
func (l Lifecycle) SetLegalHold(ctx context.Context, tenant, asset string, on bool) (bool, error) {
	kind := ledger.AssetHeld
	if !on {
		kind = ledger.AssetHoldReleased
	}
	return l.do(ctx, tenant, kind, asset, rowsChanged(ctx,
		`UPDATE bb.assets SET legal_hold = $2, version = version + 1 WHERE id = $1 AND legal_hold <> $2`, asset, on))
}

func (l Lifecycle) RevokeGrant(ctx context.Context, tenant, grant string) (bool, error) {
	return l.do(ctx, tenant, ledger.GrantRevoked, grant, rowsChanged(ctx,
		`UPDATE bb.grants SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, grant))
}

func (l Lifecycle) RemoveMembership(ctx context.Context, tenant, membership string) (bool, error) {
	return l.do(ctx, tenant, ledger.MembershipRemoved, membership, rowsChanged(ctx,
		`UPDATE bb.memberships SET status = 'removed', version = version + 1 WHERE id = $1 AND status <> 'removed'`, membership))
}

func (l Lifecycle) RevokeDevice(ctx context.Context, tenant, device string) (bool, error) {
	return l.do(ctx, tenant, ledger.DeviceRevoked, device, rowsChanged(ctx,
		`UPDATE bb.devices SET state = 'revoked', version = version + 1 WHERE id = $1 AND state <> 'revoked'`, device))
}

// Offboard starts tenant deletion (owner pool only): revokes every grant,
// membership and device and tombstones every asset, due immediately. Purge
// then proceeds per asset; holds and retention still block it.
func (l Lifecycle) Offboard(ctx context.Context, tenant string) error {
	_, err := l.do(ctx, tenant, ledger.TenantOffboarded, tenant, func(tx pgx.Tx) (bool, error) {
		_, err := tx.Exec(ctx, `SELECT bb.offboard_tenant()`)
		return true, err
	})
	return err
}

// AccessAllowed is the minimal decision for the KAS path (POLICY-02 extends it).
// ErrAuthzPending means: not reconciled, restored, or stale — deny.
func (l Lifecycle) AccessAllowed(ctx context.Context, tenant, asset, membership, action string) (ok bool, err error) {
	err = l.Sc.InTenant(ctx, l.Pool, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT bb.access_allowed($1, $2, $3)`, asset, membership, action).Scan(&ok)
	})
	return ok, mapLifecycleErr(err)
}
