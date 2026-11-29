package db

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/checkpoint"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DATA-04 lifecycle. Every tracked change runs, in ONE main-DB transaction:
//  1. bb.apply_entry(mode 'check'): lock the target, validate (refuse invalid ops before they reach the ledger)
//  2. ledger append (durable, in the separate ledger DB) → signed receipt
//  3. bb.apply_entry(mode 'live') with the receipt → state change
//  4. commit
// The database refuses step 3 without a valid receipt and bb_app has no other
// way to change a tracked column, so the ledger is complete.
//
// Outcome when step 4 fails after step 2: the change is in the ledger and the
// reconciler WILL apply it (it was valid under the lock). The caller gets
// ErrOutcomeUnknown and must re-read; a later contrary request is appended
// after it and wins (requests always append, even when the DB says no-op).

var (
	ErrLegalHold      = errors.New("db: legal hold")
	ErrRetained       = errors.New("db: retention period or tombstone window not over")
	ErrWrongState     = errors.New("db: wrong lifecycle state")
	ErrAuthzPending   = errors.New("db: authorization state not reconciled — failing closed")
	ErrOutcomeUnknown = errors.New("db: recorded in the ledger but not committed; it will be applied by reconciliation — re-read state")
)

var lifecycleCodes = map[string]error{"BB423": ErrLegalHold, "BB425": ErrRetained, "BB503": ErrAuthzPending, "BB422": ErrWrongState}

func mapLifecycleErr(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		if e, ok := lifecycleCodes[pe.Code]; ok {
			return fmt.Errorf("%w: %s", e, pe.Message)
		}
	}
	return mapErr(err)
}

// Lifecycle runs tracked changes through one pool: bb_app for user actions,
// the owner pool for privileged ones (hold release, retention shortening, offboarding).
type Lifecycle struct {
	Sc     Scoper
	Pool   *pgxpool.Pool
	Ledger ledger.Store       // writer credentials; Key not needed (AccessAllowed needs it)
	Anchor *checkpoint.Anchor // checked on every decision; required unless DisableAnchor
	Notify func()             // called after every successful ledger append (checkpoint.Writer.Notify)
	// DisableAnchor runs decisions WITHOUT joint DB+ledger rollback detection
	// (DATA-04 behaviour). Tests and dev tools only.
	DisableAnchor bool

	afterAppend   func() error // test hook: simulate a failure between ledger append and commit
	afterHeadRead func()       // test hook: runs between reading the ledger head and the anchor check
}

// Op applies one tracked change in its own tenant transaction.
// Returns "change" or "noop" as decided under the lock.
func (l Lifecycle) Op(ctx context.Context, tenant, kind, target, detail string) (string, error) {
	var res string
	appended := false
	err := l.Sc.InTenant(ctx, l.Pool, tenant, func(tx pgx.Tx) (err error) {
		res, appended, err = l.opTx(ctx, tx, tenant, kind, target, detail)
		return err
	})
	if err != nil && appended {
		return "", fmt.Errorf("%w: %v", ErrOutcomeUnknown, err)
	}
	return res, mapLifecycleErr(err)
}

// OpTx applies one tracked change inside the caller's transaction, which must
// already be scoped to tenant (Scoper.InTenant). Use it so an authorization
// check and the change see the same snapshot and locks.
//
// Rule: do every check BEFORE calling OpTx and nothing fallible after it. Once
// OpTx has appended, the entry is in the ledger: if the caller's transaction
// then rolls back, the change still takes effect through reconciliation (and
// denies immediately via AccessAllowed) — the same "unknown outcome" as
// ErrOutcomeUnknown. TestOpTxIsAtomicWithCallerWork pins this behaviour.
func (l Lifecycle) OpTx(ctx context.Context, tx pgx.Tx, tenant, kind, target, detail string) (string, error) {
	res, appended, err := l.opTx(ctx, tx, tenant, kind, target, detail)
	if err != nil && appended {
		return "", fmt.Errorf("%w: %v", ErrOutcomeUnknown, err)
	}
	return res, mapLifecycleErr(err)
}

func (l Lifecycle) opTx(ctx context.Context, tx pgx.Tx, tenant, kind, target, detail string) (res string, appended bool, err error) {
	if err = tx.QueryRow(ctx, `SELECT bb.apply_entry(NULL, $1, $2, $3, NULL, NULL, 'check')`, kind, target, detail).Scan(&res); err != nil {
		return "", false, err
	}
	e, err := l.Ledger.Append(ctx, tenant, kind, target, detail)
	if err != nil {
		return "", false, fmt.Errorf("ledger append: %w", err)
	}
	if l.Notify != nil {
		l.Notify()
	}
	if l.afterAppend != nil {
		if err := l.afterAppend(); err != nil {
			return "", true, err
		}
	}
	var applied string
	if err := tx.QueryRow(ctx, `SELECT bb.apply_entry($1, $2, $3, $4, $5, $6, 'live')`,
		e.Seq, kind, target, detail, e.At, e.MAC).Scan(&applied); err != nil {
		return "", true, err
	}
	return res, true, nil
}

func micros(t time.Time) string { return strconv.FormatInt(t.UnixMicro(), 10) }

func (l Lifecycle) Tombstone(ctx context.Context, tenant, asset string) (string, error) {
	return l.Op(ctx, tenant, ledger.AssetTombstone, asset, "")
}

func (l Lifecycle) Restore(ctx context.Context, tenant, asset string) (string, error) {
	return l.Op(ctx, tenant, ledger.AssetRestore, asset, "")
}

// BeginPurge starts irreversible destruction of a due, unheld, tombstoned asset.
func (l Lifecycle) BeginPurge(ctx context.Context, tenant, asset string) (string, error) {
	return l.Op(ctx, tenant, ledger.AssetPurge, asset, "")
}

func (l Lifecycle) SetLegalHold(ctx context.Context, tenant, asset string, on bool) (string, error) {
	d := "off"
	if on {
		d = "on"
	}
	return l.Op(ctx, tenant, ledger.AssetHold, asset, d)
}

func (l Lifecycle) SetRetention(ctx context.Context, tenant, asset string, until time.Time) (string, error) {
	return l.Op(ctx, tenant, ledger.AssetRetention, asset, micros(until))
}

func (l Lifecycle) RevokeGrant(ctx context.Context, tenant, grant string) (string, error) {
	return l.Op(ctx, tenant, ledger.GrantRevoke, grant, "")
}

func (l Lifecycle) ShortenGrant(ctx context.Context, tenant, grant string, until time.Time) (string, error) {
	return l.Op(ctx, tenant, ledger.GrantExpiry, grant, micros(until))
}

func (l Lifecycle) SetMembershipStatus(ctx context.Context, tenant, membership, status string) (string, error) {
	return l.Op(ctx, tenant, ledger.MembershipState, membership, status)
}

func (l Lifecycle) SetDeviceState(ctx context.Context, tenant, device, state string) (string, error) {
	return l.Op(ctx, tenant, ledger.DeviceState, device, state)
}

// Offboard starts tenant deletion (owner pool only).
func (l Lifecycle) Offboard(ctx context.Context, tenant string) error {
	_, err := l.Op(ctx, tenant, ledger.TenantOffboard, tenant, "")
	return err
}

// ObjectStore deletes an object and every stored version / delete marker of
// it. Deleting an absent object must succeed (idempotent).
type ObjectStore interface {
	DeleteAllVersions(ctx context.Context, key string) error
}

// DeleteObject is the storage-worker step for one object.delete_requested
// event. The storage key ("<tenant>/<object_key>") comes from the database,
// never from the event, so a stale or forged event cannot delete a live or
// foreign object. Safe to run any number of times.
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
	return l.Op(ctx, tenant, ledger.ObjectDeleted, version, "")
}

// AccessAllowed is the decision for the KAS path (POLICY-02 extends it). It
// allows only if BOTH hold:
//  1. the main database allows (bb.access_allowed: reconciled, same database,
//     fresh; active tenant, asset, membership, unrevoked unexpired grant), and
//  2. the revocation ledger — queried online, nonce-bound and MACed — records
//     no revocation of that tenant, asset, membership or of every candidate grant.
//
// (2) is what makes a rolled-back main database harmless: a same-disk
// snapshot, pg_restore into the same database, a partial restore or a clone
// can resurrect rows, but not the ledger's entries. Ledger unreachable or
// answer not authentic → ErrAuthzPending (deny). A rollback of the main
// database AND the ledger together is caught only with an Anchor, and only
// back to before its newest checkpoint (docs/security/rollback-resistance.md).
func (l Lifecycle) AccessAllowed(ctx context.Context, tenant, asset, membership, action string) (bool, error) {
	// Facts are matched by string: only the canonical lowercase form is accepted
	// (PostgreSQL would also accept upper-case, braced or hyphen-less ids, which
	// would silently never match the ledger's canonical ids).
	for _, id := range []string{tenant, asset, membership} {
		if !uuidRe.MatchString(id) {
			return false, errors.New("db: ids must be canonical lowercase UUIDs")
		}
	}
	var dbOK bool
	var grants []string
	var dbNow time.Time
	err := l.Sc.InTenant(ctx, l.Pool, tenant, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT bb.access_allowed($1, $2, $3), now()`, asset, membership, action).Scan(&dbOK, &dbNow); err != nil || !dbOK {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id::text FROM bb.grants WHERE asset_id = $1 AND membership_id = $2
			AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now()) AND $3 = ANY (actions)`, asset, membership, action)
		if err == nil {
			grants, err = pgx.CollectRows(rows, pgx.RowTo[string])
		}
		return err
	})
	if err != nil || !dbOK {
		return false, mapLifecycleErr(err)
	}
	// The anchor snapshot is taken BEFORE the ledger head is read: a checkpoint
	// written in between can then never be newer than that head.
	var snap checkpoint.Snapshot
	if !l.DisableAnchor {
		if l.Anchor == nil {
			return false, fmt.Errorf("%w: %w: %w", ErrAuthzPending, ErrAnchor, errNoAnchor)
		}
		if snap, err = l.Anchor.Snapshot(ctx); err != nil {
			return false, fmt.Errorf("%w: %w: %w", ErrAuthzPending, ErrAnchor, err)
		}
	}
	targets := append([]string{tenant, asset, membership}, grants...)
	head, facts, err := l.Ledger.TargetState(ctx, targets)
	if err != nil {
		return false, fmt.Errorf("%w: revocation authority: %v", ErrAuthzPending, err)
	}
	if l.afterHeadRead != nil {
		l.afterHeadRead()
	}
	if !l.DisableAnchor {
		if err := snap.Verify(head, targets, facts); err != nil {
			return false, fmt.Errorf("%w: %w: %w", ErrAuthzPending, ErrAnchor, err)
		}
	}
	return ledgerPermits(facts, tenant, asset, membership, grants, dbNow), nil // the DB clock, same as its own expiry check
}

// ledgerPermits evaluates the ledger's facts (in seq order) for one decision.
// Anything unexpected denies.
func ledgerPermits(facts []ledger.Fact, tenant, asset, membership string, grants []string, now time.Time) bool {
	revoked := map[string]bool{}
	expiry := map[string]int64{}
	assetGone, purged, offboarded, removed := false, false, false, false
	member := ""
	for _, f := range facts {
		if f.TenantID != tenant {
			return false
		}
		switch f.Kind {
		case ledger.TenantOffboard:
			offboarded = true
		case ledger.AssetTombstone:
			assetGone = f.TargetID == asset || assetGone
		case ledger.AssetPurge:
			if f.TargetID == asset {
				assetGone, purged = true, true
			}
		case ledger.AssetRestore:
			if f.TargetID == asset && !purged {
				assetGone = false
			}
		case ledger.MembershipState:
			if f.TargetID == membership {
				member = f.Detail
				removed = removed || f.Detail == "removed" // permanent, whatever follows
			}
		case ledger.GrantRevoke:
			revoked[f.TargetID] = true
		case ledger.GrantExpiry:
			us, err := strconv.ParseInt(f.Detail, 10, 64)
			if err != nil {
				return false
			}
			if e, ok := expiry[f.TargetID]; !ok || us < e {
				expiry[f.TargetID] = us // the shortest expiry ever recorded wins
			}
		case ledger.AssetHold, ledger.AssetRetention, ledger.DeviceState, ledger.ObjectDeleted:
			// no effect on this decision
		default:
			return false
		}
	}
	if offboarded || assetGone || removed || (member != "" && member != "active") {
		return false
	}
	for _, g := range grants {
		if e, ok := expiry[g]; !revoked[g] && (!ok || e > now.UnixMicro()) {
			return true
		}
	}
	return false
}
