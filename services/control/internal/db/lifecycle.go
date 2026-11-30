package db

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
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
	// ErrActorNotLedgered: the acting membership is not backed by a matching
	// membership.create/adopt in the revocation ledger (DATA-06 review R1).
	ErrActorNotLedgered = errors.New("db: actor membership is not backed by the revocation ledger")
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
		// The append may have committed in the ledger even though we got an
		// error (lost reply). For a creation that is an orphan create entry, so
		// treat it as appended: the caller abandons the id (review F5).
		return "", kind == ledger.GrantCreate || kind == ledger.MembershipCreate, fmt.Errorf("ledger append: %w", err)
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

// RevokeGrant, ShortenGrant: the grant must exist in the main database. For a
// grant whose creation outcome is unknown, use AbandonGrant.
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

// DATA-05: grant creation goes through the ledger like every other tracked
// change. bb_app cannot INSERT into bb.grants; bb.stage_grant writes a PENDING
// row and bb.apply_entry('grant.create') makes it effective. The ledger entry's
// detail is grantDigest of the row's material (tenant, id, target, member,
// actions, initial expiry, policy), so AccessAllowed can tell a ledgered grant
// from a row written or edited directly in the database.

// GrantSpec is the material of a new grant. Exactly one of Asset and Room.
type GrantSpec struct {
	Asset, Room string    // target: an asset or a room
	Membership  string    // grantee
	Actions     []string  // subset of metadata, view, download, share, write
	ExpiresAt   time.Time // zero: no expiry; otherwise it must be later than the DATABASE clock
	Policy      string    // optional
}

// CreateGrant creates a grant in its own tenant transaction and returns its id.
// The asset (if any) and the membership must be active.
//
// On ErrOutcomeUnknown (the create entry is in the ledger, the commit is not
// confirmed) the id is abandoned: a grant.revoke is appended for it, so it can
// never become effective, even if the row did commit. Create a new grant.
func (l Lifecycle) CreateGrant(ctx context.Context, tenant string, s GrantSpec) (string, error) {
	var id string
	appended := false
	err := l.Sc.InTenant(ctx, l.Pool, tenant, func(tx pgx.Tx) (err error) {
		id, appended, err = l.createGrantTx(ctx, tx, tenant, s)
		return err
	})
	if err != nil && appended {
		return "", l.abandon(ctx, tenant, id, err)
	}
	return id, mapLifecycleErr(err)
}

// CreateGrantTx is CreateGrant inside the caller's transaction, which must be
// scoped to tenant (Scoper.InTenant). Same rule as OpTx: every check before,
// nothing fallible after. If the caller's transaction then does not commit,
// call AbandonGrant with the returned id.
func (l Lifecycle) CreateGrantTx(ctx context.Context, tx pgx.Tx, tenant string, s GrantSpec) (string, error) {
	id, appended, err := l.createGrantTx(ctx, tx, tenant, s)
	if err != nil && appended {
		return "", l.abandon(ctx, tenant, id, err)
	}
	return id, mapLifecycleErr(err)
}

func (l Lifecycle) createGrantTx(ctx context.Context, tx pgx.Tx, tenant string, s GrantSpec) (id string, appended bool, err error) {
	var exp *time.Time
	if !s.ExpiresAt.IsZero() {
		exp = &s.ExpiresAt
	}
	var digest string
	if err = tx.QueryRow(ctx, `SELECT grant_id::text, digest FROM bb.stage_grant($1, $2, $3, $4, $5, $6)`,
		nullable(s.Asset), nullable(s.Room), s.Membership, s.Actions, exp, nullable(s.Policy)).Scan(&id, &digest); err != nil {
		return "", false, err
	}
	// The decision recomputes the digest in Go: refuse, before the ledger, a
	// creation the decision would never recognise (SQL and Go disagree).
	g, err := scanGrant(tx.QueryRow(ctx, grantCols+` WHERE g.id = $1`, id))
	if err != nil {
		return "", false, err
	}
	if grantDigest(tenant, g) != digest {
		return "", false, errors.New("db: SQL and Go grant digests disagree; creation refused")
	}
	_, appended, err = l.opTx(ctx, tx, tenant, ledger.GrantCreate, id, digest)
	return id, appended, err
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// AbandonGrant records in the ledger that grant must never become effective: a
// grant.revoke appended directly, without the database step (the row may not
// exist). Use it after CreateGrantTx when the caller's transaction did not
// commit. Reconciliation revokes the row if it exists, else reports a conflict.
func (l Lifecycle) AbandonGrant(ctx context.Context, tenant, grant string) error {
	_, err := l.Ledger.Append(ctx, tenant, ledger.GrantRevoke, grant, "")
	return err
}

func (l Lifecycle) abandon(ctx context.Context, tenant, id string, cause error) error {
	if err := l.AbandonGrant(context.WithoutCancel(ctx), tenant, id); err != nil {
		return fmt.Errorf("%w: %v; abandoning grant %s FAILED (%v): its create entry stays in the ledger", ErrOutcomeUnknown, cause, id, err)
	}
	return fmt.Errorf("%w: %v; grant %s abandoned (revocation recorded in the ledger)", ErrOutcomeUnknown, cause, id)
}

// AdoptGrant ledgers (grant.adopt) a LEGACY row: one listed in
// bb.grant_legacy_ids, which migration 0006 filled once with the rows that
// existed then. The database refuses any other row, a closed adoption window
// (CloseAdoption), and a legacy row whose tenant, membership or asset is not
// active or whose expiry passed. Owner-side SQL must create grants with
// bb.stage_grant + CreateGrantTx in one transaction instead. It trusts the
// legacy row as it is now: run it at upgrade, then CloseAdoption.
//
// Idempotent across an ambiguous failure: if the ledger already holds an
// adoption of this row with the same digest (an earlier attempt whose commit
// was lost), that entry is applied instead of appending a second one.
func (l Lifecycle) AdoptGrant(ctx context.Context, tenant, grant string) (string, error) {
	return l.adopt(ctx, tenant, ledger.GrantAdopt, grant, func(tx pgx.Tx) (string, error) {
		g, err := scanGrant(tx.QueryRow(ctx, grantCols+` WHERE g.id = $1`, grant))
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrNotFound
		}
		return grantDigest(tenant, g), err
	})
}

// adopt ledgers a legacy row with an adoption kind (grant.adopt,
// membership.adopt). digest reads the row's material in the transaction.
func (l Lifecycle) adopt(ctx context.Context, tenant, kind, target string, digest func(pgx.Tx) (string, error)) (string, error) {
	var res string
	appended := false
	err := l.Sc.InTenant(ctx, l.Pool, tenant, func(tx pgx.Tx) error {
		d, err := digest(tx)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT bb.apply_entry(NULL, $1, $2, $3, NULL, NULL, 'check')`, kind, target, d).Scan(&res); err != nil {
			return err // locks the row: concurrent adoptions serialize here
		}
		prior, err := l.Ledger.Find(ctx, tenant, kind, target)
		if err != nil {
			return fmt.Errorf("ledger: %w", err)
		}
		var e ledger.Entry
		switch {
		case len(prior) > 1:
			return errors.New("db: several adoption entries for this target; it can never be effective")
		case len(prior) == 1 && prior[0].Detail != d:
			return errors.New("db: the recorded adoption has other material; the row changed")
		case len(prior) == 1:
			e = prior[0] // an earlier attempt's entry: apply it, never append a second one
		default:
			if e, err = l.Ledger.Append(ctx, tenant, kind, target, d); err != nil {
				return fmt.Errorf("ledger append: %w", err)
			}
			appended = true
			if l.afterAppend != nil {
				if err := l.afterAppend(); err != nil {
					return err
				}
			}
		}
		return tx.QueryRow(ctx, `SELECT bb.apply_entry($1, $2, $3, $4, $5, $6, 'live')`, e.Seq, kind, target, d, e.At, e.MAC).Scan(new(string))
	})
	if err != nil && appended {
		return "", fmt.Errorf("%w: %v", ErrOutcomeUnknown, err)
	}
	return res, mapLifecycleErr(err)
}

// CloseAdoption permanently ends grant.adopt for tenant (owner pool only). It
// is a ledger entry: adoptions recorded after it never authorize, whatever the
// main database says.
func (l Lifecycle) CloseAdoption(ctx context.Context, tenant string) (string, error) {
	return l.Op(ctx, tenant, ledger.AdoptionClose, tenant, "")
}

// DATA-06 (review DATA-05 F2(a)): the binding of a membership to a person is
// ledgered. bb_app cannot INSERT into bb.memberships; bb.stage_membership
// writes a PENDING row and bb.apply_entry('membership.create') makes it
// effective. The entry's detail is membershipDigest(tenant, id, issuer,
// subject, role), and AccessAllowed/AccessAllowedAs require exactly one such
// entry matching the identity used for the decision. A membership re-pointed
// or a subject edited in the main database, before or after a grant is
// created, therefore never serves another person.

// MembershipSpec is the material of a new membership.
type MembershipSpec struct {
	Issuer, Subject string // the person, as the IdP names them; bound in the ledger entry
	Role            string // owner, admin, member, auditor or guest; immutable afterwards
	DisplayName     string // optional; not bound
}

// CreateMembership creates a membership in its own tenant transaction and
// returns its id. On ErrOutcomeUnknown the id is abandoned (a
// membership.status removed entry is appended): create a new one.
func (l Lifecycle) CreateMembership(ctx context.Context, tenant string, s MembershipSpec) (string, error) {
	var id string
	appended := false
	var xid string
	err := l.Sc.InTenant(ctx, l.Pool, tenant, func(tx pgx.Tx) (err error) {
		if err = tx.QueryRow(ctx, `SELECT pg_catalog.pg_current_xact_id()::text`).Scan(&xid); err != nil {
			return err
		}
		id, appended, err = l.createMembershipTx(ctx, tx, tenant, s)
		return err
	})
	if err != nil && appended {
		if serr := l.SettleLost(ctx, tenant, xid, []string{id}, nil, err); serr != nil {
			return "", serr
		}
		return id, nil // the transaction committed: only the reply was lost
	}
	return id, mapLifecycleErr(err)
}

// settleWait bounds how long SettleLost waits for a transaction that the
// database still reports in progress (a backend finishing a commit after its
// client connection dropped).
var settleWait = 15 * time.Second

// TxStatus returns the database's definitive status of transaction xid
// (pg_current_xact_id() text): "committed" or "aborted". It waits up to
// settleWait while the transaction is "in progress"; after that, or if the
// status is no longer known (xid too old), it returns an error.
func (l Lifecycle) TxStatus(ctx context.Context, xid string) (string, error) {
	deadline := time.Now().Add(settleWait)
	for {
		var st *string
		if err := l.Pool.QueryRow(ctx, `SELECT pg_catalog.pg_xact_status($1::pg_catalog.xid8)`, xid).Scan(&st); err != nil {
			return "", err
		}
		switch {
		case st == nil:
			return "", fmt.Errorf("db: status of transaction %s is no longer known", xid)
		case *st == "committed" || *st == "aborted":
			return *st, nil
		case time.Now().After(deadline):
			return "", fmt.Errorf("db: transaction %s still %s after %s", xid, *st, settleWait)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// SettleLost resolves a transaction (xid, captured inside it) that appended
// creation entries for memberships and/or grants and then failed, possibly
// with its COMMIT reply lost (review R1/R2 finding 3). Abandoning a creation
// that DID commit would lock its person out for good: removal is permanent,
// and the row keeps the tenant's UNIQUE (tenant, subject) slot. So the
// database is asked first (pg_xact_status, definitive):
//   - committed: everything stands, returns nil (the caller reports success);
//   - aborted: no row exists; every id is abandoned in the ledger, returns
//     ErrOutcomeUnknown ("abandoned");
//   - unknown (still in progress after settleWait, too old, DB unreachable):
//     nothing is abandoned, returns ErrOutcomeUnknown; orphan entries bind
//     only the requested material.
func (l Lifecycle) SettleLost(ctx context.Context, tenant, xid string, memberships, grants []string, cause error) error {
	ctx = context.WithoutCancel(ctx)
	st, err := "", errors.New("transaction id not captured")
	if xid != "" {
		st, err = l.TxStatus(ctx, xid)
	}
	switch {
	case err != nil:
		return fmt.Errorf("%w: %v; outcome of transaction %s could not be established (%v): memberships %v and grants %v NOT abandoned; re-read before retrying",
			ErrOutcomeUnknown, cause, xid, err, memberships, grants)
	case st == "committed":
		return nil
	}
	var failed []string
	for _, m := range memberships {
		if err := l.AbandonMembership(ctx, tenant, m); err != nil {
			failed = append(failed, m)
		}
	}
	for _, g := range grants {
		if err := l.AbandonGrant(ctx, tenant, g); err != nil {
			failed = append(failed, g)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("%w: %v; transaction aborted; abandoning %v FAILED: their create entries stay in the ledger", ErrOutcomeUnknown, cause, failed)
	}
	return fmt.Errorf("%w: %v; transaction aborted; memberships %v and grants %v abandoned (recorded in the ledger)", ErrOutcomeUnknown, cause, memberships, grants)
}

// CreateMembershipTx is CreateMembership inside the caller's transaction,
// which must be scoped to tenant. Same rule as OpTx: every check before,
// nothing fallible after. If the caller's transaction then does not commit,
// call AbandonMembership with the returned id.
func (l Lifecycle) CreateMembershipTx(ctx context.Context, tx pgx.Tx, tenant string, s MembershipSpec) (string, error) {
	id, appended, err := l.createMembershipTx(ctx, tx, tenant, s)
	if err != nil && appended {
		return "", l.abandonMembership(ctx, tenant, id, err)
	}
	return id, mapLifecycleErr(err)
}

func (l Lifecycle) createMembershipTx(ctx context.Context, tx pgx.Tx, tenant string, s MembershipSpec) (id string, appended bool, err error) {
	var digest string
	if err = tx.QueryRow(ctx, `SELECT membership_id::text, digest FROM bb.stage_membership($1, $2, $3, $4)`,
		s.Issuer, s.Subject, s.Role, nullable(s.DisplayName)).Scan(&id, &digest); err != nil {
		return "", false, err
	}
	appended, err = l.ledgerMembershipTx(ctx, tx, tenant, id, s.Issuer, s.Subject, digest)
	return id, appended, err
}

// LedgerStagedMembershipTx ledgers a membership that owner-side SQL inserted
// in THIS transaction (pool.redeem_invitation), for the identity the caller
// authenticated (issuer, subject). role, when not empty, must be the staged
// row's role (refused before the ledger otherwise). For a membership that is
// already effective, created is false and the ledger must bind it to the
// same person (VerifyActorTx), else it is refused. A pending row staged in
// another transaction (a pre-0009 row not adopted yet) is ErrWrongState. If
// the caller's transaction then does not commit, call AbandonMembership.
func (l Lifecycle) LedgerStagedMembershipTx(ctx context.Context, tx pgx.Tx, tenant, membership, issuer, subject, role string) (created bool, err error) {
	var pending, here bool
	var have string
	if err := tx.QueryRow(ctx, `SELECT created_seq IS NULL, staged_xact IS NOT DISTINCT FROM pg_catalog.pg_current_xact_id(), role
		FROM bb.memberships WHERE id = $1`, membership).Scan(&pending, &here, &have); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, ErrNotFound
		}
		return false, err
	}
	switch {
	case !pending:
		return false, l.VerifyActorTx(ctx, tx, tenant, issuer, subject, membership)
	case !here:
		return false, fmt.Errorf("%w: membership predates migration 0009 and is not adopted yet (AdoptMembership)", ErrWrongState)
	case role != "" && have != role:
		return false, fmt.Errorf("%w: staged membership has role %q, want %q", ErrWrongState, have, role)
	}
	appended, err := l.ledgerMembershipTx(ctx, tx, tenant, membership, issuer, subject, "")
	if err != nil && appended {
		return false, l.abandonMembership(ctx, tenant, membership, err)
	}
	return err == nil, mapLifecycleErr(err)
}

// VerifyActor checks, online against the revocation ledger, that membership
// is backed by exactly one membership.create/adopt bound to (issuer, subject)
// and its current role, and is not removed, suspended or offboarded. Every
// API action taken AS a membership must pass it: the main database alone
// (a DBA) can forge, leave pending or escalate a membership row.
func (l Lifecycle) VerifyActor(ctx context.Context, tenant, issuer, subject, membership string) error {
	return l.Sc.InTenant(ctx, l.Pool, tenant, func(tx pgx.Tx) error {
		return l.VerifyActorTx(ctx, tx, tenant, issuer, subject, membership)
	})
}

// VerifyActorTx is VerifyActor inside a transaction scoped to tenant (the
// role is read in that transaction). ErrActorNotLedgered denies; a ledger
// that cannot answer authentically is ErrAuthzPending.
func (l Lifecycle) VerifyActorTx(ctx context.Context, tx pgx.Tx, tenant, issuer, subject, membership string) error {
	if !uuidRe.MatchString(tenant) || !uuidRe.MatchString(membership) {
		return errors.New("db: ids must be canonical lowercase UUIDs")
	}
	var role string
	var created bool
	err := tx.QueryRow(ctx, `SELECT role, created_seq IS NOT NULL FROM bb.memberships WHERE id = $1`, membership).Scan(&role, &created)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !created) {
		return ErrActorNotLedgered
	}
	if err != nil {
		return err
	}
	// Same anchor discipline as accessAllowed: snapshot BEFORE the ledger head
	// is read, verify after, so a joint rollback of the main DB and the ledger
	// to before the newest checkpoint fails closed here too.
	var snap checkpoint.Snapshot
	if !l.DisableAnchor {
		if l.Anchor == nil {
			return fmt.Errorf("%w: %w: %w", ErrAuthzPending, ErrAnchor, errNoAnchor)
		}
		if snap, err = l.Anchor.Snapshot(ctx); err != nil {
			return fmt.Errorf("%w: %w: %w", ErrAuthzPending, ErrAnchor, err)
		}
	}
	targets := []string{tenant, membership}
	head, facts, err := l.Ledger.TargetState(ctx, targets)
	if err != nil {
		return fmt.Errorf("%w: revocation authority: %v", ErrAuthzPending, err)
	}
	if !l.DisableAnchor {
		if err := snap.Verify(head, targets, facts); err != nil {
			return fmt.Errorf("%w: %w: %w", ErrAuthzPending, ErrAnchor, err)
		}
	}
	if !memberPermits(facts, tenant, membership, membershipDigest(tenant, membership, issuer, subject, role)) {
		return ErrActorNotLedgered
	}
	return nil
}

// memberCols reads a membership's role and its person (bb.grantee).
const memberCols = `SELECT m.role, i.issuer, i.subject FROM bb.memberships m CROSS JOIN LATERAL bb.grantee(m.id) i WHERE m.id = $1`

// ledgerMembershipTx appends membership.create for a row staged in this
// transaction, after checking in Go that the row names the intended person
// and, when given, that the SQL digest equals the Go one.
func (l Lifecycle) ledgerMembershipTx(ctx context.Context, tx pgx.Tx, tenant, id, issuer, subject, staged string) (appended bool, err error) {
	var role, gi, gs string
	if err := tx.QueryRow(ctx, memberCols, id).Scan(&role, &gi, &gs); err != nil {
		return false, err
	}
	if gi != issuer || gs != subject {
		return false, errors.New("db: the staged membership does not name the requested person; creation refused")
	}
	d := membershipDigest(tenant, id, issuer, subject, role)
	if staged != "" && staged != d {
		return false, errors.New("db: SQL and Go membership digests disagree; creation refused")
	}
	_, appended, err = l.opTx(ctx, tx, tenant, ledger.MembershipCreate, id, d)
	return appended, err
}

// AbandonMembership records in the ledger that membership must never be
// effective: a membership.status removed appended directly (the row may not
// exist). Removal is permanent in the decision.
func (l Lifecycle) AbandonMembership(ctx context.Context, tenant, membership string) error {
	_, err := l.Ledger.Append(ctx, tenant, ledger.MembershipState, membership, "removed")
	return err
}

func (l Lifecycle) abandonMembership(ctx context.Context, tenant, id string, cause error) error {
	if err := l.AbandonMembership(context.WithoutCancel(ctx), tenant, id); err != nil {
		return fmt.Errorf("%w: %v; abandoning membership %s FAILED (%v): its create entry stays in the ledger", ErrOutcomeUnknown, cause, id, err)
	}
	return fmt.Errorf("%w: %v; membership %s abandoned (removal recorded in the ledger)", ErrOutcomeUnknown, cause, id)
}

// AdoptMembership ledgers (membership.adopt) a LEGACY membership: one listed
// in bb.membership_legacy_ids, which migration 0009 filled once. It binds the
// person the main database names NOW: run it at upgrade over a reviewed list,
// then CloseMembershipAdoption. Idempotent like AdoptGrant.
func (l Lifecycle) AdoptMembership(ctx context.Context, tenant, membership string) (string, error) {
	return l.adopt(ctx, tenant, ledger.MembershipAdopt, membership, func(tx pgx.Tx) (string, error) {
		var role, iss, sub string
		err := tx.QueryRow(ctx, memberCols, membership).Scan(&role, &iss, &sub)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrNotFound
		}
		return membershipDigest(tenant, membership, iss, sub, role), err
	})
}

// CloseMembershipAdoption permanently ends membership.adopt for tenant (owner
// pool only). Adoptions recorded after it never authorize.
func (l Lifecycle) CloseMembershipAdoption(ctx context.Context, tenant string) (string, error) {
	return l.Op(ctx, tenant, ledger.MembershipAdoptionClose, tenant, "")
}

// membershipDigest is the detail of a membership.create/adopt entry. Must
// equal bb.membership_digest (SQL). Every free-text field is length-framed.
func membershipDigest(tenant, id, issuer, subject, role string) string {
	framed := func(s string) string { return strconv.Itoa(len(s)) + ":" + s }
	h := sha256.Sum256([]byte(strings.Join([]string{"membership.v1", tenant, id, framed(issuer), framed(subject), framed(role)}, "|")))
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(h[:20]))
}

type grantRow struct {
	ID, Asset, Room, Membership, Policy string
	Issuer, Subject                     string // the grantee's resolved identity
	Actions                             []string
	Expires                             *time.Time // initial expiry (expires_at_initial)
}

// grantCols reads a grant and its grantee's identity (rows without a visible
// membership drop out).
const grantCols = `SELECT g.id::text, coalesce(g.asset_id::text, ''), coalesce(g.room_id::text, ''), g.membership_id::text,
	g.actions, g.expires_at_initial, coalesce(g.policy_id::text, ''), i.issuer, i.subject
	FROM bb.grants g CROSS JOIN LATERAL bb.grantee(g.membership_id) i`

func scanGrant(r pgx.Row) (g grantRow, err error) {
	err = r.Scan(&g.ID, &g.Asset, &g.Room, &g.Membership, &g.Actions, &g.Expires, &g.Policy, &g.Issuer, &g.Subject)
	return
}

// grantDigest is the detail of a grant.create entry: SHA-256 over the canonical
// material, truncated to 160 bits, base32 lower case without padding (32 chars,
// within the ledger's detail alphabet). Must equal bb.grant_digest (SQL).
func grantDigest(tenant string, g grantRow) string {
	acts := slices.Clone(g.Actions)
	slices.Sort(acts)
	acts = slices.Compact(acts)
	exp := ""
	if g.Expires != nil {
		exp = strconv.FormatInt(g.Expires.UnixMicro(), 10)
	}
	framed := func(s string) string { return strconv.Itoa(len(s)) + ":" + s } // issuer/subject are free text
	h := sha256.Sum256([]byte(strings.Join([]string{"grant.v2", tenant, g.ID, g.Asset, g.Room, g.Membership,
		framed(g.Issuer), framed(g.Subject), strings.Join(acts, ","), exp, g.Policy}, "|")))
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(h[:20]))
}

// AccessAllowed is the decision (POLICY-02 extends it), with the grantee
// identity as the main database reports it. It allows only if BOTH hold:
//  1. the main database allows (bb.access_allowed: reconciled, same database,
//     fresh; active tenant, asset, membership, created unrevoked unexpired grant), and
//  2. the revocation ledger — queried online, nonce-bound and MACed — records
//     the creation of a candidate grant with exactly its current material, and
//     no revocation of that tenant, asset, membership or grant (DATA-05).
//
// (2) is what makes a rolled-back or edited main database harmless: a restore
// or a DBA can resurrect or forge rows, but not the ledger's entries. Expiry is
// judged by the later of the database and host clocks. Ledger unreachable or answer not authentic
// → ErrAuthzPending (deny). A rollback of the main database AND the ledger
// together is caught only with the Anchor, and only back to before its newest
// checkpoint (docs/security/rollback-resistance.md).
//
// NOT FOR KEY RELEASE: AccessAllowed binds the grantee identity the main
// database reports for the membership. A key-release path that holds the
// verified token must call AccessAllowedAs.
func (l Lifecycle) AccessAllowed(ctx context.Context, tenant, asset, membership, action string) (bool, error) {
	return l.accessAllowed(ctx, tenant, asset, membership, action, nil)
}

// AccessAllowedAs is AccessAllowed for a caller that holds the AUTHENTICATED
// identity (issuer, subject from a verified token): the grant digest is
// computed with that identity instead of the one the database reports for the
// membership, so a membership re-pointed or a subject edited in the database
// never serves another person.
func (l Lifecycle) AccessAllowedAs(ctx context.Context, tenant, issuer, subject, asset, membership, action string) (bool, error) {
	return l.accessAllowed(ctx, tenant, asset, membership, action, &[2]string{issuer, subject})
}

func (l Lifecycle) accessAllowed(ctx context.Context, tenant, asset, membership, action string, as *[2]string) (bool, error) {
	// Facts are matched by string: only the canonical lowercase form is accepted
	// (PostgreSQL would also accept upper-case, braced or hyphen-less ids, which
	// would silently never match the ledger's canonical ids).
	for _, id := range []string{tenant, asset, membership} {
		if !uuidRe.MatchString(id) {
			return false, errors.New("db: ids must be canonical lowercase UUIDs")
		}
	}
	var r accessRows
	err := l.Sc.InTenant(ctx, l.Pool, tenant, func(tx pgx.Tx) error {
		var err error
		r, err = accessRowsTx(ctx, tx, asset, membership, action, as, tenant)
		return err
	})
	return l.accessVerdict(ctx, tenant, asset, membership, action, r, err)
}

// AccessAllowedAsTx is AccessAllowedAs with the database part read inside the
// caller's transaction (scoped to tenant): no second pool connection. The
// ledger and anchor checks are the same.
func (l Lifecycle) AccessAllowedAsTx(ctx context.Context, tx pgx.Tx, tenant, issuer, subject, asset, membership, action string) (bool, error) {
	for _, id := range []string{tenant, asset, membership} {
		if !uuidRe.MatchString(id) {
			return false, errors.New("db: ids must be canonical lowercase UUIDs")
		}
	}
	// accessRowsTx pins search_path = pg_catalog, pg_temp for the rest of the
	// caller's transaction (local set_config); pool SQL is schema-qualified.
	r, err := accessRowsTx(ctx, tx, asset, membership, action, &[2]string{issuer, subject}, tenant)
	return l.accessVerdict(ctx, tenant, asset, membership, action, r, err)
}

type accessRows struct {
	dbOK         bool
	cands        []grantCandidate
	dbNow        time.Time
	memberDigest string
}

func accessRowsTx(ctx context.Context, tx pgx.Tx, asset, membership, action string, as *[2]string, tenant string) (accessRows, error) {
	var dbOK bool
	var cands []grantCandidate
	var dbNow time.Time
	var memberDigest string
	err := func() error {
		// Every name below is schema-qualified, and the search path is pinned
		// anyway: a role-level search_path cannot shadow now() or operators.
		if _, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true)`); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT bb.access_allowed($1, $2, $3), pg_catalog.now()`, asset, membership, action).Scan(&dbOK, &dbNow); err != nil || !dbOK {
			return err
		}
		// DATA-06: the membership's create entry must bind the person decided for.
		var role, iss, sub string
		if err := tx.QueryRow(ctx, memberCols, membership).Scan(&role, &iss, &sub); err != nil {
			return err
		}
		if as != nil {
			iss, sub = as[0], as[1]
		}
		memberDigest = membershipDigest(tenant, membership, iss, sub, role)
		rows, err := tx.Query(ctx, grantCols+` WHERE g.asset_id = $1 AND g.membership_id = $2 AND g.created_seq IS NOT NULL
			AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > pg_catalog.now()) AND $3 = ANY (g.actions)`, asset, membership, action)
		if err != nil {
			return err
		}
		gs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (grantRow, error) { return scanGrant(r) })
		for _, g := range gs {
			// The digest covers what the row says; check the row says what is being decided.
			if g.Asset != asset || g.Membership != membership || !slices.Contains(g.Actions, action) {
				continue
			}
			if as != nil {
				g.Issuer, g.Subject = as[0], as[1]
			}
			c := grantCandidate{ID: g.ID, Digest: grantDigest(tenant, g)}
			if g.Expires != nil {
				c.Expiry = g.Expires.UnixMicro()
			}
			cands = append(cands, c)
		}
		return err
	}()
	return accessRows{dbOK, cands, dbNow, memberDigest}, err
}

func (l Lifecycle) accessVerdict(ctx context.Context, tenant, asset, membership, action string, r accessRows, err error) (bool, error) {
	dbOK, cands, dbNow, memberDigest := r.dbOK, r.cands, r.dbNow, r.memberDigest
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
	targets := []string{tenant, asset, membership}
	for _, c := range cands {
		targets = append(targets, c.ID)
	}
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
	// Expired by EITHER clock denies: the later of the host and DB clocks. A
	// DBA cannot keep a grant alive by setting the DB clock back, nor a skewed
	// host by being behind. Cost: a host clock running ahead denies early.
	now := dbNow
	if h := hostClock(); h.After(now) {
		now = h
	}
	return ledgerPermits(facts, tenant, asset, membership, memberDigest, cands, now), nil
}

// grantCandidate is a grant row the main database offers for a decision.
type grantCandidate struct {
	ID, Digest string // Digest: grantDigest of the row as read now
	Expiry     int64  // initial expiry from the row (covered by Digest), unix µs; 0 = none
}

// ledgerPermits evaluates the ledger's facts (in seq order) for one decision.
// memberDigest is membershipDigest of the membership for the person decided
// for. Anything unexpected denies.
func ledgerPermits(facts []ledger.Fact, tenant, asset, membership, memberDigest string, grants []grantCandidate, now time.Time) bool {
	// The membership: exactly one creation bound to this person, not removed,
	// suspended or offboarded (DATA-06).
	if !memberPermits(facts, tenant, membership, memberDigest) {
		return false
	}
	revoked := map[string]bool{}
	expiry := map[string]int64{}
	created := map[string][]string{} // grant → details (digests) of its create/adopt entries
	lateAdopt := map[string]bool{}   // adopted after the tenant closed adoption
	adoptionClosed := false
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
		case ledger.MembershipCreate, ledger.MembershipAdopt, ledger.MembershipAdoptionClose:
			// judged by memberPermits
		case ledger.GrantCreate:
			created[f.TargetID] = append(created[f.TargetID], f.Detail)
		case ledger.GrantAdopt:
			created[f.TargetID] = append(created[f.TargetID], f.Detail)
			lateAdopt[f.TargetID] = lateAdopt[f.TargetID] || adoptionClosed
		case ledger.AdoptionClose:
			adoptionClosed = adoptionClosed || f.TargetID == tenant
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
		// Exactly one create entry, for exactly this material: a row inserted or
		// edited outside the ledger, or a duplicated creation, never authorizes.
		if c := created[g.ID]; len(c) != 1 || c[0] != g.Digest || revoked[g.ID] || lateAdopt[g.ID] {
			continue
		}
		e, ok := expiry[g.ID]
		if g.Expiry != 0 && (!ok || g.Expiry < e) {
			e, ok = g.Expiry, true
		}
		if !ok || e > now.UnixMicro() {
			return true
		}
	}
	return false
}

// memberPermits evaluates the ledger's facts (seq order) for one membership.
// Its known-kind list (like ledgerPermits') is an allowlist: a NEW ledger kind
// that can target a tenant or membership denies every decision and every API
// action until it is added here (fail closed; integration-registry.md §5).
// Rules:
// exactly one membership.create/adopt with memberDigest (not adopted after
// the tenant closed membership adoption), never removed, currently active (if
// any status was recorded), tenant not offboarded. Unknown kinds and foreign
// tenants deny.
func memberPermits(facts []ledger.Fact, tenant, membership, memberDigest string) bool {
	var created []string
	late, closed, removed, offboarded := false, false, false, false
	status := ""
	for _, f := range facts {
		if f.TenantID != tenant {
			return false
		}
		switch f.Kind {
		case ledger.TenantOffboard:
			offboarded = true
		case ledger.MembershipState:
			if f.TargetID == membership {
				status = f.Detail
				removed = removed || f.Detail == "removed" // permanent, whatever follows
			}
		case ledger.MembershipCreate, ledger.MembershipAdopt:
			if f.TargetID == membership {
				created = append(created, f.Detail)
				late = late || (f.Kind == ledger.MembershipAdopt && closed)
			}
		case ledger.MembershipAdoptionClose:
			closed = closed || f.TargetID == tenant
		case ledger.AssetTombstone, ledger.AssetRestore, ledger.AssetPurge, ledger.ObjectDeleted, ledger.AssetHold, ledger.AssetRetention,
			ledger.GrantCreate, ledger.GrantAdopt, ledger.GrantRevoke, ledger.GrantExpiry, ledger.DeviceState, ledger.AdoptionClose:
			// not about the membership
		default:
			return false
		}
	}
	return !offboarded && !removed && (status == "" || status == "active") && len(created) == 1 && created[0] == memberDigest && !late
}
