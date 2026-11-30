package db

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/EyalWorkNow/blackbox/services/control/internal/checkpoint"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Reconciler makes the main database agree with the revocation ledger and
// then (only then) marks authorization ready. Run it at startup before serving
// decisions and at least every max_staleness/2 afterwards. If it cannot run —
// ledger unreachable, wrong ledger, broken chain or MAC — decisions fail
// closed: immediately on integrity failures and on a restored database
// (fingerprint), and after max_staleness when the ledger is merely unreachable.
type Reconciler struct {
	Owner    *pgxpool.Pool // schema owner: bound by RLS, so every entry is applied under its tenant's scope
	Sc       Scoper
	Ledger   ledger.Store       // with Key: every entry's MAC is verified
	LedgerID string             // expected ledger identity, configured out of band
	Anchor   *checkpoint.Anchor // required unless DisableAnchor
	// DisableAnchor reconciles WITHOUT joint DB+ledger rollback detection
	// (DATA-04 behaviour). Tests and dev tools only.
	DisableAnchor bool

	afterHeadRead func() // test hook: runs between reading the ledger and the anchor check
}

var ErrWrongLedger = errors.New("reconcile: not the configured revocation ledger")

type ReconcileReport struct {
	FromSeq, ToSeq int64
	Entries        int
	Applied        int
	// Conflicts are entries that were invalid when replayed in order (e.g. a
	// purge of an asset that is under legal hold at that point) and were skipped.
	Conflicts []string
}

// Run replays everything after the recorded position, in seq order, in ONE
// transaction, through the same bb.apply_entry the live path uses: no reader
// sees a half-applied history and replay obeys exactly the live rules.
func (r Reconciler) Run(ctx context.Context) (rep ReconcileReport, err error) {
	rep, err = r.run(ctx)
	if errors.Is(err, ErrWrongLedger) || errors.Is(err, ledger.ErrGap) || errors.Is(err, ledger.ErrTampered) || errors.Is(err, ErrAnchor) {
		if _, cerr := r.Owner.Exec(ctx, `UPDATE bb.authz_state SET reconciled_at = NULL WHERE id = 1`); cerr != nil {
			err = errors.Join(err, cerr)
		}
	}
	return rep, err
}

func (r Reconciler) run(ctx context.Context) (rep ReconcileReport, err error) {
	if r.LedgerID == "" {
		return rep, errors.New("reconcile: LedgerID not configured")
	}
	id, err := r.Ledger.ID(ctx)
	if err != nil {
		return rep, fmt.Errorf("ledger unavailable: %w", err)
	}
	if id != r.LedgerID {
		return rep, ErrWrongLedger
	}
	// Snapshot first: a checkpoint written while we read the ledger cannot be
	// newer than the head we then see (no false rollback alarm).
	var snap checkpoint.Snapshot
	if !r.DisableAnchor {
		if r.Anchor == nil {
			return rep, fmt.Errorf("%w: %w", ErrAnchor, errNoAnchor)
		}
		if snap, err = r.Anchor.Snapshot(ctx); err != nil {
			return rep, fmt.Errorf("%w: %w", ErrAnchor, err)
		}
	}
	err = pgx.BeginFunc(ctx, r.Owner, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '5s'`); err != nil {
			return err
		}
		var have *string
		var hash []byte
		if err := tx.QueryRow(ctx, `SELECT ledger_id::text, reconciled_seq, reconciled_hash FROM bb.authz_state WHERE id = 1 FOR UPDATE`).
			Scan(&have, &rep.FromSeq, &hash); err != nil {
			return err
		}
		if have != nil && *have != r.LedgerID {
			return ErrWrongLedger
		}
		entries, err := r.Ledger.Since(ctx, rep.FromSeq, hash)
		if err != nil {
			return err
		}
		rep.Entries, rep.ToSeq = len(entries), rep.FromSeq
		pid, xs, err := bindingOf(ctx, tx)
		if err != nil {
			return err
		}
		for _, e := range entries {
			tok, err := r.Sc.tokenFor(e.TenantID, pid, xs)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `SELECT set_config('bb.scope', $1, true)`, tok); err != nil {
				return err
			}
			var res string
			if err := tx.QueryRow(ctx, `SELECT bb.apply_entry($1, $2, $3, $4, $5, $6, 'replay')`,
				e.Seq, e.Kind, e.TargetID, e.Detail, e.At, e.MAC).Scan(&res); err != nil {
				return fmt.Errorf("replay seq %d %s: %w", e.Seq, e.Kind, err)
			}
			switch {
			case strings.HasPrefix(res, "conflict"):
				rep.Conflicts = append(rep.Conflicts, fmt.Sprintf("seq %d %s %s: %s", e.Seq, e.Kind, e.TargetID, res))
			case res == "change":
				rep.Applied++
			}
			rep.ToSeq, hash = e.Seq, e.Hash
		}
		// The replay started from bb.authz_state, which the main DB controls: the
		// ledger's chain 1..checkpoint is re-verified from genesis against the
		// anchor's in-memory hash, not against anything stored in either DB.
		if r.afterHeadRead != nil {
			r.afterHeadRead()
		}
		if !r.DisableAnchor {
			if err := snap.VerifyLedger(ctx, r.Ledger, rep.ToSeq); err != nil {
				return fmt.Errorf("%w: %w", ErrAnchor, err)
			}
		}
		_, err = tx.Exec(ctx, `UPDATE bb.authz_state SET ledger_id = $1, reconciled_seq = $2, reconciled_hash = $3,
			reconciled_at = now(), fingerprint = bb.db_fingerprint() WHERE id = 1`, r.LedgerID, rep.ToSeq, hash)
		return err
	})
	return rep, err
}

func bindingOf(ctx context.Context, tx pgx.Tx) (pid uint32, xs int64, err error) {
	err = tx.QueryRow(ctx, bindingSQL).Scan(&pid, &xs)
	return
}
