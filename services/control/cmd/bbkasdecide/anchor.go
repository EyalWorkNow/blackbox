package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/anchorwire"
	"github.com/EyalWorkNow/blackbox/services/control/internal/checkpoint"
	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ROLLBACK anchor wiring (ADR-0010, docs/ops/rollback-anchor.md). The anchor is
// mandatory: start-up is refused when it is misconfigured, and the
// disabled-dev-only escape hatch is accepted only with BBKD_ENV=dev|test.

const disabledWarning = "ROLLBACK ANCHOR DISABLED (BBKD_ROLLBACK_ANCHOR=disabled-dev-only, dev/test only): a joint DB+ledger rollback is NOT detected"

// decisionLifecycle is the key-release decision path of `serve`: the anchor is
// checked on every decision unless explicitly disabled (dev/test only).
func decisionLifecycle(sk []byte, app *pgxpool.Pool, st ledger.Store, an *checkpoint.Anchor, noAnchor bool) db.Lifecycle {
	return db.Lifecycle{Sc: db.Scoper{Key: sk, TTL: 30 * time.Second}, Pool: app, Ledger: st, Anchor: an, DisableAnchor: noAnchor}
}

// anchoredReconciler is the reconciler of `reconcile`: every replay is checked
// against the anchor unless explicitly disabled (dev/test only).
func anchoredReconciler(owner *pgxpool.Pool, sk []byte, st ledger.Store, ledgerID string, an *checkpoint.Anchor, noAnchor bool) db.Reconciler {
	return db.Reconciler{Owner: owner, Sc: db.Scoper{Key: sk, TTL: 30 * time.Second}, Ledger: st, LedgerID: ledgerID, Anchor: an, DisableAnchor: noAnchor}
}

// AnchorStatus is what readiness needs from the anchor (checkpoint.Anchor implements it).
type AnchorStatus interface {
	Status() checkpoint.AnchorStatus
}

// anchorStatus returns nil when the anchor is disabled (dev/test).
func anchorStatus(an *checkpoint.Anchor) AnchorStatus {
	if an == nil {
		return nil
	}
	return an
}

// Readyz reports only ok | stale | denied | disabled (no hashes or counters):
// 200 when key releases can pass the anchor, 503 otherwise.
func Readyz(a AnchorStatus) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state, code := "disabled", http.StatusOK
		if a != nil {
			switch s := a.Status(); {
			case s.Ready:
				state = "ok"
			case strings.Contains(s.Error, checkpoint.ErrStale.Error()):
				state, code = "stale", http.StatusServiceUnavailable
			default:
				state, code = "denied", http.StatusServiceUnavailable
			}
		}
		writeJSON(w, code, map[string]string{"anchor": state})
	})
}

// startAnchor loads the configuration and refuses a bucket without Object Lock.
func startAnchor(ctx context.Context, log *slog.Logger, role anchorwire.Role) (anchorwire.Config, error) {
	c, err := anchorwire.Load(os.LookupEnv, "BBKD_", role)
	if err != nil {
		return c, fmt.Errorf("rollback anchor: %w", err)
	}
	if c.Disabled {
		log.Error(disabledWarning, "env", c.Env)
		fmt.Fprintln(os.Stderr, "WARNING: "+disabledWarning)
		return c, nil
	}
	wctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := c.WaitWORM(wctx); err != nil {
		return c, fmt.Errorf("rollback anchor: %w", err)
	}
	return c, nil
}

// readerAnchor returns the decision anchor (warming up in the background:
// decisions deny until the first checkpoint verifies).
func readerAnchor(ctx context.Context, log *slog.Logger, src checkpoint.ChainSource) (*checkpoint.Anchor, bool, error) {
	c, err := startAnchor(ctx, log, anchorwire.Reader)
	if err != nil || c.Disabled {
		return nil, c.Disabled, err
	}
	an := c.Anchor(src)
	go warm(ctx, log, an)
	log.Info("rollback anchor enabled", "env", c.Env, "bucket", c.Bucket, "prefix", c.Prefix, "max_age", c.MaxAge.String())
	return an, false, nil
}

func warm(ctx context.Context, log *slog.Logger, an *checkpoint.Anchor) {
	if err := an.Sync(ctx); err != nil {
		log.Error("rollback anchor not ready: decisions deny until a checkpoint verifies", "error", err.Error())
		return
	}
	log.Info("rollback anchor ready")
}

// writerAnchor returns the reconciler's anchor and starts the checkpoint
// writer in this process (interval + ledger-head watch).
func writerAnchor(ctx context.Context, log *slog.Logger, st ledger.Store) (*checkpoint.Anchor, bool, error) {
	c, err := startAnchor(ctx, log, anchorwire.Writer)
	if err != nil || c.Disabled {
		return nil, c.Disabled, err
	}
	w, err := c.Writer(st)
	if err != nil {
		return nil, false, err
	}
	w.OnWrite = func(cp checkpoint.Checkpoint) {
		log.Info("checkpoint written", "counter", cp.Counter, "seq", cp.Seq, "head", hex.EncodeToString(cp.Hash))
	}
	go c.RunWriter(ctx, w, st.Pool, func(err error) { log.Error("checkpoint write failed", "error", err.Error()) })
	an := c.Anchor(st)
	go warm(ctx, log, an)
	log.Info("rollback anchor enabled with checkpoint writer", "env", c.Env, "bucket", c.Bucket, "prefix", c.Prefix, "signer", c.Signer)
	return an, false, nil
}

// anchorBootstrap writes the FIRST checkpoint (one-time human action). The
// operator inspects the ledger and passes its head hash in
// BBKD_ANCHOR_BOOTSTRAP_HEAD ("empty" for an empty ledger). In dev/test only,
// BBKD_ANCHOR_DEV_CREATE_BUCKET=1 also creates the Object Lock bucket.
func anchorBootstrap(ctx context.Context, log *slog.Logger) error {
	e, err := need("BBKD_LEDGER_DSN", "BBKD_LEDGER_KEY")
	if err != nil {
		return err
	}
	lk, err := hexKey("BBKD_LEDGER_KEY", e["BBKD_LEDGER_KEY"])
	if err != nil {
		return err
	}
	c, err := anchorwire.Load(os.LookupEnv, "BBKD_", anchorwire.Writer)
	if err != nil {
		return fmt.Errorf("rollback anchor: %w", err)
	}
	if c.Disabled {
		return fmt.Errorf("anchor-bootstrap: the anchor is disabled")
	}
	if os.Getenv("BBKD_ANCHOR_DEV_CREATE_BUCKET") == "1" {
		if err := c.CreateDevBucket(ctx); err != nil {
			return err
		}
	}
	if err := c.CheckWORM(ctx); err != nil {
		return err
	}
	lp, err := pgxpool.New(ctx, e["BBKD_LEDGER_DSN"])
	if err != nil {
		return err
	}
	defer lp.Close()
	cp, err := c.Bootstrap(ctx, ledger.Store{Pool: lp, Key: lk}, os.Getenv("BBKD_ANCHOR_BOOTSTRAP_HEAD"))
	if err != nil {
		return err
	}
	log.Info("first checkpoint written", "counter", cp.Counter, "seq", cp.Seq, "head", hex.EncodeToString(cp.Hash), "prefix", c.Prefix)
	return nil
}
