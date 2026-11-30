package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/anchorwire"
	"github.com/EyalWorkNow/blackbox/services/control/internal/checkpoint"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ROLLBACK anchor wiring of `control reconcile` (ADR-0010). Mandatory: start-up
// is refused when it is misconfigured; BLACKBOX_ROLLBACK_ANCHOR=disabled-dev-only
// is accepted only with BLACKBOX_ENV=dev|test.

const disabledWarning = "ROLLBACK ANCHOR DISABLED (BLACKBOX_ROLLBACK_ANCHOR=disabled-dev-only, dev/test only): a joint DB+ledger rollback is NOT detected"

// readerAnchor builds the decision-side anchor of `control` (Data Pool API):
// no writer, chain verified by hash links (the API holds no ledger MAC key).
func readerAnchor(ctx context.Context, lookup func(string) (string, bool), log *slog.Logger, src checkpoint.ChainSource) (*checkpoint.Anchor, bool, error) {
	c, err := anchorwire.Load(lookup, "BLACKBOX_", anchorwire.Reader)
	if err != nil {
		return nil, false, fmt.Errorf("rollback anchor: %w", err)
	}
	if c.Disabled {
		log.Error(disabledWarning, "env", c.Env)
		fmt.Fprintln(os.Stderr, "WARNING: "+disabledWarning)
		return nil, true, nil
	}
	wctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := c.WaitWORM(wctx); err != nil {
		return nil, false, fmt.Errorf("rollback anchor: %w", err)
	}
	an := c.Anchor(src)
	go func() {
		if err := an.Sync(context.Background()); err != nil {
			log.Error("rollback anchor not ready: anchored decisions deny until a checkpoint verifies", "err", err)
		}
	}()
	log.Info("rollback anchor enabled (reader)", "env", c.Env, "bucket", c.Bucket, "prefix", c.Prefix)
	return an, false, nil
}

func writerAnchor(ctx context.Context, lookup func(string) (string, bool), log *slog.Logger, st ledger.Store) (*checkpoint.Anchor, bool, error) {
	c, err := anchorwire.Load(lookup, "BLACKBOX_", anchorwire.Writer)
	if err != nil {
		return nil, false, fmt.Errorf("rollback anchor: %w", err)
	}
	if c.Disabled {
		log.Error(disabledWarning, "env", c.Env)
		fmt.Fprintln(os.Stderr, "WARNING: "+disabledWarning)
		return nil, true, nil
	}
	wctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := c.WaitWORM(wctx); err != nil {
		return nil, false, fmt.Errorf("rollback anchor: %w", err)
	}
	w, err := c.Writer(st)
	if err != nil {
		return nil, false, err
	}
	w.OnWrite = func(cp checkpoint.Checkpoint) {
		log.Info("checkpoint written", "counter", cp.Counter, "seq", cp.Seq, "head", hex.EncodeToString(cp.Hash))
	}
	go c.RunWriter(ctx, w, st.Pool, func(err error) { log.Error("checkpoint write failed", "err", err) })
	an := c.Anchor(st)
	go func() {
		if err := an.Sync(ctx); err != nil {
			log.Error("rollback anchor not ready: reconciliation fails closed until a checkpoint verifies", "err", err)
		}
	}()
	log.Info("rollback anchor enabled with checkpoint writer", "env", c.Env, "bucket", c.Bucket, "prefix", c.Prefix, "signer", c.Signer)
	return an, false, nil
}

// anchorBootstrap: `control anchor-bootstrap` writes the FIRST checkpoint
// (one-time human action, BLACKBOX_ANCHOR_BOOTSTRAP_HEAD = inspected head hash
// or "empty"). BLACKBOX_ANCHOR_DEV_CREATE_BUCKET=1 creates the bucket (dev/test only).
func anchorBootstrap(ctx context.Context, lookup func(string) (string, bool), log *slog.Logger) error {
	get := envGetter(lookup)
	ldsn, err1 := get("BLACKBOX_LEDGER_READER_DSN")
	lkf, err2 := get("BLACKBOX_LEDGER_KEY_FILE")
	head, err3 := get("BLACKBOX_ANCHOR_BOOTSTRAP_HEAD")
	if err := errors.Join(err1, err2, err3); err != nil {
		return err
	}
	lkey, err := readKey(lkf)
	if err != nil {
		return err
	}
	c, err := anchorwire.Load(lookup, "BLACKBOX_", anchorwire.Writer)
	if err != nil {
		return fmt.Errorf("rollback anchor: %w", err)
	}
	if c.Disabled {
		return errors.New("anchor-bootstrap: the anchor is disabled")
	}
	if v, _ := lookup("BLACKBOX_ANCHOR_DEV_CREATE_BUCKET"); v == "1" {
		if err := c.CreateDevBucket(ctx); err != nil {
			return err
		}
	}
	if err := c.CheckWORM(ctx); err != nil {
		return err
	}
	lp, err := pgxpool.New(ctx, ldsn)
	if err != nil {
		return err
	}
	defer lp.Close()
	cp, err := c.Bootstrap(ctx, ledger.Store{Pool: lp, Key: lkey}, head)
	if err != nil {
		return err
	}
	log.Info("first checkpoint written", "counter", cp.Counter, "seq", cp.Seq, "head", hex.EncodeToString(cp.Hash), "prefix", c.Prefix)
	return nil
}
