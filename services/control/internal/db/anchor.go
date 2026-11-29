package db

import "errors"

// ROLLBACK (ADR-0010): Lifecycle and Reconciler check a *checkpoint.Anchor —
// signed checkpoints in WORM storage, outside the rollback domain of the main
// database and the ledger. Without one, a JOINT rollback of both is not
// detected, so a missing anchor is an error unless DisableAnchor is set
// explicitly (tests, dev tools).

var ErrAnchor = errors.New("db: rollback anchor check failed — failing closed")

var errNoAnchor = errors.New("rollback anchor not configured (set Anchor, or DisableAnchor explicitly)")
