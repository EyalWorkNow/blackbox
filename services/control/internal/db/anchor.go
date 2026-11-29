package db

import (
	"context"
	"errors"

	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
)

// RollbackAnchor is the external check against a JOINT rollback of the main
// database and the ledger (ROLLBACK, ADR-0010; implemented by
// checkpoint.Anchor). Check must fail unless the ledger, with authenticated
// head `head`, contains the newest checkpoint stored outside both databases.
//
// A nil anchor is the DATA-04 behaviour: a joint rollback is NOT detected.
// Production wiring must set it on Lifecycle and Reconciler.
type RollbackAnchor interface {
	Check(ctx context.Context, st ledger.Store, head int64) error
}

var ErrAnchor = errors.New("db: rollback anchor check failed — failing closed")
