package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// DATA-03. All functions here run inside a tenant-scoped transaction from
// Scoper.InTenant, so the state change and its outbox event commit or roll
// back together. Policy edits and publication are database functions
// (migrations/0002); bb_app has no other way to perform them.

var (
	// ErrConflict: the row changed since the caller read it, or the action was
	// already done. Reload and decide again.
	ErrConflict = errors.New("db: stale version")
	// ErrNotFound: no such row in the current tenant (foreign rows look the same).
	ErrNotFound = errors.New("db: not found")
	// ErrNotPublishable: the version is pending or quarantined.
	ErrNotPublishable = errors.New("db: version not publishable")
	// ErrIdemMismatch: idempotency key reused with a different payload.
	ErrIdemMismatch = errors.New("db: idempotency key reused with different payload")
)

// Enqueue adds an outbox event for the current tenant. A repeated
// (kind, idemKey) with the same payload is a no-op (safe retry); with a
// different payload it is ErrIdemMismatch, never a silent drop.
func Enqueue(ctx context.Context, tx pgx.Tx, kind, idemKey string, payload any) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)
		VALUES ((SELECT bb.current_tenant()), $1, $3::jsonb, $2)
		ON CONFLICT (tenant_id, kind, idem_key) DO NOTHING`, kind, idemKey, b)
	if err != nil || tag.RowsAffected() == 1 {
		return err
	}
	var same bool
	if err := tx.QueryRow(ctx, `SELECT payload = $3::jsonb FROM bb.outbox
		WHERE tenant_id = (SELECT bb.current_tenant()) AND kind = $1 AND idem_key = $2`, kind, idemKey, b).Scan(&same); err != nil {
		return err
	}
	if !same {
		return ErrIdemMismatch
	}
	return nil
}

// UpdatePolicy replaces a policy document if it is still at version expected
// (compare-and-swap) and emits policy.updated. Returns the new version.
func UpdatePolicy(ctx context.Context, tx pgx.Tx, id string, expected int, document []byte) (int, error) {
	var v int
	err := tx.QueryRow(ctx, `SELECT bb.update_policy($1, $2, $3)`, id, expected, document).Scan(&v)
	return v, mapErr(err)
}

// PublishVersion publishes a clean or opaque asset version exactly once, bumps
// the asset version and emits version.published.
func PublishVersion(ctx context.Context, tx pgx.Tx, versionID string) error {
	_, err := tx.Exec(ctx, `SELECT bb.publish_version($1)`, versionID)
	return mapErr(err)
}

func mapErr(err error) error {
	var pe *pgconn.PgError
	if !errors.As(err, &pe) {
		return err
	}
	switch pe.Code {
	case "BB409":
		return fmt.Errorf("%w: %s", ErrConflict, pe.Message)
	case "BB404":
		return ErrNotFound
	case "BB422":
		return fmt.Errorf("%w: %s", ErrNotPublishable, pe.Message)
	}
	return err
}
