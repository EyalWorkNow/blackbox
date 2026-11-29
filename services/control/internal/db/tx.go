package db

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// DATA-03. All functions here run inside a tenant-scoped transaction from
// Scoper.InTenant, so the state change and its outbox event commit or roll
// back together.

var (
	// ErrConflict: the row changed since the caller read it. Reload and retry.
	ErrConflict = errors.New("db: stale version")
	// ErrNotFound: no such row in the current tenant (foreign rows look the same).
	ErrNotFound = errors.New("db: not found")
)

// Enqueue adds an outbox event for the current tenant. A repeated
// (kind, idemKey) is a no-op, so retried transactions never emit twice.
func Enqueue(ctx context.Context, tx pgx.Tx, kind, idemKey string, payload any) error {
	_, err := tx.Exec(ctx, `INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)
		VALUES ((SELECT bb.current_tenant()), $1, $2, $3)
		ON CONFLICT (tenant_id, kind, idem_key) DO NOTHING`, kind, payload, idemKey)
	return err
}

// UpdatePolicy replaces a policy document if it is still at version expected
// (compare-and-swap) and emits policy.updated. Returns the new version.
func UpdatePolicy(ctx context.Context, tx pgx.Tx, id string, expected int, document []byte) (int, error) {
	var v int
	err := tx.QueryRow(ctx, `UPDATE bb.policies SET document = $3, version = $2 + 1
		WHERE id = $1 AND version = $2 RETURNING version`, id, expected, document).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, missingOrStale(ctx, tx, "policies", id)
	}
	if err != nil {
		return 0, err
	}
	return v, Enqueue(ctx, tx, "policy.updated", fmt.Sprintf("%s:%d", id, v),
		map[string]any{"policy_id": id, "version": v})
}

// PublishVersion publishes an asset version exactly once, bumps the asset
// version (serializing publications per asset) and emits version.published.
func PublishVersion(ctx context.Context, tx pgx.Tx, versionID string) error {
	var assetID string
	var seq int
	err := tx.QueryRow(ctx, `UPDATE bb.asset_versions SET published_at = now()
		WHERE id = $1 AND published_at IS NULL RETURNING asset_id, seq`, versionID).Scan(&assetID, &seq)
	if errors.Is(err, pgx.ErrNoRows) {
		return missingOrStale(ctx, tx, "asset_versions", versionID)
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE bb.assets SET version = version + 1 WHERE id = $1`, assetID); err != nil {
		return err
	}
	return Enqueue(ctx, tx, "version.published", versionID,
		map[string]any{"asset_id": assetID, "version_id": versionID, "seq": seq})
}

// missingOrStale tells a stale write from a row the tenant cannot see.
// table is always a package constant, never caller input.
func missingOrStale(ctx context.Context, tx pgx.Tx, table, id string) error {
	var ok bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM bb.`+table+` WHERE id = $1)`, id).Scan(&ok); err != nil {
		return err
	}
	if ok {
		return ErrConflict
	}
	return ErrNotFound
}
