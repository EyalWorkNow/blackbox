// Package ledger is the authoritative revocation and lifecycle ledger (DATA-04).
//
// It lives in a SEPARATE database with its own backup lineage and a retention
// longer than any main-database backup, so restoring the main database never
// rolls it back. Entries are append-only, contiguous (seq 1, 2, 3 …) and
// hash-chained; readers verify the chain themselves instead of trusting the
// stored hashes. Writers append BEFORE committing the main-database change,
// so the ledger can be ahead of the database but never behind it.
package ledger

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Kinds. Revocations are monotonic; asset lifecycle and hold entries are
// absolute "set state" records, so replaying a suffix converges to the last one.
const (
	GrantRevoked      = "grant.revoked"
	MembershipRemoved = "membership.removed"
	DeviceRevoked     = "device.revoked"
	AssetTombstoned   = "asset.tombstoned"
	AssetRestored     = "asset.restored"
	AssetPurgeStarted = "asset.purge_started"
	AssetPurged       = "asset.purged"
	AssetHeld         = "asset.held"
	AssetHoldReleased = "asset.hold_released"
	TenantOffboarded  = "tenant.offboarded"
)

var (
	ErrGap      = errors.New("ledger: entry missing (pruned, rolled back, or wrong ledger)")
	ErrTampered = errors.New("ledger: hash chain broken")
)

type Entry struct {
	Seq            int64
	TenantID, Kind string
	TargetID       string
	At             time.Time
	PrevHash, Hash []byte
}

// genesis is the PrevHash of entry 1.
var genesis = make([]byte, 32)

func (e Entry) digest() []byte {
	h := sha256.New()
	h.Write(e.PrevHash)
	fmt.Fprintf(h, "|%d|%s|%s|%s|%d", e.Seq, e.TenantID, e.Kind, e.TargetID, e.At.UnixMicro())
	return h.Sum(nil)
}

const schema = `
CREATE TABLE IF NOT EXISTS ledger_meta (id smallint PRIMARY KEY CHECK (id = 1), ledger_id uuid NOT NULL);
INSERT INTO ledger_meta VALUES (1, gen_random_uuid()) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS entries (
  seq        bigint PRIMARY KEY CHECK (seq > 0),
  tenant_id  uuid NOT NULL,
  kind       text NOT NULL CHECK (kind ~ '^[a-z_]+\.[a-z_]+$'),
  target_id  uuid NOT NULL,
  at         timestamptz NOT NULL,
  prev_hash  bytea NOT NULL CHECK (length(prev_hash) = 32),
  hash       bytea NOT NULL UNIQUE CHECK (length(hash) = 32)
);
CREATE OR REPLACE FUNCTION entries_append_only() RETURNS trigger LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp AS $f$
BEGIN RAISE EXCEPTION 'ledger entries are append-only' USING ERRCODE = '42501'; END $f$;
DROP TRIGGER IF EXISTS append_only ON entries;
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON entries FOR EACH ROW EXECUTE FUNCTION entries_append_only();
DROP TRIGGER IF EXISTS no_truncate ON entries;
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON entries FOR EACH STATEMENT EXECUTE FUNCTION entries_append_only();`

// Init creates the ledger schema (idempotent). Run as the ledger's owner.
// ponytail: no pruning yet; any future pruning must keep entries for longer
// than the longest main-database backup retention, or restores fail closed.
func Init(ctx context.Context, c *pgx.Conn) error {
	_, err := c.Exec(ctx, schema)
	return err
}

// Store is a ledger connection. Writers need INSERT+SELECT; readers SELECT.
type Store struct{ Pool *pgxpool.Pool }

// ID identifies this ledger; a database reconciled against one ledger must
// never be reconciled against another.
func (s Store) ID(ctx context.Context) (id string, err error) {
	err = s.Pool.QueryRow(ctx, `SELECT ledger_id::text FROM ledger_meta WHERE id = 1`).Scan(&id)
	return
}

// Append durably records one entry and returns it. Appends are serialized
// (contiguous seq, linear chain); revocation rates make that acceptable.
func (s Store) Append(ctx context.Context, tenantID, kind, targetID string) (e Entry, err error) {
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `LOCK TABLE entries IN EXCLUSIVE MODE`); err != nil {
			return err
		}
		e = Entry{Seq: 1, PrevHash: genesis, TenantID: tenantID, Kind: kind, TargetID: targetID,
			At: time.Now().UTC().Truncate(time.Microsecond)}
		var last Entry
		err := tx.QueryRow(ctx, `SELECT seq, hash FROM entries ORDER BY seq DESC LIMIT 1`).Scan(&last.Seq, &last.Hash)
		switch {
		case err == nil:
			e.Seq, e.PrevHash = last.Seq+1, last.Hash
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		e.Hash = e.digest()
		_, err = tx.Exec(ctx, `INSERT INTO entries(seq, tenant_id, kind, target_id, at, prev_hash, hash)
			VALUES ($1, $2, $3, $4, $5, $6, $7)`, e.Seq, e.TenantID, e.Kind, e.TargetID, e.At, e.PrevHash, e.Hash)
		return err
	})
	return e, err
}

// Since returns, verified, every entry after seq. afterHash must be the hash
// the caller recorded for seq (nil when seq is 0). Any gap, reorder or edit
// anywhere in the returned range — or a mismatch with the caller's anchor —
// is an error: the caller must then refuse to treat its state as reconciled.
func (s Store) Since(ctx context.Context, seq int64, afterHash []byte) ([]Entry, error) {
	prev := genesis
	if seq > 0 {
		var h []byte
		err := s.Pool.QueryRow(ctx, `SELECT hash FROM entries WHERE seq = $1`, seq).Scan(&h)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("%w: seq %d", ErrGap, seq)
		}
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(h, afterHash) {
			return nil, fmt.Errorf("%w: anchor seq %d differs from the recorded hash", ErrTampered, seq)
		}
		prev = h
	}
	rows, err := s.Pool.Query(ctx, `SELECT seq, tenant_id::text, kind, target_id::text, at, prev_hash, hash
		FROM entries WHERE seq > $1 ORDER BY seq`, seq)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (e Entry, err error) {
		err = r.Scan(&e.Seq, &e.TenantID, &e.Kind, &e.TargetID, &e.At, &e.PrevHash, &e.Hash)
		return
	})
	if err != nil {
		return nil, err
	}
	want := seq + 1
	for _, e := range out {
		if e.Seq != want {
			return nil, fmt.Errorf("%w: expected seq %d, got %d", ErrGap, want, e.Seq)
		}
		if !bytes.Equal(e.PrevHash, prev) || !bytes.Equal(e.digest(), e.Hash) {
			return nil, fmt.Errorf("%w at seq %d", ErrTampered, e.Seq)
		}
		prev, want = e.Hash, want+1
	}
	return out, nil
}
