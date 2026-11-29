// Package ledger is the authoritative revocation and lifecycle ledger (DATA-04).
//
// It lives in a SEPARATE database with its own backup lineage and a retention
// longer than any main-database backup, so restoring the main database never
// rolls it back. Entries are appended only through ledger_append (SECURITY
// DEFINER, owned by the ledger owner): contiguous seq, SHA-256 hash chain, and
// an HMAC-SHA256 over the canonical entry text with a key the writer cannot
// read. The main database holds the same key and accepts a state change only
// with a valid receipt (bb.apply_entry), so no tracked change can bypass the
// ledger. Readers re-verify the chain and every MAC.
package ledger

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Kinds (detail in parentheses). Applied by bb.apply_entry in seq order.
const (
	AssetTombstone  = "asset.tombstone"
	AssetRestore    = "asset.restore"
	AssetPurge      = "asset.purge"
	ObjectDeleted   = "version.object_deleted"
	AssetHold       = "asset.hold"      // (on|off) — off is privileged
	AssetRetention  = "asset.retention" // (unix µs) — shortening is privileged
	GrantRevoke     = "grant.revoke"
	GrantExpiry     = "grant.expiry"      // (unix µs) — extending is privileged
	MembershipState = "membership.status" // (active|suspended|removed)
	DeviceState     = "device.state"      // (pending|approved|suspended|revoked)
	TenantOffboard  = "tenant.offboard"   // privileged
)

var (
	ErrGap      = errors.New("ledger: entry missing (pruned, rolled back, or wrong ledger)")
	ErrTampered = errors.New("ledger: hash chain or MAC invalid")
)

type Entry struct {
	Seq                      int64
	TenantID, Kind, TargetID string
	Detail                   string
	At                       time.Time
	PrevHash, Hash, MAC      []byte
}

var genesis = make([]byte, 32)

// Canonical is the exact text hashed and MACed (must match ledger_append and bb.apply_entry).
func (e Entry) Canonical() string {
	return fmt.Sprintf("%d|%s|%s|%s|%s|%d", e.Seq, e.TenantID, e.Kind, e.TargetID, e.Detail, e.At.UnixMicro())
}

const schema = `
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE TABLE IF NOT EXISTS ledger_meta (id smallint PRIMARY KEY CHECK (id = 1), ledger_id uuid NOT NULL);
INSERT INTO ledger_meta VALUES (1, gen_random_uuid()) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS ledger_key (id smallint PRIMARY KEY CHECK (id = 1), key bytea NOT NULL CHECK (length(key) >= 32));
CREATE TABLE IF NOT EXISTS entries (
  seq        bigint PRIMARY KEY CHECK (seq > 0),
  tenant_id  uuid NOT NULL,
  kind       text NOT NULL CHECK (kind ~ '^[a-z_]+\.[a-z_]+$'),
  target_id  uuid NOT NULL,
  detail     text NOT NULL DEFAULT '' CHECK (length(detail) <= 64 AND detail !~ '[|]'),
  at         timestamptz NOT NULL,
  prev_hash  bytea NOT NULL CHECK (length(prev_hash) = 32),
  hash       bytea NOT NULL UNIQUE CHECK (length(hash) = 32),
  mac        bytea NOT NULL CHECK (length(mac) = 32)
);
CREATE OR REPLACE FUNCTION entries_append_only() RETURNS trigger LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp AS $f$
BEGIN RAISE EXCEPTION 'ledger entries are append-only' USING ERRCODE = '42501'; END $f$;
DROP TRIGGER IF EXISTS append_only ON entries;
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON entries FOR EACH ROW EXECUTE FUNCTION entries_append_only();
DROP TRIGGER IF EXISTS no_truncate ON entries;
CREATE TRIGGER no_truncate BEFORE TRUNCATE ON entries FOR EACH STATEMENT EXECUTE FUNCTION entries_append_only();
CREATE OR REPLACE FUNCTION ledger_append(p_tenant uuid, p_kind text, p_target uuid, p_detail text)
  RETURNS TABLE (seq bigint, at timestamptz, mac bytea)
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
  s pg_catalog.int8 := 1;
  prev pg_catalog.bytea := pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex');
  t pg_catalog.timestamptz := pg_catalog.date_trunc('microseconds', pg_catalog.clock_timestamp());
  txt pg_catalog.text;
  k pg_catalog.bytea;
  h pg_catalog.bytea;
BEGIN
  LOCK TABLE public.entries IN EXCLUSIVE MODE;
  SELECT e.seq + 1, e.hash INTO s, prev FROM public.entries e ORDER BY e.seq DESC LIMIT 1;
  IF s IS NULL THEN s := 1; prev := pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex'); END IF;
  SELECT lk.key INTO k FROM public.ledger_key lk WHERE lk.id = 1;
  IF k IS NULL THEN RAISE EXCEPTION 'ledger key not provisioned' USING ERRCODE = '55000'; END IF;
  txt := s::pg_catalog.text || '|' || p_tenant::pg_catalog.text || '|' || p_kind || '|' || p_target::pg_catalog.text
         || '|' || coalesce(p_detail, '') || '|' || (EXTRACT(epoch FROM t) * 1000000)::pg_catalog.int8::pg_catalog.text;
  h := pg_catalog.sha256(prev || pg_catalog.convert_to(txt, 'UTF8'));
  INSERT INTO public.entries(seq, tenant_id, kind, target_id, detail, at, prev_hash, hash, mac)
  VALUES (s, p_tenant, p_kind, p_target, coalesce(p_detail, ''), t, prev, h,
          public.hmac(pg_catalog.convert_to(txt, 'UTF8'), k, 'sha256'))
  RETURNING entries.seq, entries.at, entries.mac INTO seq, at, mac;
  RETURN NEXT;
END $f$;
REVOKE ALL ON FUNCTION ledger_append(uuid, text, uuid, text) FROM PUBLIC;
REVOKE ALL ON ledger_key FROM PUBLIC;`

// Init creates the ledger schema (idempotent). Run as the ledger OWNER, which
// must not be the role the application writes with.
// ponytail: no pruning yet; any future pruning must keep entries for longer
// than the longest main-database backup retention, or restores fail closed.
func Init(ctx context.Context, owner *pgx.Conn) error {
	_, err := owner.Exec(ctx, schema)
	return err
}

// SetKey installs the MAC key (owner only). The main database gets the same key (db.SetLedgerKey).
func SetKey(ctx context.Context, owner *pgx.Conn, key []byte) error {
	if len(key) < 32 {
		return errors.New("ledger key must be at least 32 bytes")
	}
	_, err := owner.Exec(ctx, `INSERT INTO ledger_key VALUES (1, $1) ON CONFLICT (id) DO UPDATE SET key = EXCLUDED.key`, key)
	return err
}

// GrantWriter lets role append (via ledger_append only) and read. It cannot
// read the key, update, delete, truncate or disable triggers.
func GrantWriter(ctx context.Context, owner *pgx.Conn, role string) error {
	r := pgx.Identifier{role}.Sanitize()
	_, err := owner.Exec(ctx, `GRANT EXECUTE ON FUNCTION ledger_append(uuid, text, uuid, text) TO `+r+
		`; GRANT SELECT ON entries, ledger_meta TO `+r)
	return err
}

// Store is a ledger connection. Key is needed only to verify (readers); writers leave it nil.
type Store struct {
	Pool *pgxpool.Pool
	Key  []byte
}

func (s Store) ID(ctx context.Context) (id string, err error) {
	err = s.Pool.QueryRow(ctx, `SELECT ledger_id::text FROM ledger_meta WHERE id = 1`).Scan(&id)
	return
}

// Append durably records one entry and returns it as a receipt for bb.apply_entry.
// Identifiers are canonicalized by the database (uuid::text), never hashed raw.
func (s Store) Append(ctx context.Context, tenantID, kind, targetID, detail string) (e Entry, err error) {
	err = s.Pool.QueryRow(ctx, `SELECT seq, at, mac, $1::uuid::text, $3::uuid::text FROM ledger_append($1, $2, $3, $4)`,
		tenantID, kind, targetID, detail).Scan(&e.Seq, &e.At, &e.MAC, &e.TenantID, &e.TargetID)
	e.Kind, e.Detail = kind, detail
	return e, err
}

// Since returns, verified, every entry after seq. afterHash is the hash the
// caller recorded for seq (nil when seq is 0). Any gap, reorder, edit, bad MAC
// or anchor mismatch is an error: the caller must not treat its state as reconciled.
func (s Store) Since(ctx context.Context, seq int64, afterHash []byte) ([]Entry, error) {
	if len(s.Key) < 32 {
		return nil, errors.New("ledger: verification key not configured")
	}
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
	rows, err := s.Pool.Query(ctx, `SELECT seq, tenant_id::text, kind, target_id::text, detail, at, prev_hash, hash, mac
		FROM entries WHERE seq > $1 ORDER BY seq`, seq)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (e Entry, err error) {
		err = r.Scan(&e.Seq, &e.TenantID, &e.Kind, &e.TargetID, &e.Detail, &e.At, &e.PrevHash, &e.Hash, &e.MAC)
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
		txt := e.Canonical()
		h := sha256.Sum256(append(append([]byte{}, prev...), txt...))
		m := hmac.New(sha256.New, s.Key)
		m.Write([]byte(txt))
		if !bytes.Equal(e.PrevHash, prev) || !bytes.Equal(h[:], e.Hash) || !hmac.Equal(m.Sum(nil), e.MAC) {
			return nil, fmt.Errorf("%w at seq %d", ErrTampered, e.Seq)
		}
		prev, want = e.Hash, want+1
	}
	return out, nil
}
