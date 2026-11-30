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
//
// Two keys (DATA-05 review F1): the RECEIPT key MACs entries (the main database
// holds it, to verify receipts); the STATE key MACs the online answers of
// ledger_target_state, on which every key-release decision depends. The state
// key lives only in the ledger database and the control-plane process — never
// in the main database — so a main-database owner who reads bb.ledger_key and
// sits on the control→ledger link still cannot forge a decision answer.
package ledger

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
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
	GrantCreate     = "grant.create"    // (grant material digest, db.grantDigest) — DATA-05: a grant is effective only with this entry
	GrantAdopt      = "grant.adopt"     // (same digest) — a pre-0006 grant, only while the tenant's adoption window is open
	GrantRevoke     = "grant.revoke"
	GrantExpiry     = "grant.expiry"      // (unix µs) — extending is privileged
	MembershipState = "membership.status" // (active|suspended|removed)
	// DATA-06: a membership is effective only with exactly one create/adopt entry (detail: db.membershipDigest)
	MembershipCreate        = "membership.create"
	MembershipAdopt         = "membership.adopt"                 // a pre-0009 membership, only while the tenant's membership adoption window is open
	MembershipAdoptionClose = "tenant.membership_adoption_close" // privileged, permanent: later membership.adopt entries never authorize
	DeviceState             = "device.state"                     // (pending|approved|suspended|revoked)
	TenantOffboard          = "tenant.offboard"                  // privileged
	AdoptionClose           = "tenant.adoption_close"            // privileged, permanent: later grant.adopt entries never authorize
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
CREATE TABLE IF NOT EXISTS ledger_state_key (id smallint PRIMARY KEY CHECK (id = 1), key bytea NOT NULL CHECK (length(key) >= 32));
CREATE TABLE IF NOT EXISTS entries (
  seq        bigint PRIMARY KEY CHECK (seq > 0),
  tenant_id  uuid NOT NULL,
  kind       text NOT NULL CHECK (kind ~ '^[a-z_]+\.[a-z_]+$'),
  target_id  uuid NOT NULL,
  detail     text NOT NULL DEFAULT '' CHECK (detail ~ '^[a-z0-9_]{0,32}$'), -- closed alphabet: no separators can be smuggled into answers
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
-- Defence in depth (ROLLBACK H1): every INSERT, by any role, must extend the
-- hash chain: seq = max+1, prev_hash = hash(max), hash recomputed from the
-- row. A verbatim row pasted onto an older ledger is refused. The table
-- owner or a superuser can still disable this trigger; the external rollback
-- anchor (checkpoint package) does not rely on it.
CREATE OR REPLACE FUNCTION entries_chain_insert() RETURNS trigger LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp AS $f$
DECLARE ps pg_catalog.int8; ph pg_catalog.bytea;
BEGIN
  SELECT e.seq, e.hash INTO ps, ph FROM public.entries e ORDER BY e.seq DESC LIMIT 1;
  IF ps IS NULL THEN ps := 0; ph := pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex'); END IF;
  IF NEW.seq <> ps + 1 OR NEW.prev_hash <> ph OR NEW.hash <> pg_catalog.sha256(NEW.prev_hash || pg_catalog.convert_to(
       NEW.seq::pg_catalog.text || '|' || NEW.tenant_id::pg_catalog.text || '|' || NEW.kind || '|' || NEW.target_id::pg_catalog.text
       || '|' || NEW.detail || '|' || (EXTRACT(epoch FROM NEW.at) * 1000000)::pg_catalog.int8::pg_catalog.text, 'UTF8')) THEN
    RAISE EXCEPTION 'ledger entries must extend the hash chain' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $f$;
DROP TRIGGER IF EXISTS chain_insert ON entries;
CREATE TRIGGER chain_insert BEFORE INSERT ON entries FOR EACH ROW EXECUTE FUNCTION entries_chain_insert();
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
CREATE INDEX IF NOT EXISTS entries_target ON entries (target_id, seq);
-- Online revocation authority: every entry about the given targets up to the
-- current head, MACed together with the caller's nonce (fresh, unforgeable,
-- complete for those targets as of head).
CREATE OR REPLACE FUNCTION ledger_target_state(p_targets uuid[], p_nonce text)
  RETURNS TABLE (head bigint, entries text, mac bytea)
  LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE k pg_catalog.bytea; rk pg_catalog.bytea; h pg_catalog.int8; e pg_catalog.text;
BEGIN
  IF p_nonce IS NULL OR p_nonce !~ '^[0-9a-f]{32,128}$' THEN
    RAISE EXCEPTION 'nonce must be 32-128 hex chars' USING ERRCODE = '22023';
  END IF;
  IF pg_catalog.cardinality(p_targets) NOT BETWEEN 1 AND 64 THEN
    RAISE EXCEPTION '1..64 targets' USING ERRCODE = '22023';
  END IF;
  SELECT sk.key INTO k FROM public.ledger_state_key sk WHERE sk.id = 1;
  SELECT lk.key INTO rk FROM public.ledger_key lk WHERE lk.id = 1;
  IF k IS NULL OR k = rk THEN -- never answer under the receipt key the main database holds
    RAISE EXCEPTION 'ledger state key not provisioned (or equal to the receipt key)' USING ERRCODE = '55000';
  END IF;
  SELECT coalesce(max(x.seq), 0) INTO h FROM public.entries x;
  SELECT coalesce(string_agg(x.seq::pg_catalog.text || '|' || x.tenant_id::pg_catalog.text || '|' || x.kind || '|'
           || x.target_id::pg_catalog.text || '|' || x.detail, ';' ORDER BY x.seq), '')
    INTO e FROM public.entries x WHERE x.target_id = ANY (p_targets) AND x.seq <= h;
  head := h;
  entries := e;
  mac := public.hmac(pg_catalog.convert_to('state|' || p_nonce || '|' || h::pg_catalog.text || '|' || e, 'UTF8'), k, 'sha256');
  RETURN NEXT;
END $f$;
REVOKE ALL ON FUNCTION ledger_target_state(uuid[], text) FROM PUBLIC;
REVOKE ALL ON ledger_key FROM PUBLIC;
REVOKE ALL ON ledger_state_key FROM PUBLIC;`

// Init creates the ledger schema (idempotent). Run as the ledger OWNER, which
// must not be the role the application writes with.
// ponytail: no pruning yet; any future pruning must keep entries for longer
// than the longest main-database backup retention, or restores fail closed.
func Init(ctx context.Context, owner *pgx.Conn) error {
	_, err := owner.Exec(ctx, schema)
	return err
}

// SetKey installs the RECEIPT key (owner only). The main database gets the same key (db.SetLedgerKey).
func SetKey(ctx context.Context, owner *pgx.Conn, key []byte) error {
	return setKey(ctx, owner, "ledger_key", "ledger_state_key", key)
}

// SetStateKey installs the STATE key (owner only): it authenticates
// ledger_target_state answers. Give it to the control-plane process only
// (Store.StateKey); never to the main database. It must differ from the receipt key.
func SetStateKey(ctx context.Context, owner *pgx.Conn, key []byte) error {
	return setKey(ctx, owner, "ledger_state_key", "ledger_key", key)
}

func setKey(ctx context.Context, owner *pgx.Conn, table, other string, key []byte) error {
	if len(key) < 32 {
		return errors.New("ledger key must be at least 32 bytes")
	}
	var same bool
	if err := owner.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM `+other+` WHERE key = $1)`, key).Scan(&same); err != nil {
		return err
	}
	if same {
		return errors.New("ledger receipt and state keys must differ")
	}
	_, err := owner.Exec(ctx, `INSERT INTO `+table+` VALUES (1, $1) ON CONFLICT (id) DO UPDATE SET key = EXCLUDED.key`, key)
	return err
}

// GrantWriter lets role append (via ledger_append only) and read. It cannot
// read the key, update, delete, truncate or disable triggers.
func GrantWriter(ctx context.Context, owner *pgx.Conn, role string) error {
	r := pgx.Identifier{role}.Sanitize()
	_, err := owner.Exec(ctx, `GRANT EXECUTE ON FUNCTION ledger_append(uuid, text, uuid, text), ledger_target_state(uuid[], text) TO `+r+
		`; GRANT SELECT ON entries, ledger_meta TO `+r)
	return err
}

// Store is a ledger connection. Writers need neither key.
type Store struct {
	Pool     *pgxpool.Pool
	Key      []byte // receipt key: verifies entry MACs (Since; the reconciler)
	StateKey []byte // state key: verifies TargetState answers (decisions); never stored in the main database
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

// Find returns the entries of kind about target for tenant, with their
// receipts (seq, at, mac), in seq order. Not verified here: bb.apply_entry
// verifies the MAC of any receipt it is given.
func (s Store) Find(ctx context.Context, tenantID, kind, targetID string) ([]Entry, error) {
	rows, err := s.Pool.Query(ctx, `SELECT seq, tenant_id::text, kind, target_id::text, detail, at, mac FROM entries
		WHERE tenant_id = $1 AND kind = $2 AND target_id = $3 ORDER BY seq`, tenantID, kind, targetID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (e Entry, err error) {
		err = r.Scan(&e.Seq, &e.TenantID, &e.Kind, &e.TargetID, &e.Detail, &e.At, &e.MAC)
		return
	})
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

var (
	factKind   = regexp.MustCompile(`^[a-z_]+\.[a-z_]+$`)
	factDetail = regexp.MustCompile(`^[a-z0-9_]{0,32}$`)
)

// Fact is one ledger entry about a target, as returned by TargetState.
type Fact struct {
	Seq                              int64
	TenantID, Kind, TargetID, Detail string
}

// TargetState asks the ledger, online, for every entry about targets up to its
// current head. The answer is bound to a fresh random nonce and MACed inside
// the ledger database with a key no network peer holds, so it cannot be
// replayed, forged or truncated in transit. Any failure is an error: callers
// must then deny (fail closed).
func (s Store) TargetState(ctx context.Context, targets []string) (head int64, facts []Fact, err error) {
	if len(s.StateKey) < 32 || bytes.Equal(s.StateKey, s.Key) {
		return 0, nil, errors.New("ledger: state key not configured (or equal to the receipt key)")
	}
	nb := make([]byte, 16)
	if _, err := rand.Read(nb); err != nil {
		return 0, nil, err
	}
	nonce := hex.EncodeToString(nb)
	var text string
	var mac []byte
	if err := s.Pool.QueryRow(ctx, `SELECT head, entries, mac FROM ledger_target_state($1::uuid[], $2)`, targets, nonce).
		Scan(&head, &text, &mac); err != nil {
		return 0, nil, fmt.Errorf("ledger unavailable: %w", err)
	}
	m := hmac.New(sha256.New, s.StateKey)
	m.Write([]byte("state|" + nonce + "|" + strconv.FormatInt(head, 10) + "|" + text))
	if !hmac.Equal(m.Sum(nil), mac) {
		return 0, nil, fmt.Errorf("%w: target-state answer not authentic", ErrTampered)
	}
	if text == "" {
		return head, nil, nil
	}
	var last int64
	for _, row := range strings.Split(text, ";") {
		f := strings.Split(row, "|")
		if len(f) != 5 || !factKind.MatchString(f[2]) || !factDetail.MatchString(f[4]) {
			return 0, nil, fmt.Errorf("%w: malformed fact", ErrTampered)
		}
		seq, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil || seq <= last || seq > head {
			return 0, nil, fmt.Errorf("%w: fact sequence out of order", ErrTampered)
		}
		last = seq
		facts = append(facts, Fact{Seq: seq, TenantID: f[1], Kind: f[2], TargetID: f[3], Detail: f[4]})
	}
	return head, facts, nil
}
