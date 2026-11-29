package supervisor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Head identifies the end of one tenant's audit chain. Exported heads are
// anchors: kept outside the database, they let VerifyChain detect truncation
// and rollback below them.
type Head struct {
	Seq  int64
	Hash []byte
}

func (h Head) String() string { return fmt.Sprintf("%d:%s", h.Seq, hex.EncodeToString(h.Hash)) }

// ParseHead parses "seq:hexhash" (seq ≥ 0).
func ParseHead(s string) (Head, error) {
	a, b, ok := strings.Cut(s, ":")
	seq, err1 := strconv.ParseInt(a, 10, 64)
	h, err2 := hex.DecodeString(b)
	if !ok || err1 != nil || err2 != nil || seq < 0 || len(h) != sha256.Size {
		return Head{}, fmt.Errorf("anchor must be seq:hex-sha256 with seq >= 0")
	}
	return Head{seq, h}, nil
}

// AuditEntry is one row of sup.audit.
type AuditEntry struct {
	Tenant   string
	Seq      int64
	Payload  []byte
	PrevHash []byte
	Hash     []byte
}

// Event is the decoded payload (written by the database, see audit_append).
type Event struct {
	Kind    string          `json:"kind"`
	Tenant  *string         `json:"tenant"`
	Cap     *string         `json:"cap"`
	Subject *string         `json:"subject"`
	DBRole  string          `json:"db_role"`
	At      string          `json:"at"`
	Detail  json.RawMessage `json:"detail"`
}

func uuidBytes(s string) ([]byte, error) {
	if !uuidRe.MatchString(s) {
		return nil, errors.New("bad uuid")
	}
	return hex.DecodeString(strings.ReplaceAll(s, "-", ""))
}

// VerifyChain checks ONE tenant's chain: contiguity from seq 0, every link and
// every hash (which binds the tenant). If anchor is non-nil the chain must
// contain it unchanged. It returns the verified head.
func VerifyChain(entries []AuditEntry, anchor *Head) (Head, error) {
	prev := make([]byte, sha256.Size)
	var head Head
	for i, e := range entries {
		if i > 0 && e.Tenant != entries[0].Tenant {
			return head, fmt.Errorf("audit: entries of two tenants in one chain")
		}
		tb, err := uuidBytes(e.Tenant)
		if err != nil {
			return head, fmt.Errorf("audit: bad tenant at seq %d", e.Seq)
		}
		if e.Seq != int64(i) {
			return head, fmt.Errorf("audit: gap or reorder at seq %d (found %d)", i, e.Seq)
		}
		if !bytes.Equal(e.PrevHash, prev) {
			return head, fmt.Errorf("audit: broken link at seq %d", e.Seq)
		}
		var seq [8]byte
		binary.BigEndian.PutUint64(seq[:], uint64(e.Seq))
		h := sha256.New()
		h.Write(prev)
		h.Write(tb)
		h.Write(seq[:])
		h.Write(e.Payload)
		sum := h.Sum(nil)
		if !bytes.Equal(sum, e.Hash) {
			return head, fmt.Errorf("audit: hash mismatch at seq %d (entry modified)", e.Seq)
		}
		if !json.Valid(e.Payload) {
			return head, fmt.Errorf("audit: invalid payload at seq %d", e.Seq)
		}
		prev, head = sum, Head{e.Seq, sum}
	}
	if anchor != nil {
		if anchor.Seq < 0 {
			return head, fmt.Errorf("audit: negative anchor")
		}
		if anchor.Seq >= int64(len(entries)) {
			return head, fmt.Errorf("audit: chain ends at seq %d, anchor is at %d (truncated or rolled back)", len(entries)-1, anchor.Seq)
		}
		if !bytes.Equal(entries[anchor.Seq].Hash, anchor.Hash) {
			return head, fmt.Errorf("audit: anchor seq %d does not match (history rewritten)", anchor.Seq)
		}
	}
	return head, nil
}

// SplitByTenant groups entries (ordered by seq within each tenant).
func SplitByTenant(entries []AuditEntry) map[string][]AuditEntry {
	m := map[string][]AuditEntry{}
	for _, e := range entries {
		m[e.Tenant] = append(m[e.Tenant], e)
	}
	for _, es := range m {
		sort.Slice(es, func(i, j int) bool { return es[i].Seq < es[j].Seq })
	}
	return m
}

// KeyLookup returns an approver public key (revoked or not: the signature was
// made while it was registered) and the subject it was registered to.
type KeyLookup func(tenant, keyID string) (subject string, pub ed25519.PublicKey, ok bool)

// VerifyApprovals checks every 'approve' event's embedded approval token: its
// Ed25519 signature under the registered key, and that it names the same
// approver, request and operation digest as the event. The database cannot
// verify signatures, so a compromised supervisor can write an 'approve' event
// with a forged approval; this is where it is detected.
func VerifyApprovals(entries []AuditEntry, keys KeyLookup) error {
	for _, e := range entries {
		ev, err := DecodeEvent(e.Payload)
		if err != nil {
			return fmt.Errorf("audit: undecodable event at seq %d: %w", e.Seq, err) // fail closed
		}
		if ev.Kind != "approve" {
			continue
		}
		var d struct {
			RequestID string `json:"request_id"`
			Approver  string `json:"approver"`
			KeyID     string `json:"key_id"`
			OpDigest  string `json:"op_digest"`
			Approval  string `json:"approval"`
		}
		if json.Unmarshal(ev.Detail, &d) != nil {
			return fmt.Errorf("audit: approve event at %s seq %d is malformed", e.Tenant, e.Seq)
		}
		sub, pub, ok := keys(e.Tenant, d.KeyID)
		if !ok || sub != d.Approver {
			return fmt.Errorf("audit: approve event at %s seq %d names an unregistered approver key", e.Tenant, e.Seq)
		}
		var a Approval
		if _, err := open(d.Approval, approvalPrefix, approvalDomain, pub, &a); err != nil {
			return fmt.Errorf("audit: approval signature invalid at %s seq %d (%v)", e.Tenant, e.Seq, err)
		}
		if a.Tenant != e.Tenant || a.Approver != d.Approver || a.KeyID != d.KeyID || a.RequestID != d.RequestID || a.OpDigest != d.OpDigest {
			return fmt.Errorf("audit: approval at %s seq %d does not match its event", e.Tenant, e.Seq)
		}
	}
	return nil
}

type querier interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

// ReadAudit loads all chains (auditor role: SELECT on sup.audit).
func ReadAudit(ctx context.Context, q querier) ([]AuditEntry, error) {
	rows, err := q.Query(ctx, `SELECT tenant_id::text, seq, payload, prev_hash, hash FROM sup.audit ORDER BY tenant_id, seq`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (AuditEntry, error) {
		var e AuditEntry
		return e, r.Scan(&e.Tenant, &e.Seq, &e.Payload, &e.PrevHash, &e.Hash)
	})
}

// ReadApproverKeys loads the registry, including revoked keys (auditor role).
func ReadApproverKeys(ctx context.Context, q querier) (KeyLookup, error) {
	rows, err := q.Query(ctx, `SELECT tenant_id::text, key_id, subject, public_key FROM sup.approver_keys`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type k struct {
		sub string
		pub []byte
	}
	m := map[string]k{}
	for rows.Next() {
		var t, id string
		var x k
		if err := rows.Scan(&t, &id, &x.sub, &x.pub); err != nil {
			return nil, err
		}
		m[t+"/"+id] = x
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return func(tenant, keyID string) (string, ed25519.PublicKey, bool) {
		x, ok := m[tenant+"/"+keyID]
		return x.sub, x.pub, ok
	}, nil
}

// DecodeEvent parses a payload.
func DecodeEvent(p []byte) (Event, error) {
	var e Event
	return e, json.Unmarshal(p, &e)
}
