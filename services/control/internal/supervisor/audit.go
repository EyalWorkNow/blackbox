package supervisor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Head identifies the end of the audit chain. Exported heads are anchors: kept
// outside the database, they let VerifyAudit detect truncation and rollback.
type Head struct {
	Seq  int64
	Hash []byte
}

func (h Head) String() string { return fmt.Sprintf("%d:%s", h.Seq, hex.EncodeToString(h.Hash)) }

// ParseHead parses "seq:hexhash".
func ParseHead(s string) (Head, error) {
	a, b, ok := strings.Cut(s, ":")
	seq, err1 := strconv.ParseInt(a, 10, 64)
	h, err2 := hex.DecodeString(b)
	if !ok || err1 != nil || err2 != nil || len(h) != sha256.Size {
		return Head{}, fmt.Errorf("anchor must be seq:hex-sha256")
	}
	return Head{seq, h}, nil
}

// AuditEntry is one row of sup.audit.
type AuditEntry struct {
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

// VerifyChain checks contiguity from seq 0, every link and every hash. If
// anchor is non-nil the chain must contain it unchanged (no truncation below it,
// no rewrite of it). It returns the verified head.
func VerifyChain(entries []AuditEntry, anchor *Head) (Head, error) {
	prev := make([]byte, sha256.Size)
	var head Head
	for i, e := range entries {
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
		if anchor.Seq >= int64(len(entries)) {
			return head, fmt.Errorf("audit: chain ends at seq %d, anchor is at %d (truncated or rolled back)", len(entries)-1, anchor.Seq)
		}
		if !bytes.Equal(entries[anchor.Seq].Hash, anchor.Hash) {
			return head, fmt.Errorf("audit: anchor seq %d does not match (history rewritten)", anchor.Seq)
		}
	}
	return head, nil
}

// ReadAudit loads the whole chain (auditor role: SELECT on sup.audit only).
func ReadAudit(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}) ([]AuditEntry, error) {
	rows, err := q.Query(ctx, `SELECT seq, payload, prev_hash, hash FROM sup.audit ORDER BY seq`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (AuditEntry, error) {
		var e AuditEntry
		return e, r.Scan(&e.Seq, &e.Payload, &e.PrevHash, &e.Hash)
	})
}

// DecodeEvent parses a payload.
func DecodeEvent(p []byte) (Event, error) {
	var e Event
	return e, json.Unmarshal(p, &e)
}
