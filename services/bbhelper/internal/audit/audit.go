// Package audit emits AUDIT-01 events (packages/contracts/audit-event.schema.json v1).
// The Sink interface is the seam: the slice uses an append-only JSONL file; the
// integrated product delivers to bb.outbox (kind audit.event) in the same transaction
// as the action (shared contract v1 §7). Events never contain secrets, tokens or plaintext.
package audit

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sync"
	"time"
)

// NilUUID is used when the tenant or actor cannot be established (for example a
// request rejected because it names no tenant). It never identifies a real party.
const NilUUID = "00000000-0000-0000-0000-000000000000"

type Actor struct {
	Type     string `json:"type"`
	ID       string `json:"id"`
	DeviceID string `json:"device_id,omitempty"`
}

type Target struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// Event is the closed AUDIT-01 shape. Field set must match the schema exactly.
type Event struct {
	EventID       string `json:"event_id"`
	SchemaVersion int    `json:"schema_version"`
	OccurredAt    string `json:"occurred_at"`
	TenantID      string `json:"tenant_id"`
	Actor         Actor  `json:"actor"`
	Action        string `json:"action"`
	Target        Target `json:"target"`
	Decision      string `json:"decision"`
	ReasonCode    string `json:"reason_code,omitempty"`
	PolicyVersion *int   `json:"policy_version,omitempty"`
	CorrelationID string `json:"correlation_id"`
}

// Sink receives events. Emit must return an error if the event was not durably recorded.
type Sink interface {
	Emit(Event) error
}

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// UUIDOrNil returns s if it is a canonical lowercase UUID, else NilUUID.
func UUIDOrNil(s string) string {
	if uuidRe.MatchString(s) {
		return s
	}
	return NilUUID
}

// NewUUID returns a random UUID v4.
func NewUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// NewCorrelationID returns 32 lowercase hex characters.
func NewCorrelationID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// New builds an event with generated id and UTC timestamp.
func New(tenant string, actor Actor, action string, target Target, decision, reason, correlation string) Event {
	return Event{
		EventID:       NewUUID(),
		SchemaVersion: 1,
		OccurredAt:    time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		TenantID:      UUIDOrNil(tenant),
		Actor:         Actor{Type: actor.Type, ID: UUIDOrNil(actor.ID), DeviceID: actor.DeviceID},
		Action:        action,
		Target:        Target{Type: target.Type, ID: UUIDOrNil(target.ID)},
		Decision:      decision,
		ReasonCode:    reason,
		CorrelationID: correlation,
	}
}

// JSONL is an append-only, fsync'd JSON Lines file sink (slice only).
type JSONL struct {
	mu   sync.Mutex
	path string
}

// NewJSONL validates that path can be opened for append.
func NewJSONL(path string) (*JSONL, error) {
	if path == "" {
		return nil, errors.New("audit log path not configured")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit log not writable: %w", err)
	}
	return &JSONL{path: path}, f.Close()
}

func (j *JSONL) Emit(e Event) error {
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	f, err := os.OpenFile(j.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
