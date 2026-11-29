package db

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Event is one outbox row handed to a consumer. Delivery is AT-LEAST-ONCE: an
// event whose lease expires before Ack is delivered again, so consumers must
// deduplicate on (TenantID, Kind, IdemKey). There is no global order; within
// one claim events are sorted by created_at, which is commit-unordered across
// transactions. Consumers needing order use the entity version in Payload.
type Event struct {
	TenantID, ID, Kind, IdemKey string
	Payload                     []byte
	Attempts                    int
}

// Relay leases outbox events across tenants. It must connect as a role set up
// with GrantRelay (never the runtime or owner role).
type Relay struct {
	Lease       time.Duration // redelivery delay after a crash; > worst-case handling time
	MaxAttempts int           // after this many leases an event is dead-lettered (not claimed again)
	Batch       int           // backpressure: at most this many events per Claim
}

func (r Relay) valid() error {
	if r.Lease <= 0 || r.MaxAttempts <= 0 || r.Batch <= 0 || r.Batch > 1000 {
		return errors.New("relay: Lease, MaxAttempts and Batch (1..1000) must be set")
	}
	return nil
}

// Claim leases up to Batch undelivered, unleased, non-exhausted events.
// SKIP LOCKED lets several relays run without double-claiming the same lease.
func (r Relay) Claim(ctx context.Context, c *pgx.Conn) ([]Event, error) {
	if err := r.valid(); err != nil {
		return nil, err
	}
	rows, err := c.Query(ctx, `UPDATE bb.outbox o
		SET leased_until = now() + $1::interval, attempts = o.attempts + 1
		WHERE (o.tenant_id, o.id) IN (
		  SELECT tenant_id, id FROM bb.outbox
		   WHERE done_at IS NULL AND attempts < $2 AND (leased_until IS NULL OR leased_until < now())
		   ORDER BY created_at LIMIT $3 FOR UPDATE SKIP LOCKED)
		RETURNING o.tenant_id::text, o.id::text, o.kind, o.idem_key, o.payload::text::bytea, o.attempts`,
		r.Lease, r.MaxAttempts, r.Batch)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (e Event, err error) {
		err = row.Scan(&e.TenantID, &e.ID, &e.Kind, &e.IdemKey, &e.Payload, &e.Attempts)
		return
	})
}

// Ack marks an event delivered. Acking twice is a no-op (done_at is set once).
func (r Relay) Ack(ctx context.Context, c *pgx.Conn, e Event) error {
	_, err := c.Exec(ctx, `UPDATE bb.outbox SET done_at = now()
		WHERE tenant_id = $1 AND id = $2 AND done_at IS NULL`, e.TenantID, e.ID)
	return err
}

// DeadLetters counts exhausted, undelivered events. Operators must alert on > 0.
func (r Relay) DeadLetters(ctx context.Context, c *pgx.Conn) (n int, err error) {
	err = c.QueryRow(ctx, `SELECT count(*) FROM bb.outbox WHERE done_at IS NULL AND attempts >= $1`, r.MaxAttempts).Scan(&n)
	return
}
