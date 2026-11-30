//go:build integration

package db

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DATA-03 final review: revocation is permanent, identities are immutable, and
// the runtime cannot classify content as clean or opaque by itself.
func TestSecuritySensitiveUpdates(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	exec := func(p *pgxpool.Pool, sql string, args ...any) error {
		return f.sc.InTenant(ctx, p, f.a.id, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err })
	}
	var grant, dev string
	if err := f.sc.InTenant(ctx, f.app, f.a.id, func(tx pgx.Tx) error {
		return errors.Join(tx.QueryRow(ctx, `SELECT id FROM bb.grants`).Scan(&grant), tx.QueryRow(ctx, `SELECT id FROM bb.devices`).Scan(&dev))
	}); err != nil {
		t.Fatal(err)
	}
	must := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	refused := func(what string, err error) {
		t.Helper()
		if c := pgCode(err); c != "42501" {
			t.Errorf("%s: want 42501, got %q (%v)", what, c, err)
		}
	}

	// Since DATA-04 bb_app has no direct UPDATE on any tracked column (only bb.apply_entry with a
	// ledger receipt); the owner path below exercises the trigger layer that binds every role.
	t.Run("app has no direct path", func(t *testing.T) {
		refused("app revoke grant", exec(f.app, `UPDATE bb.grants SET revoked_at=now() WHERE id=$1`, grant))
		refused("app membership status", exec(f.app, `UPDATE bb.memberships SET status='removed', version=version+1 WHERE id=$1`, f.a.mem))
		refused("app device state", exec(f.app, `UPDATE bb.devices SET state='approved', version=version+1 WHERE id=$1`, dev))
		refused("app legal hold", exec(f.app, `UPDATE bb.assets SET legal_hold=true, version=version+1 WHERE id=$1`, f.a.asset))
		refused("app forged receipt", exec(f.app, `SELECT bb.apply_entry(1, 'grant.revoke', $1, '', now(), decode(repeat('00',32),'hex'), 'live')`, grant))
	})
	t.Run("grants", func(t *testing.T) {
		refused("widen actions", exec(f.owner, `UPDATE bb.grants SET actions='{view,download}' WHERE id=$1`, grant))
		must("set expiry", exec(f.owner, `UPDATE bb.grants SET expires_at=now()+interval '2 days' WHERE id=$1`, grant))
		must("shorten expiry", exec(f.owner, `UPDATE bb.grants SET expires_at=now()+interval '1 day' WHERE id=$1`, grant))
		refused("extend expiry", exec(f.owner, `UPDATE bb.grants SET expires_at=now()+interval '30 days' WHERE id=$1`, grant))
		refused("remove expiry", exec(f.owner, `UPDATE bb.grants SET expires_at=NULL WHERE id=$1`, grant))
		must("revoke", exec(f.owner, `UPDATE bb.grants SET revoked_at=now() WHERE id=$1`, grant))
		refused("app un-revoke", exec(f.owner, `UPDATE bb.grants SET revoked_at=NULL WHERE id=$1`, grant))
		refused("owner un-revoke", exec(f.owner, `UPDATE bb.grants SET revoked_at=NULL WHERE id=$1`, grant))
		refused("backdate revocation", exec(f.owner, `UPDATE bb.grants SET revoked_at=now()+interval '1 year' WHERE id=$1`, grant))
	})
	t.Run("memberships", func(t *testing.T) {
		var other string
		must("subject", f.app.QueryRow(ctx, `SELECT bb.resolve_subject('https://idp.test','intruder')::text`).Scan(&other))
		refused("swap subject", exec(f.owner, `UPDATE bb.memberships SET subject_id=$2, version=version+1 WHERE id=$1`, f.a.mem, other))
		must("remove", exec(f.owner, `UPDATE bb.memberships SET status='removed', version=version+1 WHERE id=$1`, f.a.mem))
		refused("app reinstate", exec(f.owner, `UPDATE bb.memberships SET status='active', version=version+1 WHERE id=$1`, f.a.mem))
		refused("owner reinstate", exec(f.owner, `UPDATE bb.memberships SET status='active', version=version+1 WHERE id=$1`, f.a.mem))
	})
	t.Run("devices", func(t *testing.T) {
		refused("swap key", exec(f.owner, `UPDATE bb.devices SET public_key='\x02', version=version+1 WHERE id=$1`, dev))
		refused("upgrade assurance", exec(f.owner, `UPDATE bb.devices SET key_assurance='tpm_attested', version=version+1 WHERE id=$1`, dev))
		must("revoke", exec(f.owner, `UPDATE bb.devices SET state='revoked', version=version+1 WHERE id=$1`, dev))
		refused("re-approve", exec(f.owner, `UPDATE bb.devices SET state='approved', version=version+1 WHERE id=$1`, dev))
	})
	t.Run("scan state and opaque mode", func(t *testing.T) {
		ins := func(p *pgxpool.Pool, scan string) (id string, err error) {
			err = f.sc.InTenant(ctx, p, f.a.id, func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, `INSERT INTO bb.asset_versions(tenant_id,asset_id,seq,object_key,sha256,size_bytes,scan_state)
					VALUES((SELECT bb.current_tenant()),$1,(SELECT coalesce(max(seq),0)+1 FROM bb.asset_versions),$2,decode(repeat('ab',32),'hex'),1,$3) RETURNING id`,
					f.a.asset, randHex(32), scan).Scan(&id)
			})
			return
		}
		_, err := ins(f.app, "clean")
		refused("app inserts clean", err)
		_, err = ins(f.app, "opaque_unscanned")
		refused("app inserts opaque in scanned workspace", err)
		pending, err := ins(f.app, "pending")
		must("app inserts pending", err)
		refused("app marks clean", exec(f.app, `UPDATE bb.asset_versions SET scan_state='clean' WHERE id=$1`, pending))
		refused("app marks opaque", exec(f.app, `UPDATE bb.asset_versions SET scan_state='opaque_unscanned' WHERE id=$1`, pending))
		refused("app enables opaque mode", exec(f.app, `UPDATE bb.workspaces SET ingestion_mode='opaque' WHERE id=$1`, f.a.ws))
		refused("app creates opaque workspace", exec(f.app, `INSERT INTO bb.workspaces(tenant_id,name,ingestion_mode) VALUES((SELECT bb.current_tenant()),'x','opaque')`))
		must("owner enables opaque mode", exec(f.owner, `UPDATE bb.workspaces SET ingestion_mode='opaque' WHERE id=$1`, f.a.ws))
		opaque, err := ins(f.app, "opaque_unscanned")
		must("app inserts opaque in opaque workspace", err)
		must("publish opaque", f.sc.InTenant(ctx, f.app, f.a.id, func(tx pgx.Tx) error { return PublishVersion(ctx, tx, opaque) }))
		// Mode switched back: remaining opaque versions are no longer publishable.
		other, err := ins(f.app, "opaque_unscanned")
		must("second opaque", err)
		must("owner disables opaque mode", exec(f.owner, `UPDATE bb.workspaces SET ingestion_mode='scanned' WHERE id=$1`, f.a.ws))
		if err := f.sc.InTenant(ctx, f.app, f.a.id, func(tx pgx.Tx) error { return PublishVersion(ctx, tx, other) }); !errors.Is(err, ErrNotPublishable) {
			t.Errorf("opaque after mode off: want ErrNotPublishable, got %v", err)
		}
		must("scanner verdict", exec(f.owner, `UPDATE bb.asset_versions SET scan_state='clean' WHERE id=$1`, pending))
		must("tombstone", exec(f.owner, `UPDATE bb.assets SET lifecycle='tombstoned', tombstoned_at=now(), purge_after=now(), version=version+1 WHERE id=$1`, f.a.asset))
		if err := f.sc.InTenant(ctx, f.app, f.a.id, func(tx pgx.Tx) error { return PublishVersion(ctx, tx, pending) }); !errors.Is(err, ErrNotPublishable) {
			t.Errorf("publish into tombstoned asset: want ErrNotPublishable, got %v", err)
		}
	})
}

// Outbox delivery is at-least-once with a bounded retry budget.
func TestOutboxDelivery(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	role, pass := "bb_relay_"+randHex(4), randHex(16)
	if _, err := f.super.Exec(ctx, "CREATE ROLE "+role+" LOGIN PASSWORD '"+pass+"' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE"); err != nil {
		t.Fatal(err)
	}
	f.extra = append(f.extra, role)
	oc, err := f.owner.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := GrantRelay(ctx, oc.Conn(), role); err != nil {
		t.Fatal(err)
	}
	oc.Release()
	c, err := pgx.Connect(ctx, withUser(t, f.dsn, f.dbName, role, pass, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)

	if _, err := (Relay{}).Claim(ctx, c); err == nil {
		t.Fatal("unconfigured relay accepted")
	}
	// The lease is long so that no lease can run out while the test (or a loaded
	// host) is slow; lease expiry is then produced on the DATABASE side by
	// moving the leases back by exactly one Lease (elapse), not by sleeping.
	r := Relay{Lease: time.Minute, MaxAttempts: 3, Batch: 2}
	elapse := func() { // the lease period passes for every outstanding lease
		if _, err := c.Exec(ctx, `UPDATE bb.outbox SET leased_until = leased_until - $1::interval
			WHERE leased_until IS NOT NULL AND done_at IS NULL`, r.Lease); err != nil {
			t.Fatal(err)
		}
	}
	drain := func() (all []Event) {
		for {
			ev, err := r.Claim(ctx, c)
			if err != nil {
				t.Fatal(err)
			}
			if len(ev) == 0 {
				return
			}
			if len(ev) > r.Batch {
				t.Fatalf("claim returned %d > batch %d", len(ev), r.Batch)
			}
			all = append(all, ev...)
		}
	}
	ack := func(ev []Event) {
		for _, e := range ev {
			if err := r.Ack(ctx, c, e); err != nil {
				t.Fatal(err)
			}
		}
	}
	ack(drain()) // seeded events of both tenants

	for _, k := range []string{randHex(16), randHex(16), randHex(16)} {
		if err := f.sc.InTenant(ctx, f.app, f.a.id, func(tx pgx.Tx) error { return Enqueue(ctx, tx, "test.delivery", k, map[string]string{"k": k}) }); err != nil {
			t.Fatal(err)
		}
	}
	first := drain()
	if len(first) != 3 {
		t.Fatalf("claimed %d, want 3 (in batches of ≤2)", len(first))
	}
	if again := drain(); len(again) != 0 {
		t.Fatalf("leased events were claimed again before lease expiry: %d", len(again))
	}
	ids := []string{first[0].ID, first[1].ID, first[2].ID}
	var leased int // each lease ends within Lease of its claim (so elapse() really ends it)
	if err := c.QueryRow(ctx, `SELECT count(*) FROM bb.outbox WHERE id::text = ANY($1)
		AND leased_until > now() AND leased_until <= now() + $2::interval`, ids, r.Lease).Scan(&leased); err != nil || leased != 3 {
		t.Fatalf("leases not in (now, now+Lease]: %d of 3 (%v)", leased, err)
	}
	ack(first[:2])
	ack(first[:1]) // double ack is a no-op
	elapse()       // simulated consumer crash on first[2]
	redelivered := drain()
	if len(redelivered) != 1 || redelivered[0].ID != first[2].ID || redelivered[0].Attempts != 2 {
		t.Fatalf("crash: want exactly %s redelivered with attempts=2, got %+v", first[2].ID, redelivered)
	}
	t.Logf("at-least-once: event %s delivered twice (consumer must dedupe on idem key %s)", redelivered[0].ID, redelivered[0].IdemKey)
	elapse()
	if ev := drain(); len(ev) != 1 { // attempt 3
		t.Fatalf("attempt 3: %d", len(ev))
	}
	elapse()
	if ev := drain(); len(ev) != 0 {
		t.Fatalf("exhausted event claimed again: %+v", ev)
	}
	if n, err := r.DeadLetters(ctx, c); err != nil || n != 1 {
		t.Fatalf("dead letters: %d %v", n, err)
	}
}
