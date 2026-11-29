//go:build integration

package main

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/EyalWorkNow/blackbox/services/control/internal/pool"
)

// DATA-05: a grant row without a grant.create ledger entry (inserted by
// owner-side SQL, so created_seq stays NULL) gives no pool access: neither the
// asset's metadata nor the room. The same grants created through the API
// (Lifecycle.CreateGrantTx) do.
func TestPoolGrantWithoutLedgerEntryDenies(t *testing.T) {
	e := setupE2E(t)
	ctx := context.Background()
	acme, ws := e.provision(t, "acme", "acme-admin")
	analyst := e.addMember(t, acme, "acme-analyst", "member")
	guest := e.addMember(t, acme, "investor-one", "guest")
	ds := e.do(t, "acme-admin", "POST", "/v1/datasets", map[string]any{"workspace_id": ws, "name": "d"})
	e.want(t, ds, 201, "")
	as := e.do(t, "acme-admin", "POST", "/v1/assets", map[string]any{"dataset_id": ds.str("id"), "name": "a.pdf", "content_type": "application/pdf",
		"classification": "internal", "tags": []string{}, "provenance": map[string]any{"source": "upload", "note": ""}})
	e.want(t, as, 201, "")
	asset := as.str("id")
	room := e.do(t, "acme-admin", "POST", "/v1/rooms", map[string]any{"workspace_id": ws, "name": "r", "template": "empty", "nda_required": false})
	e.want(t, room, 201, "")
	roomID := room.str("id")
	e.want(t, e.do(t, "acme-admin", "POST", "/v1/rooms/"+roomID+"/publish", nil), 200, "")

	// rows written directly by the owner: pending (no ledger entry)
	if err := e.sc.InTenant(ctx, e.owner, acme, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO bb.grants(tenant_id, asset_id, membership_id, actions) VALUES ($1, $2, $3, '{metadata,view}')`, acme, asset, analyst); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO bb.grants(tenant_id, room_id, membership_id, actions) VALUES ($1, $2, $3, '{metadata,view}')`, acme, roomID, guest)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.want(t, e.do(t, "acme-analyst", "GET", "/v1/assets/"+asset, nil), 404, "NOT_FOUND")
	if n := len(e.do(t, "acme-analyst", "GET", "/v1/assets", nil).items()); n != 0 {
		t.Fatalf("unledgered asset grant: member lists %d assets", n)
	}
	e.want(t, e.do(t, "investor-one", "GET", "/v1/rooms/"+roomID, nil, pool.TenantHeader, acme), 404, "NOT_FOUND")
	if n := len(e.do(t, "investor-one", "GET", "/v1/rooms", nil, pool.TenantHeader, acme).items()); n != 0 {
		t.Fatalf("unledgered room grant: guest lists %d rooms", n)
	}

	// the API path ledgers the creation, and then access works
	g := e.do(t, "acme-admin", "POST", "/v1/assets/"+asset+"/grants", map[string]any{"membership_id": analyst, "actions": []string{"metadata"}})
	e.want(t, g, 201, "")
	if k := kindsOnly(e.ledgerKinds(t, g.str("id"))); len(k) != 1 || k[0] != "grant.create" {
		t.Fatalf("ledger for the API grant: %v", k)
	}
	e.want(t, e.do(t, "acme-analyst", "GET", "/v1/assets/"+asset, nil), 200, "")
	// and the runtime role cannot insert a grant at all
	err := e.sc.InTenant(ctx, e.app, acme, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO bb.grants(tenant_id, room_id, membership_id, actions) VALUES ($1, $2, $3, '{view}')`, acme, roomID, guest)
		return err
	})
	if err == nil {
		t.Fatal("bb_app inserted a grant directly")
	}
}

// A grant created by a request that then fails (here: its audit insert) is
// abandoned in the ledger (grant.create followed by grant.revoke) and gives no
// access, whether or not the row survived.
func TestPoolFailedGrantRequestAbandonsTheGrant(t *testing.T) {
	e := setupE2E(t)
	ctx := context.Background()
	acme, ws := e.provision(t, "acme", "acme-admin")
	analyst := e.addMember(t, acme, "acme-analyst", "member")
	ds := e.do(t, "acme-admin", "POST", "/v1/datasets", map[string]any{"workspace_id": ws, "name": "d"})
	as := e.do(t, "acme-admin", "POST", "/v1/assets", map[string]any{"dataset_id": ds.str("id"), "name": "a.pdf", "content_type": "application/pdf",
		"classification": "internal", "tags": []string{}, "provenance": map[string]any{"source": "upload", "note": ""}})
	e.want(t, as, 201, "")
	for _, q := range []string{
		`CREATE FUNCTION bb.test_fail_grant_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
		   IF NEW.payload ->> 'action' = 'grant.create' THEN RAISE EXCEPTION 'injected audit failure'; END IF; RETURN NEW; END $$`,
		`CREATE TRIGGER test_fail_grant_audit BEFORE INSERT ON bb.outbox FOR EACH ROW EXECUTE FUNCTION bb.test_fail_grant_audit()`,
	} {
		if _, err := e.owner.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	r := e.do(t, "acme-admin", "POST", "/v1/assets/"+as.str("id")+"/grants", map[string]any{"membership_id": analyst, "actions": []string{"metadata"}})
	e.want(t, r, 503, "DEPENDENCY_UNAVAILABLE") // outcome unknown: the creation reached the ledger
	var gid string
	if err := e.ledger.Pool.QueryRow(ctx, `SELECT target_id::text FROM entries WHERE kind = 'grant.create' ORDER BY seq DESC LIMIT 1`).Scan(&gid); err != nil {
		t.Fatal(err)
	}
	if k := kindsOnly(e.ledgerKinds(t, gid)); len(k) != 2 || k[0] != "grant.create" || k[1] != "grant.revoke" {
		t.Fatalf("failed request's grant not abandoned: %v", k)
	}
	if _, err := e.owner.Exec(ctx, `DROP TRIGGER test_fail_grant_audit ON bb.outbox`); err != nil {
		t.Fatal(err)
	}
	e.reconcile(t)
	e.want(t, e.do(t, "acme-analyst", "GET", "/v1/assets/"+as.str("id"), nil), 404, "NOT_FOUND")
}
