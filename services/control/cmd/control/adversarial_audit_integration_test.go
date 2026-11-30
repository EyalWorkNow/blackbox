//go:build integration

package main

// Adversarial matrix (docs/security/adversarial-matrix.md), "unavailable audit service" for the
// Data Pool API: the audit store (bb.outbox, written in the request transaction) refuses writes.
// A privileged change must then not commit and must not reach the revocation ledger; once the
// audit store is back, the same change succeeds and is audited. Denials are logged but, while
// the audit store is down, NOT recorded (residual, asserted).

import (
	"context"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestAdversarialAuditUnavailable(t *testing.T) {
	e := setupE2E(t)
	ctx := context.Background()
	acme, acmeWS := e.provision(t, "acme", "acme-admin")
	analyst := e.addMember(t, acme, "acme-analyst", "member")
	ds := e.do(t, "acme-admin", "POST", "/v1/datasets", map[string]any{"workspace_id": acmeWS, "name": "Series A"})
	e.want(t, ds, 201, "")
	a := e.do(t, "acme-admin", "POST", "/v1/assets", map[string]any{"dataset_id": ds.str("id"), "name": "cap-table.pdf",
		"content_type": "application/pdf", "classification": "confidential", "tags": []string{}, "provenance": map[string]any{"source": "upload", "note": ""}})
	e.want(t, a, 201, "")
	g := e.do(t, "acme-admin", "POST", "/v1/assets/"+a.str("id")+"/grants", map[string]any{"membership_id": analyst, "actions": []string{"metadata"}})
	e.want(t, g, 201, "")
	gID := g.str("id")
	events := func() int { return len(e.outboxEvents(t, acme)) }
	visible := func() bool { return e.do(t, "acme-analyst", "GET", "/v1/assets/"+a.str("id"), nil).status == 200 }

	setAudit := func(on bool) {
		q := "REVOKE INSERT ON bb.outbox FROM " + pgx.Identifier{e.appRole}.Sanitize()
		if on {
			q = "GRANT INSERT ON bb.outbox TO " + pgx.Identifier{e.appRole}.Sanitize()
		}
		if _, err := e.owner.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}

	before := events()
	setAudit(false)
	t.Log("audit store DOWN: INSERT on bb.outbox revoked from the API role")

	r := e.do(t, "acme-admin", "POST", "/v1/grants/"+gID+"/revoke", nil)
	t.Logf("admin revokes a grant while audit is down -> HTTP %d %s; ledger %v; analyst still sees the asset: %v",
		r.status, r.str("code"), e.ledgerKinds(t, gID), visible())
	if r.status < 500 || !slices.Equal(kindsOnly(e.ledgerKinds(t, gID)), []string{"grant.create"}) || !visible() {
		t.Fatalf("UNAUDITED CHANGE: revoke while audit is down -> %d, ledger %v", r.status, e.ledgerKinds(t, gID))
	}
	r = e.do(t, "acme-admin", "POST", "/v1/datasets", map[string]any{"workspace_id": acmeWS, "name": "unaudited"})
	n := e.do(t, "acme-admin", "GET", "/v1/datasets", nil)
	t.Logf("admin creates a dataset while audit is down -> HTTP %d %s; datasets now %d", r.status, r.str("code"), len(n.items()))
	if r.status < 500 || len(n.items()) != 1 {
		t.Fatalf("UNAUDITED CHANGE: dataset create while audit is down -> %d, %d datasets", r.status, len(n.items()))
	}
	r = e.do(t, "acme-analyst", "POST", "/v1/assets/"+a.str("id")+"/grants", map[string]any{"membership_id": analyst, "actions": []string{"view"}})
	t.Logf("RESIDUAL: a refused mutation while audit is down -> HTTP %d %s (deny event only logged, not stored)", r.status, r.str("code"))
	if r.status != 403 {
		t.Fatalf("denied mutation while audit down: %d", r.status)
	}
	if got := events(); got != before {
		t.Fatalf("audit store changed while down: %d -> %d", before, got)
	}

	setAudit(true)
	r = e.do(t, "acme-admin", "POST", "/v1/grants/"+gID+"/revoke", nil)
	t.Logf("control: audit store back -> revoke HTTP %d; ledger %v; analyst sees the asset: %v; audit events %d -> %d",
		r.status, e.ledgerKinds(t, gID), visible(), before, events())
	if r.status != 200 || !slices.Equal(kindsOnly(e.ledgerKinds(t, gID)), []string{"grant.create", "grant.revoke"}) || visible() || events() != before+1 {
		t.Fatalf("control failed: %d ledger %v events %d", r.status, e.ledgerKinds(t, gID), events())
	}
}
