//go:build integration

package main

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/EyalWorkNow/blackbox/services/control/internal/pool"
	"github.com/jackc/pgx/v5"
)

// asSuper runs statements as the PostgreSQL superuser on the e2e database
// (RLS and triggers bypassable): a DBA.
func (e *e2e) asSuper(t *testing.T, stmts ...string) {
	t.Helper()
	ctx := context.Background()
	u, err := url.Parse(os.Getenv("BLACKBOX_TEST_PG_OWNER_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + e.dbName
	c, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	if err := pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
		for _, s := range stmts {
			if _, err := tx.Exec(ctx, s); err != nil {
				return fmt.Errorf("%s: %w", s, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Review of PR #33, finding 1 (HIGH): the API must not take a membership's
// authority from the main database alone. A membership forged, left pending
// or escalated by a DBA must not act (create grants, datasets, ...), because
// what it creates is then ledgered as legitimate.
func TestActorMustBeLedgered(t *testing.T) {
	e := setupE2E(t)
	acme, acmeWS := e.provision(t, "acme", "acme-admin")
	analyst := e.addMember(t, acme, "acme-analyst", "member")
	ds := e.do(t, "acme-admin", "POST", "/v1/datasets", map[string]any{"workspace_id": acmeWS, "name": "Series A", "description": "x"})
	e.want(t, ds, 201, "")
	mkAsset := func() string {
		t.Helper()
		r := e.do(t, "acme-admin", "POST", "/v1/assets", map[string]any{"dataset_id": ds.str("id"), "name": "cap-table.pdf",
			"content_type": "application/pdf", "classification": "confidential", "tags": []string{},
			"provenance": map[string]any{"source": "upload", "note": ""}})
		e.want(t, r, 201, "")
		return r.str("id")
	}
	grant := func(user, asset string) resp {
		return e.do(t, user, "POST", "/v1/assets/"+asset+"/grants", map[string]any{"membership_id": analyst, "actions": []string{"view"}})
	}
	// positive control: the ledgered owner can grant
	e.want(t, grant("acme-admin", mkAsset()), 201, "")

	t.Run("owner membership forged by the DBA (inserted, then marked created)", func(t *testing.T) {
		sid := e.subject(t, "outsider")
		e.asSuper(t, fmt.Sprintf(`INSERT INTO bb.memberships(tenant_id,subject_id,role) VALUES('%s','%s','owner')`, acme, sid),
			fmt.Sprintf(`UPDATE bb.memberships SET created_seq = 1, version = version + 1 WHERE subject_id = '%s'`, sid))
		e.want(t, grant("outsider", mkAsset()), 403, "ACCESS_DENIED")
		e.want(t, e.do(t, "outsider", "POST", "/v1/datasets", map[string]any{"workspace_id": acmeWS, "name": "evil", "description": "x"}), 403, "ACCESS_DENIED")
	})

	t.Run("pending owner membership inserted by the schema owner", func(t *testing.T) {
		e.asSuper(t, fmt.Sprintf(`INSERT INTO bb.memberships(tenant_id,subject_id,role) VALUES('%s','%s','owner')`, acme, e.subject(t, "investor-two")))
		e.want(t, e.do(t, "investor-two", "GET", "/v1/datasets", nil), 403, "ACCESS_DENIED")
		e.want(t, grant("investor-two", mkAsset()), 403, "ACCESS_DENIED")
	})

	t.Run("ledgered member escalated to admin by the DBA", func(t *testing.T) {
		e.want(t, grant("acme-analyst", mkAsset()), 403, "ACCESS_DENIED") // control: a member cannot grant
		e.asSuper(t, `ALTER TABLE bb.memberships DISABLE TRIGGER USER`,
			fmt.Sprintf(`UPDATE bb.memberships SET role = 'admin' WHERE id = '%s'`, analyst),
			`ALTER TABLE bb.memberships ENABLE TRIGGER USER`)
		e.want(t, grant("acme-analyst", mkAsset()), 403, "ACCESS_DENIED")
	})
}

// Review of PR #33, finding 2: upgrade tooling. A pre-0009 tenant's
// memberships are not effective until adopted from a reviewed list; the window
// then closes for good. A legacy guest re-redeeming an invitation before
// adoption gets a clear CONFLICT, not an internal error.
func TestLegacyAdoptionTooling(t *testing.T) {
	e := setupE2E(t)
	ctx := context.Background()
	lookup := func(k string) (string, bool) { v, ok := e.opEnv[k]; return v, ok }
	// A tenant as it existed before 0009: rows inserted by the owner, listed in the legacy set.
	tenant, ws := randUUID(), ""
	admin, guest := e.subject(t, "outsider"), e.subject(t, "investor-one")
	e.asSuper(t, fmt.Sprintf(`INSERT INTO bb.tenants(id,slug,product) VALUES('%s','legacyco','data_pool')`, tenant),
		fmt.Sprintf(`INSERT INTO bb.workspaces(tenant_id,name) VALUES('%s','main')`, tenant),
		fmt.Sprintf(`INSERT INTO bb.memberships(tenant_id,subject_id,role) VALUES('%[1]s','%[2]s','owner'),('%[1]s','%[3]s','guest')`, tenant, admin, guest),
		`ALTER TABLE bb.membership_legacy_ids DISABLE TRIGGER USER`,
		fmt.Sprintf(`INSERT INTO bb.membership_legacy_ids SELECT tenant_id, id FROM bb.memberships WHERE tenant_id = '%s'`, tenant),
		`ALTER TABLE bb.membership_legacy_ids ENABLE TRIGGER USER`)
	if err := e.sc.InTenant(ctx, e.owner, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id::text FROM bb.workspaces`).Scan(&ws)
	}); err != nil {
		t.Fatal(err)
	}
	memOf := func(sid string) (id string) {
		if err := e.sc.InTenant(ctx, e.owner, tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT id::text FROM bb.memberships WHERE subject_id = $1`, sid).Scan(&id)
		}); err != nil {
			t.Fatal(err)
		}
		return
	}
	hdr := []string{pool.TenantHeader, tenant}
	e.want(t, e.do(t, "outsider", "GET", "/v1/datasets", nil, hdr...), 403, "ACCESS_DENIED") // not adopted: no authority

	list := t.TempDir() + "/reviewed.txt"
	if err := os.WriteFile(list, []byte("# reviewed by ops\n"+memOf(admin)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := adoptCmd(ctx, []string{"-kind", "membership", "-tenant", tenant, "-list", list}, lookup, &out); err != nil {
		t.Fatalf("adopt: %v\n%s", err, out.String())
	}
	t.Logf("control adopt: %s", strings.TrimSpace(out.String()))
	e.want(t, e.do(t, "outsider", "GET", "/v1/datasets", nil, hdr...), 200, "")

	// legacy guest, not adopted, redeems a new invitation: clear CONFLICT
	room := e.do(t, "outsider", "POST", "/v1/rooms", map[string]any{"workspace_id": ws, "name": "r", "template": "empty", "nda_required": false}, hdr...)
	e.want(t, room, 201, "")
	// invitation.create requires a recent MFA (step-up, DATAPOOL-UI): same person, MFA token
	inv := e.do(t, "outsider+mfa", "POST", "/v1/rooms/"+room.str("id")+"/invitations", map[string]any{"email": "investor-one@example.test", "expires_in_hours": 72}, hdr...)
	e.want(t, inv, 201, "")
	e.want(t, e.do(t, "investor-one", "POST", "/v1/invitations/redeem", map[string]any{"token": inv.str("token"), "accept_nda": true}), 409, "CONFLICT")

	out.Reset()
	if err := closeAdoptionCmd(ctx, []string{"-kind", "membership", "-tenant", tenant}, lookup, &out); err != nil {
		t.Fatal(err)
	}
	t.Logf("control close-adoption: %s", strings.TrimSpace(out.String()))
	if err := os.WriteFile(list, []byte(memOf(guest)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := adoptCmd(ctx, []string{"-kind", "membership", "-tenant", tenant, "-list", list}, lookup, &out); err == nil || !strings.Contains(out.String(), "FAILED") {
		t.Fatalf("adoption after close must fail: %v %s", err, out.String())
	}
	for name, args := range map[string][]string{
		"bad kind":   {"-kind", "device", "-tenant", tenant, "-list", list},
		"bad tenant": {"-kind", "grant", "-tenant", "ACME", "-list", list},
		"no list":    {"-kind", "grant", "-tenant", tenant, "-list", t.TempDir() + "/missing"},
	} {
		if err := adoptCmd(ctx, args, lookup, io.Discard); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := os.WriteFile(list, []byte("not-a-uuid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := adoptCmd(ctx, []string{"-kind", "grant", "-tenant", tenant, "-list", list}, lookup, io.Discard); err == nil {
		t.Error("malformed list accepted")
	}
}
