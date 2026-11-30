//go:build integration

package main

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"testing"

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
