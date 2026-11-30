//go:build integration

package main

import (
	"context"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"
)

// Adversarial: a guest is revoked through the API, then the main database is
// restored from a backup taken BEFORE the revocation (the backup still holds
// the active grant). The pool API must fail closed on the restored database
// and, after reconciliation with the revocation ledger (which the restore did
// not roll back), the guest must still be revoked. Same-server restore into a
// new database (CREATE DATABASE ... TEMPLATE, then swap names).
func TestPoolRestoreReplaysGuestRevocation(t *testing.T) {
	e := setupE2E(t)
	ctx := context.Background()
	acme, ws := e.provision(t, "acme", "acme-admin")
	room := e.do(t, "acme-admin", "POST", "/v1/rooms", map[string]any{"workspace_id": ws, "name": "Seed room", "template": "empty", "nda_required": false})
	e.want(t, room, 201, "")
	roomID := room.str("id")
	e.want(t, e.do(t, "acme-admin", "POST", "/v1/rooms/"+roomID+"/publish", nil), 200, "")
	inv := e.do(t, "acme-admin", "POST", "/v1/rooms/"+roomID+"/invitations", map[string]any{"email": "investor-one@example.test", "expires_in_hours": 1})
	e.want(t, inv, 201, "")
	red := e.do(t, "investor-one", "POST", "/v1/invitations/redeem", map[string]any{"token": inv.str("token"), "accept_nda": false})
	e.want(t, red, 200, "")
	guest := red.str("membership_id")
	e.want(t, e.do(t, "investor-one", "GET", "/v1/rooms/"+roomID, nil), 200, "")

	var owner string
	if err := e.super.QueryRow(ctx, `SELECT datdba::regrole::text FROM pg_database WHERE datname = $1`, e.dbName).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	exec := func(q string) {
		t.Helper()
		if _, err := e.super.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	kick := func(dbn string) {
		exec(fmt.Sprintf(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '%s' AND pid <> pg_backend_pid()`, dbn))
		e.app.Reset()
		e.owner.Reset()
	}
	backup := e.dbName + "_bk"
	kick(e.dbName)
	exec(fmt.Sprintf(`CREATE DATABASE %s TEMPLATE %s OWNER %s`, backup, e.dbName, owner))

	// revocation after the backup
	rv := e.do(t, "acme-admin", "POST", "/v1/rooms/"+roomID+"/guests/"+guest+"/revoke", nil)
	e.want(t, rv, 200, "")
	e.want(t, e.do(t, "investor-one", "GET", "/v1/rooms/"+roomID, nil), 404, "NOT_FOUND")

	// RESTORE: the pre-revocation backup becomes the live database
	kick(e.dbName)
	exec(fmt.Sprintf(`ALTER DATABASE %s RENAME TO %s_old`, e.dbName, e.dbName))
	exec(fmt.Sprintf(`ALTER DATABASE %s RENAME TO %s`, backup, e.dbName))
	var resurrected bool
	if err := e.sc.InTenant(ctx, e.owner, acme, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM bb.grants WHERE room_id = $1 AND membership_id = $2 AND revoked_at IS NULL)`, roomID, guest).Scan(&resurrected)
	}); err != nil {
		t.Fatal(err)
	}
	if !resurrected {
		t.Fatal("test precondition: the restored database must hold the pre-revocation grant")
	}
	// fail closed until reconciled: the restored database has a new fingerprint
	e.want(t, e.do(t, "investor-one", "GET", "/v1/rooms/"+roomID, nil), 503, "DEPENDENCY_UNAVAILABLE")
	e.want(t, e.do(t, "acme-admin", "GET", "/v1/rooms/"+roomID, nil), 503, "DEPENDENCY_UNAVAILABLE")

	rep := e.reconcile(t)
	if rep.Applied < 1 {
		t.Fatalf("reconcile replayed nothing: %+v", rep)
	}
	e.want(t, e.do(t, "investor-one", "GET", "/v1/rooms/"+roomID, nil), 404, "NOT_FOUND") // still revoked
	e.want(t, e.do(t, "acme-admin", "GET", "/v1/rooms/"+roomID, nil), 200, "")            // positive control
	t.Logf("restore replay: %+v", rep)
}
