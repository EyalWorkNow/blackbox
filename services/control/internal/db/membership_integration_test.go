//go:build integration

package db

import (
	"context"
	"fmt"
	"testing"
)

// DATA-06 (review DATA-05 F2(a)): the membership → person binding is ledgered.

const memIss = "https://idp.test"

// mkMember creates an active membership of tenant for (memIss, sub).
func (l *lc) mkMember(t *testing.T, tenant, sub string) (mem string) {
	t.Helper()
	var sid string
	if err := l.app.Pool.QueryRow(context.Background(), `SELECT bb.resolve_subject($1, $2)::text`, memIss, sub).Scan(&sid); err != nil {
		t.Fatal(err)
	}
	l.query(t, tenant, []any{&mem}, `INSERT INTO bb.memberships(tenant_id,subject_id,role) VALUES($1,$2,'member') RETURNING id::text`, tenant, sid)
	return
}

// The attack of F2(a): a DBA re-points a membership to another person BEFORE
// an admin creates a grant for it. The grant's digest then binds the
// attacker's identity; the key-release decision must still deny the attacker.
func TestMembershipRepointBeforeGrant(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a := l.a
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}
	victimSub, attackerSub := "victim-"+randHex(4), "attacker-"+randHex(4)
	victim := l.mkMember(t, a.id, victimSub)
	var attacker string
	if err := l.app.Pool.QueryRow(ctx, `SELECT bb.resolve_subject($1, $2)::text`, memIss, attackerSub).Scan(&attacker); err != nil {
		t.Fatal(err)
	}
	// DBA (superuser, triggers off) re-points the victim's membership.
	l.asSuper(t, `ALTER TABLE bb.memberships DISABLE TRIGGER USER`,
		fmt.Sprintf(`UPDATE bb.memberships SET subject_id = '%s' WHERE id = '%s'`, attacker, victim),
		`ALTER TABLE bb.memberships ENABLE TRIGGER USER`)
	// An admin, believing the membership is the victim's, grants it access.
	asset := l.bareAsset(t, a)
	if _, err := l.app.CreateGrant(ctx, a.id, GrantSpec{Asset: asset, Membership: victim, Actions: []string{"view"}}); err != nil {
		t.Fatal(err)
	}
	if !l.dbOnly(t, a.id, asset, victim, "view") {
		t.Fatal("setup: the DB must allow on its own")
	}
	ok, err := l.app.AccessAllowedAs(ctx, a.id, memIss, attackerSub, asset, victim, "view")
	t.Logf("membership re-pointed before grant creation: DB alone ALLOW → AccessAllowedAs(attacker) allowed=%v err=%v", ok, err)
	if ok {
		t.Fatal("F2(a): membership re-pointed BEFORE grant creation: AccessAllowedAs(attacker) ALLOW")
	}
	if ok, _ := l.app.AccessAllowedAs(ctx, a.id, memIss, victimSub, asset, victim, "view"); ok {
		t.Fatal("the victim's identity must not be served by a grant bound to the attacker either")
	}
}
