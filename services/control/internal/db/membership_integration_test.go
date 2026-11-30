//go:build integration

package db

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/jackc/pgx/v5"
)

// DATA-06 (review DATA-05 F2(a)): the membership → person binding is ledgered.

const memIss = "https://idp.test"

// mkMember creates an active, ledgered membership of tenant for (memIss, sub)
// (Lifecycle.CreateMembership; DATA-06).
func (l *lc) mkMember(t *testing.T, tenant, sub string) string {
	t.Helper()
	mem, err := l.app.CreateMembership(context.Background(), tenant, MembershipSpec{Issuer: memIss, Subject: sub, Role: "member"})
	if err != nil {
		t.Fatal(err)
	}
	return mem
}

// markMemberLegacy makes a pending membership look as if it existed before
// migration 0009 (TestMembershipLegacyMigration covers the real path).
func (l *lc) markMemberLegacy(t *testing.T, mem string) {
	t.Helper()
	l.asSuper(t, `ALTER TABLE bb.membership_legacy_ids DISABLE TRIGGER USER`,
		fmt.Sprintf(`INSERT INTO bb.membership_legacy_ids SELECT tenant_id, id FROM bb.memberships WHERE id = '%s' AND created_seq IS NULL`, mem),
		`ALTER TABLE bb.membership_legacy_ids ENABLE TRIGGER USER`)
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
	if err != nil {
		t.Fatalf("the decision must answer (deny), not fail: %v", err)
	}
	if ok {
		t.Fatal("F2(a): membership re-pointed BEFORE grant creation: AccessAllowedAs(attacker) ALLOW")
	}
	if ok, err := l.app.AccessAllowedAs(ctx, a.id, memIss, victimSub, asset, victim, "view"); ok || err != nil {
		t.Fatalf("the victim's identity must not be served by a grant bound to the attacker either (%v %v)", ok, err)
	}
	// Positive control in the same database and ledger: an untampered member is served.
	cs := "control-" + randHex(4)
	cm := l.mkMember(t, a.id, cs)
	casset := l.bareAsset(t, a)
	if _, err := l.app.CreateGrant(ctx, a.id, GrantSpec{Asset: casset, Membership: cm, Actions: []string{"view"}}); err != nil {
		t.Fatal(err)
	}
	if ok, err := l.app.AccessAllowedAs(ctx, a.id, memIss, cs, casset, cm, "view"); !ok || err != nil {
		t.Fatalf("positive control: untampered member must be allowed (%v %v)", ok, err)
	}
}

// asAllowed is AccessAllowedAs for (memIss, sub); errors fail the test.
func (l *lc) asAllowed(t *testing.T, tenant, sub, asset, mem string) bool {
	t.Helper()
	ok, err := l.app.AccessAllowedAs(context.Background(), tenant, memIss, sub, asset, mem, "view")
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

// fresh reconciles, so decisions are not refused as stale (max_staleness).
func (l *lc) fresh(t *testing.T) {
	t.Helper()
	if _, err := l.rec.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// subjectID resolves (memIss, sub) to its bb.subjects id.
func (l *lc) subjectID(t *testing.T, sub string) (id string) {
	t.Helper()
	if err := l.app.Pool.QueryRow(context.Background(), `SELECT bb.resolve_subject($1, $2)::text`, memIss, sub).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return
}

// kindCount counts ledger entries of kind (all tenants).
func (l *lc) kindCount(t *testing.T, kind string) (n int) {
	t.Helper()
	all, err := l.ledger.Since(context.Background(), 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range all {
		if e.Kind == kind {
			n++
		}
	}
	return
}

// Each case first shows the tampered main DB allowing on its own (where
// meaningful), then the decision denying.
func TestMembershipTampering(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a := l.a
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}
	grant := func(tenant tenantRows, mem string) string {
		t.Helper()
		asset := l.bareAsset(t, tenant)
		if _, err := l.app.CreateGrant(ctx, tenant.id, GrantSpec{Asset: asset, Membership: mem, Actions: []string{"view"}}); err != nil {
			t.Fatal(err)
		}
		return asset
	}

	t.Run("subject edited before grant creation", func(t *testing.T) {
		vs := "victim-" + randHex(4)
		victim := l.mkMember(t, a.id, vs)
		as := "attacker-" + randHex(4)
		l.asSuper(t, fmt.Sprintf(`UPDATE bb.subjects SET subject = '%s' WHERE id = (SELECT subject_id FROM bb.memberships WHERE id = '%s')`, as, victim))
		asset := grant(a, victim)
		if !l.dbOnly(t, a.id, asset, victim, "view") {
			t.Fatal("setup: DB alone must allow")
		}
		if l.asAllowed(t, a.id, as, asset, victim) || l.decide(t, a.id, asset, victim, "view") || l.asAllowed(t, a.id, vs, asset, victim) {
			t.Fatal("EDITED subject before grant creation: a key release was allowed")
		}
		t.Log("bb.subjects edited before grant creation: DB alone ALLOW → AccessAllowedAs(attacker) DENY, AccessAllowed DENY")
	})

	t.Run("membership forged by the DBA, then granted by an admin", func(t *testing.T) {
		as := "attacker-" + randHex(4)
		sid := l.subjectID(t, as)
		var forged string
		l.asSuper(t, `ALTER TABLE bb.memberships DISABLE TRIGGER USER`,
			fmt.Sprintf(`INSERT INTO bb.memberships(tenant_id,subject_id,role,created_seq) VALUES('%s','%s','member',1)`, a.id, sid),
			`ALTER TABLE bb.memberships ENABLE TRIGGER USER`)
		l.query(t, a.id, []any{&forged}, `SELECT id::text FROM bb.memberships WHERE subject_id = $1`, sid)
		asset := grant(a, forged) // the admin is fooled: stage_grant sees created_seq
		if !l.dbOnly(t, a.id, asset, forged, "view") {
			t.Fatal("setup: DB alone must allow")
		}
		if l.asAllowed(t, a.id, as, asset, forged) || l.decide(t, a.id, asset, forged, "view") {
			t.Fatal("FORGED membership authorized a key release")
		}
		t.Log("membership row forged (created_seq set) + legit grant: DB alone ALLOW → decision DENY (no membership.create)")
	})

	t.Run("role changed by the DBA after creation", func(t *testing.T) {
		s := "member-" + randHex(4)
		m := l.mkMember(t, a.id, s)
		asset := grant(a, m)
		if !l.asAllowed(t, a.id, s, asset, m) {
			t.Fatal("control: the member is allowed")
		}
		l.asSuper(t, `ALTER TABLE bb.memberships DISABLE TRIGGER USER`,
			fmt.Sprintf(`UPDATE bb.memberships SET role = 'owner' WHERE id = '%s'`, m), `ALTER TABLE bb.memberships ENABLE TRIGGER USER`)
		if !l.dbOnly(t, a.id, asset, m, "view") || l.asAllowed(t, a.id, s, asset, m) {
			t.Fatal("role escalated in the DB: the decision must deny (fail closed)")
		}
		t.Log("role escalated by the DBA: DB alone ALLOW → decision DENY")
	})

	t.Run("re-pointed after creation (AccessAllowed and AccessAllowedAs)", func(t *testing.T) {
		vs, as := "victim-"+randHex(4), "attacker-"+randHex(4)
		m := l.mkMember(t, a.id, vs)
		asset := grant(a, m)
		l.asSuper(t, `ALTER TABLE bb.memberships DISABLE TRIGGER USER`,
			fmt.Sprintf(`UPDATE bb.memberships SET subject_id = '%s' WHERE id = '%s'`, l.subjectID(t, as), m), `ALTER TABLE bb.memberships ENABLE TRIGGER USER`)
		if l.asAllowed(t, a.id, as, asset, m) || l.decide(t, a.id, asset, m, "view") {
			t.Fatal("RE-POINTED membership served another person")
		}
	})

	t.Run("tenant-B row reusing tenant A's membership id", func(t *testing.T) {
		b := l.b
		s := "shared-" + randHex(4)
		m := l.mkMember(t, a.id, s)
		l.asSuper(t, `ALTER TABLE bb.memberships DISABLE TRIGGER USER`,
			fmt.Sprintf(`INSERT INTO bb.memberships(tenant_id,id,subject_id,role,created_seq) VALUES('%s','%s','%s','member',1)`, b.id, m, l.subjectID(t, s)),
			`ALTER TABLE bb.memberships ENABLE TRIGGER USER`)
		asset := grant(b, m)
		if !l.dbOnly(t, b.id, asset, m, "view") {
			t.Fatal("setup: DB alone must allow in B")
		}
		if l.asAllowed(t, b.id, s, asset, m) {
			t.Fatal("a tenant-B row borrowed tenant A's membership creation")
		}
		t.Log("tenant-B row with tenant A's membership id: DB alone ALLOW → DENY (A's fact is foreign to B)")
	})
}

func TestMembershipLifecycle(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a, b := l.a, l.b
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}

	t.Run("create: one entry, SQL digest = Go digest, effective", func(t *testing.T) {
		s := "alice-" + randHex(4)
		m := l.mkMember(t, a.id, s)
		f := l.facts(t, m)
		var sqlD string
		var seq int64
		l.query(t, a.id, []any{&sqlD, &seq}, `SELECT bb.membership_row_digest($1), created_seq FROM bb.memberships WHERE id = $1`, m)
		var kat string
		l.query(t, a.id, []any{&kat}, `SELECT bb.membership_digest('00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000002', 'https://idp.test', 'alice', 'member')`)
		if kat != membershipKAT {
			t.Fatalf("SQL known-answer vector: got %s want %s", kat, membershipKAT)
		}
		if len(f) != 1 || f[0].Kind != ledger.MembershipCreate || f[0].Detail != sqlD || sqlD != membershipDigest(a.id, m, memIss, s, "member") || seq != f[0].Seq {
			t.Fatalf("facts %+v sql %s seq %d", f, sqlD, seq)
		}
	})

	t.Run("direct writes are refused or never effective", func(t *testing.T) {
		ds := "direct-" + randHex(4)
		sid := l.subjectID(t, ds)
		err := l.sc.InTenant(ctx, l.appPool, a.id, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO bb.memberships(tenant_id,subject_id,role) VALUES($1,$2,'member')`, a.id, sid)
			return err
		})
		if pgCode(err) != "42501" {
			t.Fatalf("app INSERT into bb.memberships: want 42501, got %v", err)
		}
		var pending string
		l.query(t, a.id, []any{&pending}, `INSERT INTO bb.memberships(tenant_id,subject_id,role,created_seq) VALUES($1,$2,'member',7) RETURNING id::text`, a.id, sid)
		var seq *int64
		l.query(t, a.id, []any{&seq}, `SELECT created_seq FROM bb.memberships WHERE id = $1`, pending)
		if seq != nil {
			t.Fatal("an owner INSERT must be pending whatever created_seq it names")
		}
		_, err = l.app.CreateGrant(ctx, a.id, GrantSpec{Asset: l.bareAsset(t, a), Membership: pending, Actions: []string{"view"}})
		if !errors.Is(err, ErrWrongState) {
			t.Fatalf("grant for a pending membership: want ErrWrongState before the ledger, got %v", err)
		}
		if _, err := l.app.AdoptMembership(ctx, a.id, pending); err == nil {
			t.Fatal("a post-0009 pending row must not be adoptable")
		}
		if _, err := l.owner.AdoptMembership(ctx, a.id, pending); err == nil {
			t.Fatal("a post-0009 pending row must not be adoptable by the owner either")
		}
		// staged in another transaction: refused before the ledger
		// (with the row's true digest: only the staging-transaction rule refuses it)
		if _, err := l.app.Op(ctx, a.id, ledger.MembershipCreate, pending, membershipDigest(a.id, pending, memIss, ds, "member")); err == nil {
			t.Fatal("membership.create for a row staged elsewhere must be refused")
		}
		if n := len(l.facts(t, pending)); n != 0 {
			t.Fatalf("refused operations reached the ledger: %d entries", n)
		}
		m := l.mkMember(t, a.id, "imm-"+randHex(4))
		other := l.subjectID(t, "other-"+randHex(4))
		for name, q := range map[string]string{
			"owner re-points subject_id": fmt.Sprintf(`UPDATE bb.memberships SET subject_id = '%s', version = version + 1 WHERE id = '%s'`, other, m),
			"owner changes role":         fmt.Sprintf(`UPDATE bb.memberships SET role = 'owner', version = version + 1 WHERE id = '%s'`, m),
			"owner rewrites created_seq": fmt.Sprintf(`UPDATE bb.memberships SET created_seq = created_seq + 1, version = version + 1 WHERE id = '%s'`, m),
			"owner rewrites staged_xact": fmt.Sprintf(`UPDATE bb.memberships SET staged_xact = NULL, version = version + 1 WHERE id = '%s'`, m),
		} {
			err := l.sc.InTenant(ctx, l.owner.Pool, a.id, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, q); return err })
			if pgCode(err) != "42501" {
				t.Errorf("%s: want 42501, got %v", name, err)
			}
		}
		err = l.sc.InTenant(ctx, l.appPool, a.id, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE bb.memberships SET subject_id = $2, version = version + 1 WHERE id = $1`, m, other)
			return err
		})
		if pgCode(err) != "42501" {
			t.Errorf("app re-points subject_id: want 42501, got %v", err)
		}
	})

	t.Run("refusals before the ledger: duplicate person, inactive tenant, bad role, wrong identity", func(t *testing.T) {
		s := "dup-" + randHex(4)
		l.mkMember(t, a.id, s)
		before := l.kindCount(t, ledger.MembershipCreate)
		if _, err := l.app.CreateMembership(ctx, a.id, MembershipSpec{Issuer: memIss, Subject: s, Role: "member"}); err == nil || errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("replayed creation for the same person: %v", err)
		}
		if _, err := l.app.CreateMembership(ctx, a.id, MembershipSpec{Issuer: memIss, Subject: "r-" + randHex(4), Role: "superuser"}); err == nil {
			t.Fatal("invalid role accepted")
		}
		if _, err := l.app.CreateMembership(ctx, a.id, MembershipSpec{Issuer: memIss, Subject: "", Role: "member"}); err == nil {
			t.Fatal("empty subject accepted")
		}
		// the row names a different person than the caller asked for (a replaced
		// bb.stage_membership): refused in Go before the ledger
		err := l.sc.InTenant(ctx, l.appPool, a.id, func(tx pgx.Tx) error {
			var id string
			if err := tx.QueryRow(ctx, `SELECT membership_id::text FROM bb.stage_membership($1, $2, 'member', NULL)`, memIss, "real-"+randHex(4)).Scan(&id); err != nil {
				return err
			}
			_, err := l.app.LedgerStagedMembershipTx(ctx, tx, a.id, id, memIss, "intended-person", "member")
			return err
		})
		if err == nil || errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("membership naming another person was ledgered: %v", err)
		}
		if after := l.kindCount(t, ledger.MembershipCreate); after != before {
			t.Fatalf("refused creations reached the ledger: %d → %d", before, after)
		}
	})

	t.Run("cross-tenant references", func(t *testing.T) {
		m := l.mkMember(t, a.id, "xt-"+randHex(4))
		n := len(l.facts(t, m))
		if _, err := l.app.Op(ctx, b.id, ledger.MembershipCreate, m, membershipDigest(b.id, m, memIss, "x", "member")); !errors.Is(err, ErrNotFound) {
			t.Fatalf("membership.create of A's membership in B: want ErrNotFound, got %v", err)
		}
		err := l.sc.InTenant(ctx, l.appPool, b.id, func(tx pgx.Tx) error {
			_, err := l.app.LedgerStagedMembershipTx(ctx, tx, b.id, m, memIss, "x", "")
			return err
		})
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("LedgerStagedMembershipTx of A's membership in B: %v", err)
		}
		if _, err := l.app.CreateGrant(ctx, b.id, GrantSpec{Asset: b.asset, Membership: m, Actions: []string{"view"}}); err == nil {
			t.Fatal("grant in B for A's member")
		}
		if _, err := l.owner.AdoptMembership(ctx, b.id, m); err == nil {
			t.Fatal("adoption of A's membership in B")
		}
		if len(l.facts(t, m)) != n {
			t.Fatal("cross-tenant attempts reached the ledger")
		}
	})

	t.Run("stale receipt replayed: skipped", func(t *testing.T) {
		m := l.mkMember(t, a.id, "rp-"+randHex(4))
		e := l.facts(t, m)[0]
		var res string
		if err := l.sc.InTenant(ctx, l.appPool, a.id, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT bb.apply_entry($1, $2, $3, $4, $5, $6, 'live')`, e.Seq, e.Kind, e.TargetID, e.Detail, e.At, e.MAC).Scan(&res)
		}); err != nil || res != "skipped" {
			t.Fatalf("replayed receipt: %q %v", res, err)
		}
	})

	t.Run("outcome unknown on create: abandoned; a rebuilt row is denied", func(t *testing.T) {
		l.fresh(t) // the suite is slow on this host: keep the authorization state within max_staleness
		lf := l.app
		lf.afterAppend = failing
		s := "lost-" + randHex(4)
		_, err := lf.CreateMembership(ctx, a.id, MembershipSpec{Issuer: memIss, Subject: s, Role: "member"})
		if !errors.Is(err, ErrOutcomeUnknown) || !strings.Contains(err.Error(), "abandoned") {
			t.Fatalf("want ErrOutcomeUnknown + abandoned, got %v", err)
		}
		all, _ := l.ledger.Since(ctx, 0, nil)
		c, r := all[len(all)-2], all[len(all)-1]
		if c.Kind != ledger.MembershipCreate || r.Kind != ledger.MembershipState || r.Detail != "removed" || r.TargetID != c.TargetID {
			t.Fatalf("want create then removed for the same id: %+v %+v", c, r)
		}
		l.asSuper(t, `ALTER TABLE bb.memberships DISABLE TRIGGER USER`,
			fmt.Sprintf(`INSERT INTO bb.memberships(tenant_id,id,subject_id,role,created_seq) VALUES('%s','%s','%s','member',%d)`, a.id, c.TargetID, l.subjectID(t, s), c.Seq),
			`ALTER TABLE bb.memberships ENABLE TRIGGER USER`)
		asset := l.bareAsset(t, a)
		if _, err := l.app.CreateGrant(ctx, a.id, GrantSpec{Asset: asset, Membership: c.TargetID, Actions: []string{"view"}}); err != nil {
			t.Fatal(err)
		}
		if !l.dbOnly(t, a.id, asset, c.TargetID, "view") || l.asAllowed(t, a.id, s, asset, c.TargetID) {
			t.Fatal("abandoned membership rebuilt by a DBA must be denied")
		}
	})

	t.Run("caller rolls back after CreateMembershipTx: AbandonMembership denies a rebuild", func(t *testing.T) {
		l.fresh(t) // the suite is slow on this host: keep the authorization state within max_staleness
		s := "rb-" + randHex(4)
		var id string
		err := l.sc.InTenant(ctx, l.appPool, a.id, func(tx pgx.Tx) (err error) {
			if id, err = l.app.CreateMembershipTx(ctx, tx, a.id, MembershipSpec{Issuer: memIss, Subject: s, Role: "member"}); err != nil {
				return err
			}
			return errors.New("caller fails after the append")
		})
		if err == nil || id == "" {
			t.Fatal("setup")
		}
		if err := l.app.AbandonMembership(ctx, a.id, id); err != nil {
			t.Fatal(err)
		}
		l.asSuper(t, `ALTER TABLE bb.memberships DISABLE TRIGGER USER`,
			fmt.Sprintf(`INSERT INTO bb.memberships(tenant_id,id,subject_id,role,created_seq) VALUES('%s','%s','%s','member',1)`, a.id, id, l.subjectID(t, s)),
			`ALTER TABLE bb.memberships ENABLE TRIGGER USER`)
		asset := l.bareAsset(t, a)
		if _, err := l.app.CreateGrant(ctx, a.id, GrantSpec{Asset: asset, Membership: id, Actions: []string{"view"}}); err != nil {
			t.Fatal(err)
		}
		if l.asAllowed(t, a.id, s, asset, id) {
			t.Fatal("abandoned membership allowed")
		}
	})

	t.Run("isolation levels: creation inside REPEATABLE READ and SERIALIZABLE callers", func(t *testing.T) {
		l.fresh(t) // the suite is slow on this host: keep the authorization state within max_staleness
		for _, iso := range []pgx.TxIsoLevel{pgx.RepeatableRead, pgx.Serializable} {
			s := "iso-" + randHex(4)
			var id string
			err := pgx.BeginTxFunc(ctx, l.appPool, pgx.TxOptions{IsoLevel: iso}, func(tx pgx.Tx) (err error) {
				if err := l.sc.BindTenant(ctx, tx, a.id); err != nil {
					return err
				}
				id, err = l.app.CreateMembershipTx(ctx, tx, a.id, MembershipSpec{Issuer: memIss, Subject: s, Role: "member"})
				return err
			})
			if err != nil {
				t.Fatalf("%s: %v", iso, err)
			}
			asset := l.bareAsset(t, a)
			if _, err := l.app.CreateGrant(ctx, a.id, GrantSpec{Asset: asset, Membership: id, Actions: []string{"view"}}); err != nil {
				t.Fatal(err)
			}
			if !l.asAllowed(t, a.id, s, asset, id) {
				t.Fatalf("%s: created membership must be effective", iso)
			}
		}
	})

	t.Run("races: same person ×8 → one membership, one entry; create vs offboarding", func(t *testing.T) {
		s := "race-" + randHex(4)
		before := l.kindCount(t, ledger.MembershipCreate)
		var wg sync.WaitGroup
		var mu sync.Mutex
		ok := 0
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := l.app.CreateMembership(ctx, a.id, MembershipSpec{Issuer: memIss, Subject: s, Role: "member"}); err == nil {
					mu.Lock()
					ok++
					mu.Unlock()
				} else if errors.Is(err, ErrOutcomeUnknown) {
					t.Errorf("unexpected unknown outcome: %v", err)
				}
			}()
		}
		wg.Wait()
		if after := l.kindCount(t, ledger.MembershipCreate); ok != 1 || after-before != 1 {
			t.Fatalf("8 concurrent creations of one person: %d succeeded, %d entries", ok, after-before)
		}
		outcomes := map[string]int{}
		for i := range 4 {
			tn := l.fixture.seed(t, fmt.Sprintf("race-%d-%s", i, randHex(3)))
			var cErr, oErr error
			var id string
			var w sync.WaitGroup
			w.Add(2)
			go func() {
				defer w.Done()
				id, cErr = l.app.CreateMembership(ctx, tn.id, MembershipSpec{Issuer: memIss, Subject: "o-" + randHex(4), Role: "member"})
			}()
			go func() {
				defer w.Done()
				if i%2 == 0 { // let the creation start first in half of the races
					time.Sleep(time.Duration(50*(i+1)) * time.Millisecond)
				}
				oErr = l.owner.Offboard(ctx, tn.id)
			}()
			w.Wait()
			if oErr != nil {
				t.Fatal(oErr)
			}
			if cErr == nil {
				var st string
				l.query(t, tn.id, []any{&st}, `SELECT status FROM bb.memberships WHERE id = $1`, id)
				if st != "removed" {
					t.Fatalf("membership created around offboarding is %s", st)
				}
				outcomes["created first, removed by offboarding"]++
			} else {
				outcomes["refused (tenant not active)"]++
			}
		}
		t.Logf("create vs offboard: %v", outcomes)
	})
}

// Legacy memberships: adoption, the window, and its closing.
func TestMembershipAdoption(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a := l.a
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}
	legacy := func(sub string) string {
		var m string
		l.query(t, a.id, []any{&m}, `INSERT INTO bb.memberships(tenant_id,subject_id,role) VALUES($1,$2,'member') RETURNING id::text`, a.id, l.subjectID(t, sub))
		l.markMemberLegacy(t, m)
		return m
	}
	s := "legacy-" + randHex(4)
	m := legacy(s)
	if _, err := l.owner.AdoptMembership(ctx, a.id, m); err != nil {
		t.Fatal(err)
	}
	asset := l.bareAsset(t, a)
	if _, err := l.app.CreateGrant(ctx, a.id, GrantSpec{Asset: asset, Membership: m, Actions: []string{"view"}}); err != nil {
		t.Fatal(err)
	}
	if !l.asAllowed(t, a.id, s, asset, m) || l.asAllowed(t, a.id, "someone-else", asset, m) {
		t.Fatal("adopted legacy membership serves exactly its person")
	}
	gone := legacy("gone-" + randHex(4))
	if _, err := l.app.SetMembershipStatus(ctx, a.id, gone, "removed"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.owner.AdoptMembership(ctx, a.id, gone); !errors.Is(err, ErrWrongState) {
		t.Fatalf("removed legacy membership: want ErrWrongState, got %v", err)
	}
	if _, err := l.app.CloseMembershipAdoption(ctx, a.id); err == nil {
		t.Fatal("the app must not close the window (privileged)")
	}
	late := legacy("late-" + randHex(4))
	if _, err := l.owner.CloseMembershipAdoption(ctx, a.id); err != nil {
		t.Fatal(err)
	}
	n := len(l.facts(t, late))
	if _, err := l.owner.AdoptMembership(ctx, a.id, late); !errors.Is(err, ErrWrongState) || len(l.facts(t, late)) != n {
		t.Fatalf("adoption after close must be refused before the ledger: %v", err)
	}
	// the superuser reopens the window in the DB and adopts: the ledger still denies
	l.asSuper(t, `ALTER TABLE bb.tenants DISABLE TRIGGER USER`,
		fmt.Sprintf(`UPDATE bb.tenants SET membership_adoption_closed_seq = NULL WHERE id = '%s'`, a.id), `ALTER TABLE bb.tenants ENABLE TRIGGER USER`)
	if _, err := l.owner.AdoptMembership(ctx, a.id, late); err != nil {
		t.Fatalf("setup: reopened window: %v", err)
	}
	la := l.bareAsset(t, a)
	if _, err := l.app.CreateGrant(ctx, a.id, GrantSpec{Asset: la, Membership: late, Actions: []string{"view"}}); err != nil {
		t.Fatal(err)
	}
	var ls string
	l.query(t, a.id, []any{&ls}, `SELECT s.subject FROM bb.memberships m JOIN bb.subjects s ON s.id = m.subject_id WHERE m.id = $1`, late)
	if !l.dbOnly(t, a.id, la, late, "view") || l.asAllowed(t, a.id, ls, la, late) {
		t.Fatal("adoption recorded after the window closed must never authorize")
	}
	t.Log("window reopened in the DB by the superuser + adoption: DB alone ALLOW → decision DENY")
}

// The real migration path: memberships that exist when 0009 runs become
// legacy; later inserts never are; the set is unwritable (triggers on).
func TestMembershipLegacyMigration(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	owner, pass, dbn := "bb_mlm_"+randHex(4), randHex(16), "bb_mlm_"+randHex(6)
	mustExec(t, f.super, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS", owner, pass))
	mustExec(t, f.super, fmt.Sprintf("CREATE DATABASE %s OWNER %s", dbn, owner))
	f.extra = append(f.extra, owner)
	t.Cleanup(func() { _, _ = f.super.Exec(ctx, "DROP DATABASE IF EXISTS "+dbn+" WITH (FORCE)") })
	oc, err := pgx.Connect(ctx, withUser(t, f.dsn, dbn, owner, pass, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer oc.Close(ctx)
	if _, err := oc.Exec(ctx, `CREATE TABLE public.bb_schema_migrations (name text PRIMARY KEY, sha256 text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	names, _ := fs.Glob(migrations, "migrations/*.sql")
	sort.Strings(names)
	for _, n := range names {
		if n >= "migrations/0009" {
			break
		}
		sql, _ := migrations.ReadFile(n)
		sum := sha256.Sum256(sql)
		if _, err := oc.Exec(ctx, string(sql)); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		if _, err := oc.Exec(ctx, `INSERT INTO public.bb_schema_migrations(name, sha256) VALUES ($1, $2)`, n, hex.EncodeToString(sum[:])); err != nil {
			t.Fatal(err)
		}
	}
	sc, err := pgx.Connect(ctx, onDB(t, f.dsn, dbn))
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close(ctx)
	insert := func() (id string) {
		t.Helper()
		if err := sc.QueryRow(ctx, `WITH t AS (INSERT INTO bb.tenants(id,slug,product) VALUES(gen_random_uuid(),'ml-'||substr(md5(random()::text),1,8),'data_pool') RETURNING id),
			s AS (INSERT INTO bb.subjects(issuer,subject) VALUES('https://idp.test', md5(random()::text)) RETURNING id)
			INSERT INTO bb.memberships(tenant_id,subject_id,role) SELECT t.id, s.id, 'owner' FROM t, s RETURNING id::text`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return
	}
	pre := insert()
	if err := Migrate(ctx, oc); err != nil {
		t.Fatal(err)
	}
	post := insert() // superuser, triggers on
	var preL, postL, prePending, postPending bool
	if err := sc.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM bb.membership_legacy_ids WHERE membership_id=$1), EXISTS (SELECT 1 FROM bb.membership_legacy_ids WHERE membership_id=$2),
		(SELECT created_seq IS NULL FROM bb.memberships WHERE id=$1), (SELECT created_seq IS NULL AND staged_xact IS NOT NULL FROM bb.memberships WHERE id=$2)`, pre, post).Scan(&preL, &postL, &prePending, &postPending); err != nil {
		t.Fatal(err)
	}
	if !preL || postL || !prePending || !postPending {
		t.Fatalf("pre-0009 legacy=%v pending=%v; post-0009 legacy=%v pending=%v", preL, prePending, postL, postPending)
	}
	for _, s := range []string{
		fmt.Sprintf(`INSERT INTO bb.membership_legacy_ids SELECT tenant_id, id FROM bb.memberships WHERE id = '%s'`, post),
		fmt.Sprintf(`DELETE FROM bb.membership_legacy_ids WHERE membership_id = '%s'`, pre),
		`UPDATE bb.membership_legacy_ids SET tenant_id = tenant_id`, `TRUNCATE bb.membership_legacy_ids`,
	} {
		if _, err := sc.Exec(ctx, s); pgCode(err) != "42501" {
			t.Fatalf("%s: the legacy set must be unwritable for every role (triggers on), got %v", s, err)
		}
	}
	t.Log("0009 on a populated DB: existing membership legacy and pending, later insert not legacy; set unwritable even for the superuser (triggers on)")
}

// Review of PR #33, findings 1, 3, 4, 5: the acting membership is verified
// against the ledger; a staged guest must be a guest; an already-ledgered
// membership must belong to the token's person; a lost commit is not abandoned.
func TestVerifyActor(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a := l.a
	l.fresh(t)
	verify := func(sub, mem string) error { return l.app.VerifyActor(ctx, a.id, memIss, sub, mem) }

	s := "actor-" + randHex(4)
	m := l.mkMember(t, a.id, s)
	if err := verify(s, m); err != nil {
		t.Fatalf("control: a ledgered member verifies: %v", err)
	}
	if err := verify("someone-else", m); !errors.Is(err, ErrActorNotLedgered) {
		t.Fatalf("token of another person: %v", err)
	}

	t.Run("forged: inserted then marked created by the DBA", func(t *testing.T) {
		fs := "forged-" + randHex(4)
		sid := l.subjectID(t, fs)
		l.asSuper(t, fmt.Sprintf(`INSERT INTO bb.memberships(tenant_id,subject_id,role) VALUES('%s','%s','owner')`, a.id, sid),
			fmt.Sprintf(`UPDATE bb.memberships SET created_seq = 1, version = version + 1 WHERE subject_id = '%s'`, sid))
		var f string
		l.query(t, a.id, []any{&f}, `SELECT id::text FROM bb.memberships WHERE subject_id = $1`, sid)
		if err := verify(fs, f); !errors.Is(err, ErrActorNotLedgered) {
			t.Fatalf("forged membership verified: %v", err)
		}
	})
	t.Run("pending", func(t *testing.T) {
		ps := "pending-" + randHex(4)
		var p string
		l.query(t, a.id, []any{&p}, `INSERT INTO bb.memberships(tenant_id,subject_id,role) VALUES($1,$2,'owner') RETURNING id::text`, a.id, l.subjectID(t, ps))
		if err := verify(ps, p); !errors.Is(err, ErrActorNotLedgered) {
			t.Fatalf("pending membership verified: %v", err)
		}
	})
	t.Run("role escalated by the DBA", func(t *testing.T) {
		es := "esc-" + randHex(4)
		em := l.mkMember(t, a.id, es)
		l.asSuper(t, `ALTER TABLE bb.memberships DISABLE TRIGGER USER`,
			fmt.Sprintf(`UPDATE bb.memberships SET role = 'admin' WHERE id = '%s'`, em), `ALTER TABLE bb.memberships ENABLE TRIGGER USER`)
		if err := verify(es, em); !errors.Is(err, ErrActorNotLedgered) {
			t.Fatalf("escalated membership verified: %v", err)
		}
	})
	t.Run("suspended and removed", func(t *testing.T) {
		rs := "rm-" + randHex(4)
		rm := l.mkMember(t, a.id, rs)
		if _, err := l.app.SetMembershipStatus(ctx, a.id, rm, "suspended"); err != nil {
			t.Fatal(err)
		}
		if err := verify(rs, rm); !errors.Is(err, ErrActorNotLedgered) {
			t.Fatalf("suspended membership verified: %v", err)
		}
		if _, err := l.app.SetMembershipStatus(ctx, a.id, rm, "removed"); err != nil {
			t.Fatal(err)
		}
		// the DBA reactivates the row: the ledger's removal still denies
		l.asSuper(t, `ALTER TABLE bb.memberships DISABLE TRIGGER USER`,
			fmt.Sprintf(`UPDATE bb.memberships SET status = 'active' WHERE id = '%s'`, rm), `ALTER TABLE bb.memberships ENABLE TRIGGER USER`)
		if err := verify(rs, rm); !errors.Is(err, ErrActorNotLedgered) {
			t.Fatalf("removed membership reactivated by the DBA verified: %v", err)
		}
	})
	t.Run("staged guest must be a guest; ledgered membership must be the token's person", func(t *testing.T) {
		before := l.kindCount(t, ledger.MembershipCreate)
		gs := "notguest-" + randHex(4)
		err := l.sc.InTenant(ctx, l.appPool, a.id, func(tx pgx.Tx) error {
			var id string
			if err := tx.QueryRow(ctx, `SELECT membership_id::text FROM bb.stage_membership($1, $2, 'admin', NULL)`, memIss, gs).Scan(&id); err != nil {
				return err
			}
			_, err := l.app.LedgerStagedMembershipTx(ctx, tx, a.id, id, memIss, gs, "guest")
			return err
		})
		if !errors.Is(err, ErrWrongState) || l.kindCount(t, ledger.MembershipCreate) != before {
			t.Fatalf("an admin staged where a guest was expected must be refused before the ledger: %v", err)
		}
		err = l.sc.InTenant(ctx, l.appPool, a.id, func(tx pgx.Tx) error {
			_, err := l.app.LedgerStagedMembershipTx(ctx, tx, a.id, m, memIss, "someone-else", "guest")
			return err
		})
		if !errors.Is(err, ErrActorNotLedgered) {
			t.Fatalf("existing membership of another person accepted: %v", err)
		}
		err = l.sc.InTenant(ctx, l.appPool, a.id, func(tx pgx.Tx) error {
			created, err := l.app.LedgerStagedMembershipTx(ctx, tx, a.id, m, memIss, s, "guest")
			if created {
				return errors.New("an existing membership must not be re-created")
			}
			return err
		})
		if err != nil {
			t.Fatalf("existing membership of the token's person: %v", err)
		}
	})
	t.Run("lost commit: settled by the database's transaction status, never abandoned blindly", func(t *testing.T) {
		removals := func(id string) (n int) {
			for _, f := range l.facts(t, id) {
				if f.Kind == ledger.MembershipState && f.Detail == "removed" {
					n++
				}
			}
			return
		}
		create := func(sub string, commit bool) (id, xid string) {
			t.Helper()
			err := l.sc.InTenant(ctx, l.appPool, a.id, func(tx pgx.Tx) (err error) {
				if err = tx.QueryRow(ctx, `SELECT pg_current_xact_id()::text`).Scan(&xid); err != nil {
					return err
				}
				if id, err = l.app.CreateMembershipTx(ctx, tx, a.id, MembershipSpec{Issuer: memIss, Subject: sub, Role: "member"}); err != nil {
					return err
				}
				if !commit {
					return errors.New("caller fails after the append")
				}
				return nil
			})
			if (err == nil) != commit {
				t.Fatalf("setup: %v", err)
			}
			return
		}
		// committed, reply lost: success, nothing abandoned, the person keeps access
		cs := "committed-" + randHex(4)
		cm, cx := create(cs, true)
		if err := l.app.SettleLost(ctx, a.id, cx, []string{cm}, nil, errors.New("simulated lost COMMIT reply")); err != nil {
			t.Fatalf("committed transaction must settle to success: %v", err)
		}
		if n := removals(cm); n != 0 {
			t.Fatalf("a committed membership was abandoned (%d removals)", n)
		}
		if err := verify(cs, cm); err != nil {
			t.Fatalf("the person must keep the membership: %v", err)
		}
		// aborted: abandoned, and a DBA rebuild is denied
		am, ax := create("aborted-"+randHex(4), false)
		if err := l.app.SettleLost(ctx, a.id, ax, []string{am}, nil, errors.New("simulated")); !errors.Is(err, ErrOutcomeUnknown) || !strings.Contains(err.Error(), "abandoned") || removals(am) != 1 {
			t.Fatalf("aborted transaction must be abandoned: %v (%d removals)", err, removals(am))
		}
		// in progress when asked (a backend still finishing its COMMIT): waits, then sees it committed
		ps := "inflight-" + randHex(4)
		tx, err := l.appPool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var px string
		if err := l.sc.BindTenant(ctx, tx, a.id); err != nil {
			t.Fatal(err)
		}
		if err := tx.QueryRow(ctx, `SELECT pg_current_xact_id()::text`).Scan(&px); err != nil {
			t.Fatal(err)
		}
		pm, err := l.app.CreateMembershipTx(ctx, tx, a.id, MembershipSpec{Issuer: memIss, Subject: ps, Role: "member"})
		if err != nil {
			t.Fatal(err)
		}
		settled := make(chan error, 1)
		go func() { settled <- l.app.SettleLost(ctx, a.id, px, []string{pm}, nil, errors.New("simulated")) }()
		time.Sleep(500 * time.Millisecond)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-settled; err != nil || removals(pm) != 0 {
			t.Fatalf("in-flight commit must settle to success after waiting: %v (%d removals)", err, removals(pm))
		}
		// status not established: nothing is abandoned
		if err := l.app.SettleLost(ctx, a.id, "", []string{cm}, nil, errors.New("simulated")); !errors.Is(err, ErrOutcomeUnknown) || !strings.Contains(err.Error(), "NOT abandoned") || removals(cm) != 0 {
			t.Fatalf("unknown outcome must not abandon: %v", err)
		}
	})
	t.Run("anchor: the actor check fails closed without an anchor (like every decision)", func(t *testing.T) {
		strict := l.app
		strict.DisableAnchor = false
		if err := strict.VerifyActor(ctx, a.id, memIss, s, m); !errors.Is(err, ErrAuthzPending) || !errors.Is(err, ErrAnchor) {
			t.Fatalf("no anchor configured: want ErrAuthzPending/ErrAnchor, got %v", err)
		}
	})
}
