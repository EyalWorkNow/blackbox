//go:build integration

// R1: pool.redeem_invitation and pool.subject_tenant_ids take NO caller-supplied
// identity. They read a principal assertion signed with the scope key and bound
// to the transaction (db.Scoper.BindPrincipal, migration 0102). These calls go
// straight through SQL as the runtime role, i.e. what SQL execution as bb_app
// WITHOUT the scope key could do. Each case is a way to redeem for another
// subject, without step-up, for another tenant, a used/revoked/closed
// invitation, or to escalate a role; each must fail.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
)

func TestPoolRedeemR1Adversarial(t *testing.T) {
	e := setupE2E(t)
	ctx := context.Background()
	acme, ws := e.provision(t, "acme", "acme-admin")
	globex, _ := e.provision(t, "globex", "globex-admin")
	analyst := e.addMember(t, acme, "acme-analyst", "member")
	mkRoom := func() string {
		r := e.do(t, "acme-admin", "POST", "/v1/rooms", map[string]any{"workspace_id": ws, "name": "r-" + mustRand(3), "template": "empty", "nda_required": false})
		e.want(t, r, 201, "")
		return r.str("id")
	}
	invite := func(room, email string) (id string, hash []byte) {
		r := e.do(t, "acme-admin", "POST", "/v1/rooms/"+room+"/invitations", map[string]any{"email": email, "expires_in_hours": 1})
		e.want(t, r, 201, "")
		return r.str("id"), sha256Of(r.str("token"))
	}
	room := mkRoom()
	inv1, h1 := invite(room, "investor-one@example.test")
	victim, attacker := e.subject(t, "investor-one"), e.subject(t, "investor-two")
	corr := strings.Repeat("b", 32)
	victimP := db.Principal{SubjectID: victim, Email: "investor-one@example.test", EmailVerified: true, StepUp: true}
	attackerP := db.Principal{SubjectID: attacker, Email: "investor-two@example.test", EmailVerified: true, StepUp: true}

	// redeemIn runs one redemption as bb_app in its own transaction; prep sets
	// up the identity (or not). The transaction COMMITS, so deny events persist.
	redeemIn := func(t *testing.T, hash []byte, prep func(tx pgx.Tx) error) (n int) {
		t.Helper()
		err := pgx.BeginFunc(ctx, e.app, func(tx pgx.Tx) error {
			if prep != nil {
				if err := prep(tx); err != nil {
					return err
				}
			}
			return tx.QueryRow(ctx, `SELECT count(*) FROM pool.redeem_invitation($1, false, $2)`, hash, corr).Scan(&n)
		})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	bind := func(sc db.Scoper, p db.Principal) func(tx pgx.Tx) error {
		return func(tx pgx.Tx) error { return sc.BindPrincipal(ctx, tx, p) }
	}
	setRaw := func(v string) func(tx pgx.Tx) error {
		return func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `SELECT set_config('bb.principal', $1, true)`, v)
			return err
		}
	}
	// signed returns a valid assertion for p signed in a throwaway transaction
	// (so it is bound to THAT transaction).
	signed := func(t *testing.T, p db.Principal) string {
		t.Helper()
		var v string
		err := pgx.BeginFunc(ctx, e.app, func(tx pgx.Tx) error {
			if err := e.sc.BindPrincipal(ctx, tx, p); err != nil {
				return err
			}
			return tx.QueryRow(ctx, `SELECT current_setting('bb.principal')`).Scan(&v)
		})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	redeemed := func(t *testing.T, inv string) (by *string) {
		t.Helper()
		if err := e.sc.InTenant(ctx, e.owner, acme, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT redeemed_by::text FROM bb.invitations WHERE id = $1`, inv).Scan(&by)
		}); err != nil {
			t.Fatal(err)
		}
		return by
	}
	denies := func(t *testing.T, tenant, inv string) map[string]int {
		t.Helper()
		out := map[string]int{}
		for _, ev := range e.outboxEvents(t, tenant) {
			if ev["decision"] == "deny" && ev["action"] == "invitation.redeem" && ev["target"].(map[string]any)["id"] == inv {
				out[ev["reason_code"].(string)]++
			}
		}
		return out
	}
	otherKey := make([]byte, 32)
	_, _ = rand.Read(otherKey)

	t.Run("the identity parameters no longer exist", func(t *testing.T) {
		for _, q := range []string{
			`SELECT * FROM pool.redeem_invitation($1, '` + victim + `'::uuid, 'investor-one@example.test', true, true, false, '` + corr + `')`,
			`SELECT * FROM pool.subject_tenant_ids('` + victim + `'::uuid)`,
		} {
			var pe *pgconn.PgError
			_, err := e.app.Exec(ctx, q, h1)
			if !errors.As(err, &pe) || pe.Code != "42883" {
				t.Fatalf("%s: want 42883 undefined function, got %v", q, err)
			}
		}
	})

	t.Run("no, forged, replayed, tampered or expired assertion: nothing redeemed, nothing enumerated", func(t *testing.T) {
		good := signed(t, attackerP)
		parts := strings.Split(good, ".")
		tamperedSubject := strings.Join(append(append([]string{}, parts[:1]...), append([]string{victim}, parts[2:]...)...), ".")
		emailHex := parts[2]
		victimHex := strings.Split(signed(t, victimP), ".")[2]
		tamperedEmail := strings.Replace(good, "."+emailHex+".", "."+victimHex+".", 1)
		noStepUp := signed(t, db.Principal{SubjectID: victim, Email: victimP.Email, EmailVerified: true})
		ps := strings.Split(noStepUp, ".")
		ps[4] = "1"
		flippedStepUp := strings.Join(ps, ".")
		cases := map[string]func(tx pgx.Tx) error{
			"no assertion":                nil,
			"signed with another key":     bind(db.Scoper{Key: otherKey, TTL: 30 * time.Second}, victimP),
			"replayed from another tx":    setRaw(signed(t, victimP)),
			"attacker's, subject swapped": setRaw(tamperedSubject),
			"attacker's, email swapped":   setRaw(tamperedEmail),
			"step-up bit flipped":         setRaw(flippedStepUp),
			"expired":                     bind(db.Scoper{Key: e.sc.Key, TTL: time.Second, Now: func() time.Time { return time.Now().Add(-time.Hour) }}, victimP),
		}
		for name, prep := range cases {
			if n := redeemIn(t, h1, prep); n != 0 {
				t.Errorf("%s: redeemed (%d rows)", name, n)
			}
			var tenants int
			err := pgx.BeginFunc(ctx, e.app, func(tx pgx.Tx) error {
				if prep != nil {
					if err := prep(tx); err != nil {
						return err
					}
				}
				return tx.QueryRow(ctx, `SELECT count(*) FROM pool.subject_tenant_ids()`).Scan(&tenants)
			})
			if err != nil || tenants != 0 {
				t.Errorf("%s: subject_tenant_ids enumerated %d tenants (%v)", name, tenants, err)
			}
		}
		if by := redeemed(t, inv1); by != nil {
			t.Fatalf("invitation consumed by %s", *by)
		}
		// the rightful, valid assertion still enumerates (the cases above failed for the right reason)
		var mine int
		if err := pgx.BeginFunc(ctx, e.app, func(tx pgx.Tx) error {
			if err := e.sc.BindPrincipal(ctx, tx, db.Principal{SubjectID: e.subject(t, "acme-admin")}); err != nil {
				return err
			}
			return tx.QueryRow(ctx, `SELECT count(*) FROM pool.subject_tenant_ids()`).Scan(&mine)
		}); err != nil || mine != 1 {
			t.Fatalf("valid assertion: %d tenants (%v)", mine, err)
		}
	})

	t.Run("an authentic assertion for another subject cannot redeem the victim's invitation", func(t *testing.T) {
		if n := redeemIn(t, h1, bind(e.sc, attackerP)); n != 0 {
			t.Fatal("attacker redeemed the victim's invitation")
		}
		if d := denies(t, acme, inv1); d["IDENTITY_MISMATCH"] != 1 {
			t.Fatalf("deny events %v", d)
		}
		if n := redeemIn(t, h1, bind(e.sc, db.Principal{SubjectID: victim, Email: victimP.Email, EmailVerified: true})); n != 0 {
			t.Fatal("redeemed without step-up")
		}
		if n := redeemIn(t, h1, bind(e.sc, db.Principal{SubjectID: victim, Email: victimP.Email, StepUp: true})); n != 0 {
			t.Fatal("redeemed with an unverified email")
		}
		if d := denies(t, acme, inv1); d["STEP_UP_REQUIRED"] != 1 || d["IDENTITY_MISMATCH"] != 2 {
			t.Fatalf("deny events %v", d)
		}
		if ev := e.outboxEvents(t, globex); len(ev) != 0 {
			t.Fatalf("acme denials landed in globex: %v", ev)
		}
	})

	t.Run("rightful redemption from a globex-scoped tx lands in acme only and restores the scope", func(t *testing.T) {
		err := e.sc.InTenant(ctx, e.app, globex, func(tx pgx.Tx) error {
			if err := e.sc.BindPrincipal(ctx, tx, victimP); err != nil {
				return err
			}
			var status, tenant string
			if err := tx.QueryRow(ctx, `SELECT r_status, r_tenant::text FROM pool.redeem_invitation($1, false, $2)`, h1, corr).Scan(&status, &tenant); err != nil {
				return err
			}
			if status != "ok" || tenant != acme {
				t.Errorf("redeemed %s into %s, want ok into acme", status, tenant)
			}
			var cur *string
			var foreign int
			if err := tx.QueryRow(ctx, `SELECT bb.current_tenant()::text, (SELECT count(*) FROM bb.memberships WHERE tenant_id <> $1)`, globex).Scan(&cur, &foreign); err != nil {
				return err
			}
			if cur == nil || *cur != globex || foreign != 0 {
				t.Errorf("after the call: scope %v, %d foreign memberships visible", cur, foreign)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if by := redeemed(t, inv1); by == nil || *by != victim {
			t.Fatalf("redeemed_by %v, want the asserted subject", by)
		}
		var inGlobex int
		_ = e.sc.InTenant(ctx, e.owner, globex, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM bb.memberships WHERE subject_id = $1`, victim).Scan(&inGlobex)
		})
		if inGlobex != 0 {
			t.Fatal("redemption created a membership in the caller's tenant")
		}
	})

	t.Run("used, revoked and closed-room invitations are refused", func(t *testing.T) {
		if n := redeemIn(t, h1, bind(e.sc, victimP)); n != 0 {
			t.Fatal("redeemed twice")
		}
		inv2, h2 := invite(room, "investor-two@example.test")
		e.want(t, e.do(t, "acme-analyst", "POST", "/v1/invitations/"+inv2+"/revoke", nil), 403, "ACCESS_DENIED")
		e.want(t, e.do(t, "globex-admin", "POST", "/v1/invitations/"+inv2+"/revoke", nil), 404, "NOT_FOUND")
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/invitations/"+inv2+"/revoke", nil), 200, "")
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/invitations/"+inv2+"/revoke", nil), 409, "CONFLICT")
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/invitations/"+inv1+"/revoke", nil), 409, "CONFLICT") // already redeemed
		if n := redeemIn(t, h2, bind(e.sc, attackerP)); n != 0 {
			t.Fatal("revoked invitation redeemed")
		}
		closed := mkRoom()
		inv3, h3 := invite(closed, "investor-two@example.test")
		if err := e.sc.InTenant(ctx, e.owner, acme, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE bb.rooms SET state = 'closed' WHERE id = $1`, closed)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if n := redeemIn(t, h3, bind(e.sc, attackerP)); n != 0 {
			t.Fatal("invitation to a closed room redeemed")
		}
		d1, d2, d3 := denies(t, acme, inv1), denies(t, acme, inv2), denies(t, acme, inv3)
		if d1["INVITATION_USED"] != 1 || d2["INVITATION_REVOKED"] != 1 || d3["ROOM_CLOSED"] != 1 {
			t.Fatalf("deny events used=%v revoked=%v closed=%v", d1, d2, d3)
		}
	})

	t.Run("no role escalation: an existing member keeps its role; the function itself creates no grant", func(t *testing.T) {
		_, h4 := invite(room, "acme-analyst@example.test")
		p := db.Principal{SubjectID: e.subject(t, "acme-analyst"), Email: "acme-analyst@example.test", EmailVerified: true, StepUp: true}
		if n := redeemIn(t, h4, bind(e.sc, p)); n != 1 {
			t.Fatal("rightful redemption by an existing member failed")
		}
		var role string
		var memberships int
		var actions []string
		err := e.sc.InTenant(ctx, e.owner, acme, func(tx pgx.Tx) error {
			if err := tx.QueryRow(ctx, `SELECT role, (SELECT count(*) FROM bb.memberships WHERE subject_id = $2) FROM bb.memberships WHERE id = $1`, analyst, p.SubjectID).
				Scan(&role, &memberships); err != nil {
				return err
			}
			// DATA-05: the room grant is created by the API (Lifecycle.CreateGrantTx, fixed
			// actions {metadata, view}) in the same transaction, never by the SQL function.
			return tx.QueryRow(ctx, `SELECT coalesce(array_agg(a), '{}') FROM bb.grants g, unnest(g.actions) a WHERE room_id = $1 AND membership_id = $2`, room, analyst).Scan(&actions)
		})
		if err != nil || role != "member" || memberships != 1 || len(actions) != 0 {
			t.Fatalf("role %s, memberships %d, actions %v (%v)", role, memberships, actions, err)
		}
		// and the runtime role cannot change a role directly
		err = e.sc.InTenant(ctx, e.app, acme, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE bb.memberships SET role = 'admin' WHERE id = $1`, analyst)
			return err
		})
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || pe.Code != "42501" {
			t.Fatalf("bb_app role update: %v, want 42501", err)
		}
		// nor mark an invitation redeemed (only a row lock is granted on bb.invitations)
		inv5, _ := invite(room, "nobody@example.test")
		err = e.sc.InTenant(ctx, e.app, acme, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE bb.invitations SET redeemed_by = $2, redeemed_at = now() WHERE id = $1`, inv5, attacker)
			return err
		})
		if !errors.As(err, &pe) || pe.Code != "42501" {
			t.Fatalf("bb_app invitation update: %v, want 42501", err)
		}
	})
}
