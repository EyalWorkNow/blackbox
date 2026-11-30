//go:build integration

package db

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DATA-05 grant lifecycle: a grant authorizes only with a grant.create entry
// in the revocation ledger whose digest matches the row's material.

func (l *lc) decide(t *testing.T, tenant, asset, mem, action string) bool {
	t.Helper()
	ok, err := l.app.AccessAllowed(context.Background(), tenant, asset, mem, action)
	if err != nil {
		t.Fatalf("decision: %v", err)
	}
	return ok
}

// dbOnly is the main database's own answer, without the ledger.
func (l *lc) dbOnly(t *testing.T, tenant, asset, mem, action string) bool {
	t.Helper()
	var ok bool
	if err := l.sc.InTenant(context.Background(), l.appPool, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT bb.access_allowed($1, $2, $3)`, asset, mem, action).Scan(&ok)
	}); err != nil {
		t.Fatalf("db-only decision: %v", err)
	}
	return ok
}

// dba runs statements as the schema owner with the grants triggers disabled:
// a DBA, a restored backup or a forged row.
func (l *lc) dba(t *testing.T, tenant string, stmts ...string) {
	t.Helper()
	ctx := context.Background()
	if err := l.sc.InTenant(ctx, l.owner.Pool, tenant, func(tx pgx.Tx) error {
		for _, s := range append(append([]string{`ALTER TABLE bb.grants DISABLE TRIGGER USER`}, stmts...), `ALTER TABLE bb.grants ENABLE TRIGGER USER`) {
			if _, err := tx.Exec(ctx, s); err != nil {
				return fmt.Errorf("%s: %w", s, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// super runs statements as the PostgreSQL superuser on the test database (RLS
// and every trigger bypassable): the strongest DBA.
func (l *lc) asSuper(t *testing.T, stmts ...string) {
	t.Helper()
	ctx := context.Background()
	c, err := pgx.Connect(ctx, onDB(t, l.dsn, l.dbName))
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

// markLegacy makes a pending row look as if it existed before migration 0006
// (TestGrantLegacyMigration covers the real migration path).
func (l *lc) markLegacy(t *testing.T, grant string) {
	t.Helper()
	l.asSuper(t, `ALTER TABLE bb.grant_legacy_ids DISABLE TRIGGER USER`,
		fmt.Sprintf(`INSERT INTO bb.grant_legacy_ids SELECT id, tenant_id FROM bb.grants WHERE id = '%s' AND created_seq IS NULL`, grant),
		`ALTER TABLE bb.grant_legacy_ids ENABLE TRIGGER USER`)
}

// legacyGrant inserts a pending view grant as the owner and marks it legacy.
func (l *lc) legacyGrant(t *testing.T, tenant, asset, mem string) (id string) {
	t.Helper()
	l.query(t, tenant, []any{&id}, `INSERT INTO bb.grants(tenant_id,asset_id,membership_id,actions) VALUES($1,$2,$3,'{view}') RETURNING id::text`, tenant, asset, mem)
	l.markLegacy(t, id)
	return
}

func (l *lc) dbNow(t *testing.T) (now time.Time) {
	t.Helper()
	if err := l.owner.Pool.QueryRow(context.Background(), `SELECT now()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	return
}

func (l *lc) newMember(t *testing.T, tenant string) (mem string) {
	t.Helper()
	return l.mkMember(t, tenant, "u-"+randHex(6))
}

func (l *lc) bareAsset(t *testing.T, tn tenantRows) (asset string) {
	t.Helper()
	l.query(t, tn.id, []any{&asset}, `INSERT INTO bb.assets(tenant_id,workspace_id,owner_id) VALUES($1,$2,$3) RETURNING id::text`, tn.id, tn.ws, tn.mem)
	return
}

// facts returns the ledger entries about target.
func (l *lc) facts(t *testing.T, target string) (out []ledger.Entry) {
	t.Helper()
	all, err := l.ledger.Since(context.Background(), 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range all {
		if e.TargetID == target {
			out = append(out, e)
		}
	}
	return
}

func (l *lc) grantRowOf(t *testing.T, tenant, id string) grantRow {
	t.Helper()
	var g grantRow
	if err := l.sc.InTenant(context.Background(), l.owner.Pool, tenant, func(tx pgx.Tx) (err error) {
		g, err = scanGrant(tx.QueryRow(context.Background(), grantCols+` WHERE g.id = $1`, id))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return g
}

// appendAt writes a VALID ledger entry (correct chain and MAC) whose time is
// at: what a ledger with a skewed clock would have recorded. Ledger owner only.
func (l *lc) appendAt(t *testing.T, tenant, kind, target, detail string, at time.Time) ledger.Entry {
	t.Helper()
	ctx := context.Background()
	c, err := pgx.Connect(ctx, l.ledgerOwn)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	e := ledger.Entry{TenantID: tenant, Kind: kind, TargetID: target, Detail: detail, At: at.Truncate(time.Microsecond)}
	err = pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `LOCK TABLE entries IN EXCLUSIVE MODE`); err != nil {
			return err
		}
		prev := make([]byte, 32)
		if err := tx.QueryRow(ctx, `SELECT seq, hash FROM entries ORDER BY seq DESC LIMIT 1`).Scan(&e.Seq, &prev); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		e.Seq++
		txt := e.Canonical()
		h := sha256.Sum256(append(append([]byte{}, prev...), txt...))
		m := hmac.New(sha256.New, l.ledgerKey)
		m.Write([]byte(txt))
		e.PrevHash, e.Hash, e.MAC = prev, h[:], m.Sum(nil)
		_, err := tx.Exec(ctx, `INSERT INTO entries(seq,tenant_id,kind,target_id,detail,at,prev_hash,hash,mac) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			e.Seq, e.TenantID, e.Kind, e.TargetID, e.Detail, e.At, e.PrevHash, e.Hash, e.MAC)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func failing() error { return errors.New("simulated failure after the ledger append (commit lost)") }

func TestGrantLifecycle(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a := l.a
	l.asOwner(t, a.id, `UPDATE bb.tenants SET tombstone_retention='0 seconds' WHERE id=$1`, a.id)
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}
	view := func(asset, mem string) GrantSpec {
		return GrantSpec{Asset: asset, Membership: mem, Actions: []string{"view"}}
	}

	t.Run("create: ledgered, digest agrees in SQL and Go, effective", func(t *testing.T) {
		asset := l.bareAsset(t, a)
		id, err := l.app.CreateGrant(ctx, a.id, GrantSpec{Asset: asset, Membership: a.mem, Actions: []string{"view", "download", "view"}})
		if err != nil {
			t.Fatal(err)
		}
		f := l.facts(t, id)
		g := l.grantRowOf(t, a.id, id)
		if len(f) != 1 || f[0].Kind != ledger.GrantCreate || f[0].Detail != grantDigest(a.id, g) {
			t.Fatalf("ledger must hold exactly one grant.create with the Go digest; got %+v (row %+v)", f, g)
		}
		if strings.Join(g.Actions, ",") != "download,view" {
			t.Fatalf("actions not normalized: %v", g.Actions)
		}
		if !l.decide(t, a.id, asset, a.mem, "view") || !l.decide(t, a.id, asset, a.mem, "download") || l.decide(t, a.id, asset, a.mem, "share") {
			t.Fatal("created grant must allow exactly its actions")
		}
	})

	t.Run("bb_app has no direct INSERT on grants", func(t *testing.T) {
		err := l.sc.InTenant(ctx, l.appPool, a.id, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO bb.grants(tenant_id,asset_id,membership_id,actions) VALUES($1,$2,$3,'{view}')`, a.id, a.asset, a.mem)
			return err
		})
		if pgCode(err) != "42501" {
			t.Fatalf("app INSERT into bb.grants: want 42501, got %v", err)
		}
	})

	t.Run("a staged but never ledgered row is pending: no access", func(t *testing.T) {
		asset := l.bareAsset(t, a)
		var id string
		if err := l.sc.InTenant(ctx, l.appPool, a.id, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT grant_id::text FROM bb.stage_grant($1,NULL,$2,'{view}',NULL,NULL)`, asset, a.mem).Scan(&id)
		}); err != nil {
			t.Fatal(err)
		}
		if l.dbOnly(t, a.id, asset, a.mem, "view") || l.decide(t, a.id, asset, a.mem, "view") {
			t.Fatal("a pending grant must not authorize")
		}
	})

	t.Run("creation refused for an inactive target or a past expiry (DB clock)", func(t *testing.T) {
		gone := l.bareAsset(t, a)
		if _, err := l.app.Tombstone(ctx, a.id, gone); err != nil {
			t.Fatal(err)
		}
		removed := l.newMember(t, a.id)
		if _, err := l.app.SetMembershipStatus(ctx, a.id, removed, "removed"); err != nil {
			t.Fatal(err)
		}
		for name, s := range map[string]GrantSpec{
			"tombstoned asset": view(gone, a.mem),
			"removed member":   view(a.asset, removed),
			"past expiry":      {Asset: a.asset, Membership: a.mem, Actions: []string{"view"}, ExpiresAt: l.dbNow(t).Add(-time.Second)},
			"no actions":       {Asset: a.asset, Membership: a.mem},
		} {
			if id, err := l.app.CreateGrant(ctx, a.id, s); err == nil || errors.Is(err, ErrOutcomeUnknown) {
				t.Errorf("%s: creation must be refused before the ledger (id %q, err %v)", name, id, err)
			}
		}
	})

	t.Run("full lifecycle: shorten, revoke, membership, asset tombstone/restore/purge", func(t *testing.T) {
		// shorten
		asset := l.bareAsset(t, a)
		g, err := l.app.CreateGrant(ctx, a.id, view(asset, a.mem))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.app.ShortenGrant(ctx, a.id, g, l.dbNow(t).Add(-time.Second)); err != nil {
			t.Fatal(err)
		}
		if l.decide(t, a.id, asset, a.mem, "view") {
			t.Fatal("shortened into the past must deny")
		}
		// revoke
		asset = l.bareAsset(t, a)
		if g, err = l.app.CreateGrant(ctx, a.id, view(asset, a.mem)); err != nil {
			t.Fatal(err)
		}
		if _, err := l.app.RevokeGrant(ctx, a.id, g); err != nil {
			t.Fatal(err)
		}
		if l.decide(t, a.id, asset, a.mem, "view") {
			t.Fatal("revoked must deny")
		}
		if k := l.ledgerKinds(t, g); strings.Join(k, ",") != "grant.create,grant.revoke" {
			t.Fatalf("ledger history of the grant: %v", k)
		}
		// membership suspension (reversible) and removal (permanent)
		m := l.newMember(t, a.id)
		asset = l.bareAsset(t, a)
		if _, err := l.app.CreateGrant(ctx, a.id, view(asset, m)); err != nil {
			t.Fatal(err)
		}
		for _, st := range []struct {
			status string
			want   bool
		}{{"suspended", false}, {"active", true}, {"removed", false}} {
			if _, err := l.app.SetMembershipStatus(ctx, a.id, m, st.status); err != nil {
				t.Fatal(err)
			}
			if got := l.decide(t, a.id, asset, m, "view"); got != st.want {
				t.Fatalf("membership %s: allowed=%v", st.status, got)
			}
		}
		if _, err := l.app.CreateGrant(ctx, a.id, view(l.bareAsset(t, a), m)); err == nil {
			t.Fatal("no new grant for a removed membership")
		}
		// asset tombstone → restore → tombstone → purge
		asset = l.bareAsset(t, a)
		if _, err := l.app.CreateGrant(ctx, a.id, view(asset, a.mem)); err != nil {
			t.Fatal(err)
		}
		if _, err := l.app.Tombstone(ctx, a.id, asset); err != nil || l.decide(t, a.id, asset, a.mem, "view") {
			t.Fatalf("tombstoned asset must deny (%v)", err)
		}
		if _, err := l.app.Restore(ctx, a.id, asset); err != nil || !l.decide(t, a.id, asset, a.mem, "view") {
			t.Fatalf("restored asset: the ledgered grant works again (%v)", err)
		}
		if _, err := l.app.Tombstone(ctx, a.id, asset); err != nil {
			t.Fatal(err)
		}
		if _, err := l.app.BeginPurge(ctx, a.id, asset); err != nil {
			t.Fatal(err)
		}
		if l.decide(t, a.id, asset, a.mem, "view") {
			t.Fatal("purged asset must deny")
		}
		if _, err := l.app.Restore(ctx, a.id, asset); err == nil {
			t.Fatal("a purged asset cannot be restored")
		}
	})

	t.Run("KNOWN_GAP: device revocation does not reach AccessAllowed (no device input until POLICY-02)", func(t *testing.T) {
		m := l.newMember(t, a.id)
		var dev string
		l.query(t, a.id, []any{&dev}, `INSERT INTO bb.devices(tenant_id,membership_id,public_key,key_assurance) VALUES($1,$2,'\x02','software') RETURNING id::text`, a.id, m)
		asset := l.bareAsset(t, a)
		g, err := l.app.CreateGrant(ctx, a.id, view(asset, m))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.app.SetDeviceState(ctx, a.id, dev, "revoked"); err != nil {
			t.Fatal(err)
		}
		if len(l.facts(t, dev)) != 1 || len(l.facts(t, g)) != 1 {
			t.Fatal("device revocation is ledgered and leaves the grant's own facts untouched")
		}
		if !l.decide(t, a.id, asset, m, "view") {
			t.Fatal("documented gap changed: update docs/security/revocation-recovery.md §7")
		}
		t.Log("device revoked, membership grant still decides ALLOW: device binding belongs to POLICY-02")
	})

	t.Run("outcome unknown on create: the id is abandoned in the ledger", func(t *testing.T) {
		ph := l.app
		ph.afterAppend = failing
		asset := l.bareAsset(t, a)
		_, err := ph.CreateGrant(ctx, a.id, view(asset, a.mem))
		if !errors.Is(err, ErrOutcomeUnknown) || !strings.Contains(err.Error(), "abandoned") {
			t.Fatalf("want ErrOutcomeUnknown + abandoned, got %v", err)
		}
		all, _ := l.ledger.Since(ctx, 0, nil)
		create, revoke := all[len(all)-2], all[len(all)-1]
		if create.Kind != ledger.GrantCreate || revoke.Kind != ledger.GrantRevoke || create.TargetID != revoke.TargetID {
			t.Fatalf("ledger tail: %+v %+v", create, revoke)
		}
		var n int
		l.query(t, a.id, []any{&n}, `SELECT count(*) FROM bb.grants WHERE id=$1`, create.TargetID)
		if n != 0 {
			t.Fatal("the row must have rolled back")
		}
		// A DBA re-creates the row with exactly the recorded material.
		l.dba(t, a.id, fmt.Sprintf(`INSERT INTO bb.grants(tenant_id,id,asset_id,membership_id,actions,created_seq) VALUES('%s','%s','%s','%s','{view}',%d)`,
			a.id, create.TargetID, asset, a.mem, create.Seq))
		if !l.dbOnly(t, a.id, asset, a.mem, "view") {
			t.Fatal("setup: the forged row must make the DB allow on its own")
		}
		if l.decide(t, a.id, asset, a.mem, "view") {
			t.Fatal("ABANDONED grant resurrected by a forged row")
		}
	})

	t.Run("CreateGrantTx in a caller transaction that rolls back: AbandonGrant", func(t *testing.T) {
		for _, abandon := range []bool{true, false} {
			asset := l.bareAsset(t, a)
			var id string
			err := l.sc.InTenant(ctx, l.appPool, a.id, func(tx pgx.Tx) (err error) {
				if id, err = l.app.CreateGrantTx(ctx, tx, a.id, view(asset, a.mem)); err != nil {
					return err
				}
				return errors.New("caller's later step failed")
			})
			if err == nil || id == "" {
				t.Fatalf("setup: %v", err)
			}
			if abandon {
				if err := l.app.AbandonGrant(ctx, a.id, id); err != nil {
					t.Fatal(err)
				}
			}
			f := l.facts(t, id)
			l.dba(t, a.id, fmt.Sprintf(`INSERT INTO bb.grants(tenant_id,id,asset_id,membership_id,actions,created_seq) VALUES('%s','%s','%s','%s','{view}',%d)`,
				a.id, id, asset, a.mem, f[0].Seq))
			got := l.decide(t, a.id, asset, a.mem, "view")
			switch {
			case abandon && got:
				t.Fatal("abandoned grant resurrected by a forged row")
			case !abandon && !got:
				t.Fatal("documented limitation changed: update docs/security/revocation-recovery.md §7")
			case !abandon:
				t.Log("KNOWN_LIMITATION: caller rolled back after CreateGrantTx and did not call AbandonGrant → a DBA who rebuilds the exact row gets access")
			}
		}
	})
}

// Task 2: the main database is modified directly by its owner (a DBA, a
// tampered backup). The ledger has no matching create fact → no key release.
func TestGrantTampering(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a, b := l.a, l.b
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, name, asset, mem, action string) {
		t.Helper()
		if !l.dbOnly(t, a.id, asset, mem, action) {
			t.Fatalf("%s — setup: the tampered DB must allow on its own (the gap being closed)", name)
		}
		if l.decide(t, a.id, asset, mem, action) {
			t.Fatalf("%s: TAMPERED grant authorized a key release", name)
		}
		t.Logf("%s: DB alone ALLOW → with the ledger DENY", name)
	}
	newGrant := func(asset, mem string, exp time.Time) string {
		id, err := l.app.CreateGrant(ctx, a.id, GrantSpec{Asset: asset, Membership: mem, Actions: []string{"view"}, ExpiresAt: exp})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	t.Run("row inserted by the owner (no create fact)", func(t *testing.T) {
		asset := l.bareAsset(t, a)
		l.dba(t, a.id, fmt.Sprintf(`INSERT INTO bb.grants(tenant_id,asset_id,membership_id,actions,created_seq) VALUES('%s','%s','%s','{view,download}',1)`, a.id, asset, a.mem))
		check(t, "forged row", asset, a.mem, "view")
	})
	t.Run("pending row marked created by the owner (triggers ON: the guard allows NULL→seq)", func(t *testing.T) {
		asset := l.bareAsset(t, a)
		l.asOwner(t, a.id, `INSERT INTO bb.grants(tenant_id,asset_id,membership_id,actions) VALUES($1,$2,$3,'{view}')`, a.id, asset, a.mem)
		l.asOwner(t, a.id, `UPDATE bb.grants SET created_seq = 1 WHERE asset_id=$1`, asset)
		check(t, "owner-adopted row", asset, a.mem, "view")
	})
	t.Run("ledgered grant moved to another asset", func(t *testing.T) {
		src, dst := l.bareAsset(t, a), l.bareAsset(t, a)
		g := newGrant(src, a.mem, time.Time{})
		l.dba(t, a.id, fmt.Sprintf(`UPDATE bb.grants SET asset_id='%s' WHERE id='%s'`, dst, g))
		check(t, "asset changed", dst, a.mem, "view")
	})
	t.Run("ledgered grant moved to another member", func(t *testing.T) {
		asset, m := l.bareAsset(t, a), l.newMember(t, a.id)
		g := newGrant(asset, a.mem, time.Time{})
		l.dba(t, a.id, fmt.Sprintf(`UPDATE bb.grants SET membership_id='%s' WHERE id='%s'`, m, g))
		check(t, "membership changed", asset, m, "view")
	})
	t.Run("ledgered grant widened (view → view,download)", func(t *testing.T) {
		asset := l.bareAsset(t, a)
		g := newGrant(asset, a.mem, time.Time{})
		l.dba(t, a.id, fmt.Sprintf(`UPDATE bb.grants SET actions='{download,view}' WHERE id='%s'`, g))
		check(t, "actions widened", asset, a.mem, "download")
		if l.decide(t, a.id, asset, a.mem, "view") {
			t.Fatal("the edited row's digest no longer matches: even its original action must deny")
		}
	})
	t.Run("ledgered grant's expiry extended after it passed (both columns)", func(t *testing.T) {
		asset := l.bareAsset(t, a)
		g := newGrant(asset, a.mem, l.dbNow(t).Add(800*time.Millisecond))
		time.Sleep(time.Second)
		if l.decide(t, a.id, asset, a.mem, "view") {
			t.Fatal("expired grant must deny")
		}
		l.dba(t, a.id, fmt.Sprintf(`UPDATE bb.grants SET expires_at=NULL, expires_at_initial=NULL WHERE id='%s'`, g))
		check(t, "expiry removed", asset, a.mem, "view")
	})
	t.Run("revoked grant un-revoked and moved (ledger has the revocation)", func(t *testing.T) {
		asset := l.bareAsset(t, a)
		g := newGrant(asset, a.mem, time.Time{})
		if _, err := l.app.RevokeGrant(ctx, a.id, g); err != nil {
			t.Fatal(err)
		}
		l.dba(t, a.id, fmt.Sprintf(`UPDATE bb.grants SET revoked_at=NULL WHERE id='%s'`, g))
		check(t, "un-revoked", asset, a.mem, "view")
	})
	t.Run("another tenant's ledgered grant id reused in a forged row", func(t *testing.T) {
		gA := newGrant(l.bareAsset(t, a), a.mem, time.Time{}) // tenant A's create fact exists for gA
		bAsset := l.bareAsset(t, b)                           // no grant of its own: only the forged row can allow
		l.dba(t, b.id, fmt.Sprintf(`INSERT INTO bb.grants(tenant_id,id,asset_id,membership_id,actions,created_seq) VALUES('%s','%s','%s','%s','{view}',1)`, b.id, gA, bAsset, b.mem))
		if !l.dbOnly(t, b.id, bAsset, b.mem, "view") {
			t.Fatal("setup: the forged row must make B's DB allow on its own")
		}
		if ok, err := l.app.AccessAllowed(ctx, b.id, bAsset, b.mem, "view"); err != nil || ok {
			t.Fatalf("cross-tenant id reuse: allowed=%v err=%v", ok, err)
		}
		t.Log("forged row reusing tenant A's grant id in tenant B: DENY (facts belong to another tenant)")
	})
	t.Run("KNOWN_LIMITATION: DBA who also holds the ledger WRITER credential", func(t *testing.T) {
		asset := l.bareAsset(t, a)
		id := randUUID(t, l)
		l.dba(t, a.id, fmt.Sprintf(`INSERT INTO bb.grants(tenant_id,id,asset_id,membership_id,actions,created_seq) VALUES('%s','%s','%s','%s','{view}',1)`, a.id, id, asset, a.mem))
		if _, err := l.ledger.Append(ctx, a.id, ledger.GrantCreate, id, grantDigest(a.id, l.grantRowOf(t, a.id, id))); err != nil {
			t.Fatal(err)
		}
		if !l.decide(t, a.id, asset, a.mem, "view") {
			t.Fatal("documented limitation changed: update docs/security/revocation-recovery.md §7")
		}
		t.Log("forged row + create entry appended with the app's ledger writer credential: ALLOW — the writer credential is a trust root")
	})
}

func randUUID(t *testing.T, l *lc) (id string) {
	t.Helper()
	if err := l.owner.Pool.QueryRow(context.Background(), `SELECT gen_random_uuid()::text`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return
}

// Task 3: host, database and ledger clocks disagree. Expiry is decided by the
// DATABASE clock only.
func TestGrantClockSkew(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a := l.a
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}
	app := l.app
	app.Sc.Now = time.Now // scope tokens on the real clock, so only the decision could see the skew
	phantom := app
	phantom.afterAppend = failing // ledger entry written, DB commit lost: DB and ledger disagree on expiry
	defer func(c func() time.Time) { hostClock = c }(hostClock)

	t.Run("host clock skewed: expired by EITHER clock denies", func(t *testing.T) {
		for _, c := range []struct {
			name       string
			hostSkew   time.Duration
			ledgerExp  time.Duration // ledger-only expiry, relative to the DB clock
			wantAccess bool
		}{
			{"host 2h BEHIND, expiry passed 1s ago by the DB clock", -2 * time.Hour, -time.Second, false},
			{"host 2h AHEAD, expiry in 1h by the DB clock (passed by the host clock)", 2 * time.Hour, time.Hour, false},
			{"control: host 2h BEHIND, expiry in 1h", -2 * time.Hour, time.Hour, true},
			{"control: host 2h AHEAD, expiry in 3h", 2 * time.Hour, 3 * time.Hour, true},
		} {
			asset := l.bareAsset(t, a)
			g, err := app.CreateGrant(ctx, a.id, GrantSpec{Asset: asset, Membership: a.mem, Actions: []string{"view"}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := phantom.ShortenGrant(ctx, a.id, g, l.dbNow(t).Add(c.ledgerExp)); !errors.Is(err, ErrOutcomeUnknown) {
				t.Fatalf("setup: %v", err)
			}
			if !l.dbOnly(t, a.id, asset, a.mem, "view") {
				t.Fatal("setup: the DB never saw the expiry and must allow on its own")
			}
			hostClock = func() time.Time { return time.Now().Add(c.hostSkew) }
			ok, err := app.AccessAllowed(ctx, a.id, asset, a.mem, "view")
			hostClock = time.Now
			if err != nil || ok != c.wantAccess {
				t.Fatalf("%s: allowed=%v err=%v, want %v", c.name, ok, err, c.wantAccess)
			}
			t.Logf("%s: allowed=%v", c.name, ok)
		}
	})

	t.Run("a role-level search_path cannot shadow now() in the decision", func(t *testing.T) {
		// A DBA plants evil.now() (a day behind) first in the app role's search path.
		l.asSuper(t, `CREATE SCHEMA evil`, `CREATE FUNCTION evil.now() RETURNS timestamptz LANGUAGE sql AS $$ SELECT pg_catalog.now() - interval '1 day' $$`,
			`GRANT USAGE ON SCHEMA evil TO `+l.appRole, `ALTER ROLE `+l.appRole+` SET search_path = evil, pg_catalog`)
		defer l.asSuper(t, `ALTER ROLE `+l.appRole+` RESET search_path`, `DROP SCHEMA evil CASCADE`)
		p, err := NewPool(ctx, withUser(t, l.dsn, l.dbName, l.appRole, l.appPass, "pool_max_conns=2"))
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		var shadowed time.Time
		if err := p.QueryRow(ctx, `SELECT now()`).Scan(&shadowed); err != nil || time.Since(shadowed) < 23*time.Hour {
			t.Fatalf("setup: unqualified now() must be shadowed for this role (%v, %v)", shadowed, err)
		}
		lz := app
		lz.Pool = p
		asset := l.bareAsset(t, a)
		g, err := app.CreateGrant(ctx, a.id, GrantSpec{Asset: asset, Membership: a.mem, Actions: []string{"view"}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := phantom.ShortenGrant(ctx, a.id, g, l.dbNow(t).Add(-time.Second)); !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("setup: %v", err)
		}
		hostClock = func() time.Time { return time.Now().Add(-2 * time.Hour) } // host behind too: only a true DB clock can deny
		ok, err := lz.AccessAllowed(ctx, a.id, asset, a.mem, "view")
		hostClock = time.Now
		if err != nil || ok {
			t.Fatalf("shadowed now(): allowed=%v err=%v", ok, err)
		}
		t.Log("app role search_path = evil, pg_catalog (evil.now() a day behind) + host 2h behind: DENY (pinned path, pg_catalog.now())")
	})

	t.Run("a client with a skewed clock cannot extend a grant", func(t *testing.T) {
		asset := l.bareAsset(t, a)
		g, err := app.CreateGrant(ctx, a.id, GrantSpec{Asset: asset, Membership: a.mem, Actions: []string{"view"}, ExpiresAt: l.dbNow(t).Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		clientNow := l.dbNow(t).AddDate(1, 0, 0) // client one year ahead asks for "now + 1h"
		if _, err := app.ShortenGrant(ctx, a.id, g, clientNow.Add(time.Hour)); err == nil || errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("extension via a skewed client must be refused before the ledger: %v", err)
		}
		if k := l.ledgerKinds(t, g); strings.Join(k, ",") != "grant.create" {
			t.Fatalf("refused extension reached the ledger: %v", k)
		}
		behind := l.dbNow(t).AddDate(-1, 0, 0) // client one year behind creates "now + 1h"
		if _, err := app.CreateGrant(ctx, a.id, GrantSpec{Asset: asset, Membership: a.mem, Actions: []string{"view"}, ExpiresAt: behind.Add(time.Hour)}); err == nil {
			t.Fatal("an already-expired (DB clock) grant must be refused at creation")
		}
		var g2 string
		if g2, err = app.CreateGrant(ctx, a.id, GrantSpec{Asset: asset, Membership: a.mem, Actions: []string{"view"}, ExpiresAt: clientNow}); err != nil {
			t.Fatal(err)
		}
		t.Logf("a client ahead may still CREATE a long grant (%s): choosing the expiry is the creator's authority, not an extension", g2)
	})

	t.Run("ledger clock skewed by a year: expiry facts carry absolute times; revocation is timeless", func(t *testing.T) {
		yr := 365 * 24 * time.Hour
		asset := l.bareAsset(t, a)
		g, err := app.CreateGrant(ctx, a.id, GrantSpec{Asset: asset, Membership: a.mem, Actions: []string{"view"}})
		if err != nil {
			t.Fatal(err)
		}
		l.appendAt(t, a.id, ledger.GrantExpiry, g, micros(l.dbNow(t).Add(time.Hour)), time.Now().Add(yr)) // recorded "a year from now"
		if !l.decide(t, a.id, asset, a.mem, "view") {
			t.Fatal("ledger time +1y must not expire a grant whose recorded expiry is in 1h (DB clock)")
		}
		l.appendAt(t, a.id, ledger.GrantExpiry, g, micros(l.dbNow(t).Add(-time.Second)), time.Now().Add(-yr)) // recorded "a year ago"
		if l.decide(t, a.id, asset, a.mem, "view") {
			t.Fatal("expiry passed by the DB clock must deny, whatever the ledger time")
		}
		asset2 := l.bareAsset(t, a)
		g2, err := app.CreateGrant(ctx, a.id, GrantSpec{Asset: asset2, Membership: a.mem, Actions: []string{"view"}})
		if err != nil {
			t.Fatal(err)
		}
		l.appendAt(t, a.id, ledger.GrantRevoke, g2, "", time.Now().Add(-yr))
		if l.decide(t, a.id, asset2, a.mem, "view") {
			t.Fatal("a revocation recorded at a skewed ledger time must deny")
		}
		// a creation recorded by a ledger clock a year ahead, replayed into a pending row
		asset3 := l.bareAsset(t, a)
		id := l.legacyGrant(t, a.id, asset3, a.mem)
		l.appendAt(t, a.id, ledger.GrantAdopt, id, grantDigest(a.id, l.grantRowOf(t, a.id, id)), time.Now().Add(yr))
		rep, err := l.rec.Run(ctx)
		if err != nil || len(rep.Conflicts) != 0 {
			t.Fatalf("reconcile: %+v %v", rep, err)
		}
		var revokedAt time.Time
		l.query(t, a.id, []any{&revokedAt}, `SELECT revoked_at FROM bb.grants WHERE id=$1`, g2)
		if !l.decide(t, a.id, asset3, a.mem, "view") || l.dbOnly(t, a.id, asset2, a.mem, "view") || l.dbOnly(t, a.id, asset, a.mem, "view") {
			t.Fatal("after replay: skewed-time create works, skewed-time revoke/expiry deny in the DB too")
		}
		t.Logf("replayed revocation dated by the skewed ledger clock: revoked_at=%s (still revoked)", revokedAt.UTC().Format(time.RFC3339))
	})

	t.Run("session TimeZone/DateStyle of the app connection do not matter", func(t *testing.T) {
		for _, tz := range []string{"Pacific/Kiritimati", "Etc/GMT+12"} {
			p, err := NewPool(ctx, withUser(t, l.dsn, l.dbName, l.appRole, l.appPass, "pool_max_conns=2")+
				"&timezone="+url.PathEscape(tz)+"&datestyle="+url.PathEscape("SQL, DMY"))
			if err != nil {
				t.Fatal(err)
			}
			lz := Lifecycle{Sc: l.sc, Pool: p, Ledger: l.ledger, DisableAnchor: true}
			asset := l.bareAsset(t, a)
			if _, err := lz.CreateGrant(ctx, a.id, GrantSpec{Asset: asset, Membership: a.mem, Actions: []string{"view"}, ExpiresAt: l.dbNow(t).Add(time.Hour)}); err != nil {
				t.Fatalf("%s: %v", tz, err)
			}
			ok, err := lz.AccessAllowed(ctx, a.id, asset, a.mem, "view")
			p.Close()
			if err != nil || !ok || !l.decide(t, a.id, asset, a.mem, "view") {
				t.Fatalf("%s: SQL and Go digests or expiry disagree (allowed=%v err=%v)", tz, ok, err)
			}
		}
	})
}

// Task 4: concurrent grant operations.
func TestGrantConcurrency(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a, b := l.a, l.b
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}
	view := func(asset, mem string) GrantSpec {
		return GrantSpec{Asset: asset, Membership: mem, Actions: []string{"view"}}
	}

	t.Run("parallel creates on one asset and member", func(t *testing.T) {
		asset := l.bareAsset(t, a)
		var mu sync.Mutex
		ids := map[string]bool{}
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				for range 3 {
					id, err := l.app.CreateGrant(ctx, a.id, view(asset, a.mem))
					if err != nil {
						t.Error(err)
						return
					}
					mu.Lock()
					ids[id] = true
					mu.Unlock()
				}
			})
		}
		wg.Wait()
		if len(ids) != 24 {
			t.Fatalf("%d distinct grants, want 24", len(ids))
		}
		for id := range ids {
			if f := l.facts(t, id); len(f) != 1 || f[0].Kind != ledger.GrantCreate {
				t.Fatalf("grant %s ledger: %+v", id, f)
			}
		}
		if !l.decide(t, a.id, asset, a.mem, "view") {
			t.Fatal("must allow")
		}
	})

	t.Run("create races membership removal and asset tombstone: never effective afterwards", func(t *testing.T) {
		created := map[string]int{}
		for i := range 10 {
			m, asset := l.newMember(t, a.id), l.bareAsset(t, a)
			var cerr, rerr, terr error
			var wg sync.WaitGroup
			wg.Go(func() { _, cerr = l.app.CreateGrant(ctx, a.id, view(asset, m)) })
			if i%2 == 0 {
				wg.Go(func() { _, rerr = l.app.SetMembershipStatus(ctx, a.id, m, "removed") })
			} else {
				wg.Go(func() { _, terr = l.app.Tombstone(ctx, a.id, asset) })
			}
			wg.Wait()
			if rerr != nil || terr != nil || errors.Is(cerr, ErrOutcomeUnknown) {
				t.Fatalf("round %d: remove %v tombstone %v create %v", i, rerr, terr, cerr)
			}
			if l.decide(t, a.id, asset, m, "view") {
				t.Fatalf("round %d: grant effective after removal/tombstone", i)
			}
			if cerr == nil {
				created["create first"]++
			} else {
				created["refused (removal first)"]++
			}
		}
		t.Logf("10 races: %v; never effective afterwards", created)
	})

	t.Run("revocation vs concurrent decisions", func(t *testing.T) {
		asset := l.bareAsset(t, a)
		g, err := l.app.CreateGrant(ctx, a.id, view(asset, a.mem))
		if err != nil {
			t.Fatal(err)
		}
		var revokedAt atomic.Int64
		var late, decisions atomic.Int64
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				for {
					select {
					case <-stop:
						return
					default:
					}
					started := time.Now().UnixNano()
					ok, err := l.app.AccessAllowed(ctx, a.id, asset, a.mem, "view")
					if err != nil {
						t.Error(err)
						return
					}
					if r := revokedAt.Load(); r != 0 && started > r {
						decisions.Add(1)
						if ok {
							late.Add(1)
						}
					}
				}
			})
		}
		time.Sleep(100 * time.Millisecond)
		if _, err := l.app.RevokeGrant(ctx, a.id, g); err != nil {
			t.Fatal(err)
		}
		revokedAt.Store(time.Now().UnixNano())
		time.Sleep(300 * time.Millisecond)
		close(stop)
		wg.Wait()
		if late.Load() != 0 || decisions.Load() == 0 {
			t.Fatalf("%d of %d decisions started after RevokeGrant returned released a key", late.Load(), decisions.Load())
		}
		t.Logf("%d decisions after RevokeGrant returned: 0 allowed", decisions.Load())
	})

	t.Run("concurrent adoption of one pending row: exactly one create entry", func(t *testing.T) {
		asset := l.bareAsset(t, a)
		id := l.legacyGrant(t, a.id, asset, a.mem)
		var changes, conflicts atomic.Int64
		var wg sync.WaitGroup
		for range 6 {
			wg.Go(func() {
				res, err := l.app.AdoptGrant(ctx, a.id, id)
				switch {
				case err == nil && res == "change":
					changes.Add(1)
				case errors.Is(err, ErrConflict):
					conflicts.Add(1)
				default:
					t.Errorf("adopt: %q %v", res, err)
				}
			})
		}
		wg.Wait()
		if changes.Load() != 1 || len(l.facts(t, id)) != 1 || !l.decide(t, a.id, asset, a.mem, "view") {
			t.Fatalf("changes=%d conflicts=%d facts=%d", changes.Load(), conflicts.Load(), len(l.facts(t, id)))
		}
	})

	t.Run("cross-tenant attempts are refused before the ledger", func(t *testing.T) {
		var bGrant string
		l.query(t, b.id, []any{&bGrant}, `SELECT id::text FROM bb.grants WHERE asset_id=$1`, b.asset)
		before := len(l.facts(t, bGrant))
		var wg sync.WaitGroup
		errs := make([]error, 6)
		wg.Go(func() { _, errs[0] = l.app.CreateGrant(ctx, a.id, view(b.asset, a.mem)) })
		wg.Go(func() { _, errs[1] = l.app.CreateGrant(ctx, a.id, view(a.asset, b.mem)) })
		wg.Go(func() { _, errs[2] = l.app.RevokeGrant(ctx, a.id, bGrant) })
		wg.Go(func() { _, errs[3] = l.app.ShortenGrant(ctx, a.id, bGrant, time.Now()) })
		wg.Go(func() { _, errs[4] = l.app.AdoptGrant(ctx, a.id, bGrant) })
		wg.Go(func() {
			_, errs[5] = l.app.CreateGrant(ctx, a.id, GrantSpec{Room: b.room, Membership: a.mem, Actions: []string{"view"}})
		})
		wg.Wait()
		for i, err := range errs {
			if err == nil || errors.Is(err, ErrOutcomeUnknown) {
				t.Errorf("attempt %d: must be refused before the ledger, got %v", i, err)
			}
		}
		if after := len(l.facts(t, bGrant)); after != before {
			t.Fatalf("tenant A's attempts wrote %d ledger entries about B's grant", after-before)
		}
		if ok, err := l.app.AccessAllowed(ctx, b.id, b.asset, b.mem, "view"); err != nil || !ok {
			t.Fatalf("B's grant must be untouched: %v %v", ok, err)
		}
	})
}

// Restore/replay reconstructs grant creation in seq order.
func TestGrantReplay(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a := l.a
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}
	view := func(asset, mem string) GrantSpec {
		return GrantSpec{Asset: asset, Membership: mem, Actions: []string{"view"}}
	}
	// before the backup: a ledgered grant, and a pending (owner-inserted, legacy) row
	pre, pending := l.bareAsset(t, a), l.bareAsset(t, a)
	gPre, err := l.app.CreateGrant(ctx, a.id, view(pre, a.mem))
	if err != nil {
		t.Fatal(err)
	}
	pid := l.legacyGrant(t, a.id, pending, a.mem)

	backup := l.dbName + "_gbk"
	mustExec(t, l.super, fmt.Sprintf(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='%s' AND pid<>pg_backend_pid()`, l.dbName))
	mustExec(t, l.super, fmt.Sprintf(`CREATE DATABASE %s TEMPLATE %s`, backup, l.dbName))
	l.resetPools()
	t.Cleanup(func() {
		for _, d := range []string{backup, l.dbName + "_old"} {
			_, _ = l.super.Exec(ctx, "DROP DATABASE IF EXISTS "+d+" WITH (FORCE)")
		}
	})

	// after the backup: adopt + shorten the pending row, create a new grant, revoke the old one
	if _, err := l.app.AdoptGrant(ctx, a.id, pid); err != nil {
		t.Fatal(err)
	}
	exp := l.dbNow(t).Add(time.Hour).Truncate(time.Microsecond)
	if _, err := l.app.ShortenGrant(ctx, a.id, pid, exp); err != nil {
		t.Fatal(err)
	}
	post := l.bareAsset(t, a)
	gPost, err := l.app.CreateGrant(ctx, a.id, view(post, a.mem))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.app.RevokeGrant(ctx, a.id, gPre); err != nil {
		t.Fatal(err)
	}
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}

	// RESTORE in place
	mustExec(t, l.super, fmt.Sprintf(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname IN ('%s','%s') AND pid<>pg_backend_pid()`, l.dbName, backup))
	mustExec(t, l.super, fmt.Sprintf(`ALTER DATABASE %s RENAME TO %s_old`, l.dbName, l.dbName))
	mustExec(t, l.super, fmt.Sprintf(`ALTER DATABASE %s RENAME TO %s`, backup, l.dbName))
	l.resetPools()
	var pendingCreated *int64
	l.query(t, a.id, []any{&pendingCreated}, `SELECT created_seq FROM bb.grants WHERE id=$1`, pid)
	if pendingCreated != nil {
		t.Fatal("setup: the restored DB must hold the row as pending")
	}
	rep, err := l.rec.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("replay after restore: %d entries, %d applied, conflicts %v", rep.Entries, rep.Applied, rep.Conflicts)
	var created int64
	var gotExp time.Time
	l.query(t, a.id, []any{&created, &gotExp}, `SELECT created_seq, expires_at FROM bb.grants WHERE id=$1`, pid)
	f := l.facts(t, pid)
	if len(f) != 2 || created != f[0].Seq || !gotExp.Equal(exp) {
		t.Fatalf("replay must apply create (seq %d) then expiry in order: created_seq=%d expires_at=%s facts=%+v", f[0].Seq, created, gotExp, f)
	}
	if len(rep.Conflicts) != 1 || !strings.Contains(rep.Conflicts[0], gPost) {
		t.Fatalf("the post-backup grant's row is gone: exactly one conflict expected, got %v", rep.Conflicts)
	}
	if !l.decide(t, a.id, pending, a.mem, "view") || l.decide(t, a.id, pre, a.mem, "view") || l.decide(t, a.id, post, a.mem, "view") {
		t.Fatal("after replay: adopted grant allows; revoked denies; lost row denies")
	}
	t.Log("restored DB: adoption + shortening replayed in seq order; revoked grant stays revoked; a grant created after the backup is lost (fail closed, reported as a conflict)")
}

// Independent review of PR #21 (F1-F6): each case fails without its fix.
func TestGrantReviewR1(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a := l.a
	// Decisions fail closed (BB503) once the last reconcile is older than
	// max_staleness (60 s). The subtests run one after another, so under host
	// load the suite outlives one reconcile; each subtest starts freshly
	// reconciled, as a deployment that reconciles continuously would be.
	fresh := func(t *testing.T) {
		t.Helper()
		if _, err := l.rec.Run(ctx); err != nil {
			t.Fatal(err)
		}
	}
	fresh(t)
	const iss = "https://idp.test"
	member := func(sub string) string { return l.mkMember(t, a.id, sub) } // a membership of a.id for subject sub
	as := func(sub, asset, mem string) bool {
		t.Helper()
		ok, err := l.app.AccessAllowedAs(ctx, a.id, iss, sub, asset, mem, "view")
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}

	t.Run("F1 a main-DB owner with the receipt key cannot forge a state answer", func(t *testing.T) {
		var kr []byte // what a main-DB owner can read
		if err := l.owner.Pool.QueryRow(ctx, `SELECT key FROM bb.ledger_key WHERE id = 1`).Scan(&kr); err != nil {
			t.Fatal(err)
		}
		var holds bool
		if err := l.owner.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM bb.ledger_key WHERE key = $1)`, l.stateKey).Scan(&holds); err != nil || holds {
			t.Fatalf("the main DB must not hold the state key (%v)", err)
		}
		// The DBA forges a grant row ...
		asset := l.bareAsset(t, a)
		id := randUUID(t, l)
		l.dba(t, a.id, fmt.Sprintf(`INSERT INTO bb.grants(tenant_id,id,asset_id,membership_id,actions,created_seq) VALUES('%s','%s','%s','%s','{view}',1)`, a.id, id, asset, a.mem))
		digest := grantDigest(a.id, l.grantRowOf(t, a.id, id))
		var role, mi, ms string // the forged ledger must also record the membership's creation (DATA-06)
		l.query(t, a.id, []any{&role, &mi, &ms}, memberCols, a.mem)
		mdigest := membershipDigest(a.id, a.mem, mi, ms, role)
		// ... and, from a network position on the control→ledger link, answers
		// with a ledger it controls, which "records" the creation and signs with kr.
		evil := l.ledgerDB + "_evil"
		mustExec(t, l.super, "CREATE DATABASE "+evil)
		t.Cleanup(func() { _, _ = l.super.Exec(ctx, "DROP DATABASE IF EXISTS "+evil+" WITH (FORCE)") })
		ec, err := pgx.Connect(ctx, onDB(t, l.dsn, evil))
		if err != nil {
			t.Fatal(err)
		}
		if err := ledger.Init(ctx, ec); err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{
			`INSERT INTO ledger_key VALUES (1, decode(repeat('11', 32), 'hex'))`,
			fmt.Sprintf(`INSERT INTO ledger_state_key VALUES (1, decode('%x', 'hex'))`, kr),
			// The attacker owns this database: the ROLLBACK chain_insert trigger does not bind them.
			`ALTER TABLE entries DISABLE TRIGGER chain_insert`,
			fmt.Sprintf(`INSERT INTO entries VALUES (1, '%s', 'grant.create', '%s', '%s', now(), decode(repeat('00',32),'hex'), decode(repeat('01',32),'hex'), decode(repeat('02',32),'hex'))`, a.id, id, digest),
			fmt.Sprintf(`INSERT INTO entries VALUES (2, '%s', 'membership.create', '%s', '%s', now(), decode(repeat('01',32),'hex'), decode(repeat('03',32),'hex'), decode(repeat('04',32),'hex'))`, a.id, a.mem, mdigest),
		} {
			if _, err := ec.Exec(ctx, s); err != nil {
				t.Fatal(err)
			}
		}
		ec.Close(ctx)
		ep, err := pgxpool.New(ctx, onDB(t, l.dsn, evil))
		if err != nil {
			t.Fatal(err)
		}
		defer ep.Close()
		forged := l.app
		forged.Ledger = ledger.Store{Pool: ep, StateKey: kr}
		if ok, err := forged.AccessAllowed(ctx, a.id, asset, a.mem, "view"); err != nil || !ok {
			t.Fatalf("control: a verifier keyed with the main DB's key accepts the forgery (the pre-fix design): %v %v", ok, err)
		}
		genuine := l.app
		genuine.Ledger = ledger.Store{Pool: ep, Key: l.ledgerKey, StateKey: l.stateKey}
		ok, err := genuine.AccessAllowed(ctx, a.id, asset, a.mem, "view")
		if ok || !errors.Is(err, ErrAuthzPending) {
			t.Fatalf("FORGED state answer accepted: allowed=%v err=%v", ok, err)
		}
		t.Logf("forged answer MACed with the main DB's receipt key: rejected (%v)", err)
	})

	t.Run("F2 re-pointing a membership or editing a subject does not move a grant", func(t *testing.T) {
		fresh(t)
		victim, asset := member("victim-"+randHex(4)), l.bareAsset(t, a)
		var vsub string
		l.query(t, a.id, []any{&vsub}, `SELECT subject FROM bb.grantee($1)`, victim)
		if _, err := l.app.CreateGrant(ctx, a.id, GrantSpec{Asset: asset, Membership: victim, Actions: []string{"view"}}); err != nil {
			t.Fatal(err)
		}
		if !l.decide(t, a.id, asset, victim, "view") || !as(vsub, asset, victim) || as("someone-else", asset, victim) {
			t.Fatal("control: the grant serves exactly its grantee")
		}
		var attacker string
		if err := l.app.Pool.QueryRow(ctx, `SELECT bb.resolve_subject($1, $2)::text`, iss, "attacker-1").Scan(&attacker); err != nil {
			t.Fatal(err)
		}
		l.asSuper(t, `ALTER TABLE bb.memberships DISABLE TRIGGER USER`,
			fmt.Sprintf(`UPDATE bb.memberships SET subject_id = '%s' WHERE id = '%s'`, attacker, victim), `ALTER TABLE bb.memberships ENABLE TRIGGER USER`)
		if !l.dbOnly(t, a.id, asset, victim, "view") {
			t.Fatal("setup: the re-pointed membership must make the DB allow on its own")
		}
		if l.decide(t, a.id, asset, victim, "view") || as("attacker-1", asset, victim) {
			t.Fatal("RE-POINTED membership: the grant served another person")
		}
		t.Log("memberships.subject_id re-pointed: DB alone ALLOW → AccessAllowed DENY, AccessAllowedAs(attacker) DENY")

		v2, asset2 := member("victim2-"+randHex(4)), l.bareAsset(t, a)
		if _, err := l.app.CreateGrant(ctx, a.id, GrantSpec{Asset: asset2, Membership: v2, Actions: []string{"view"}}); err != nil {
			t.Fatal(err)
		}
		l.asSuper(t, fmt.Sprintf(`UPDATE bb.subjects SET subject = 'attacker-2' WHERE id = (SELECT subject_id FROM bb.memberships WHERE id = '%s')`, v2))
		if !l.dbOnly(t, a.id, asset2, v2, "view") {
			t.Fatal("setup: the edited subject must make the DB allow on its own")
		}
		if l.decide(t, a.id, asset2, v2, "view") || as("attacker-2", asset2, v2) {
			t.Fatal("EDITED subject: the grant served another person")
		}
		t.Log("bb.subjects.subject edited: DB alone ALLOW → AccessAllowed DENY, AccessAllowedAs(attacker) DENY")
	})

	t.Run("F4 only legacy rows can be adopted, and only while their targets are active", func(t *testing.T) {
		fresh(t)
		asset := l.bareAsset(t, a)
		var forged string
		l.query(t, a.id, []any{&forged}, `INSERT INTO bb.grants(tenant_id,asset_id,membership_id,actions) VALUES($1,$2,$3,'{view}') RETURNING id::text`, a.id, asset, a.mem)
		for name, lz := range map[string]Lifecycle{"owner": l.owner, "app": l.app} {
			if res, err := lz.AdoptGrant(ctx, a.id, forged); err == nil || errors.Is(err, ErrOutcomeUnknown) {
				t.Fatalf("%s adopted a post-migration pending row: %q %v", name, res, err)
			}
		}
		if n := len(l.facts(t, forged)); n != 0 || l.decide(t, a.id, asset, a.mem, "view") {
			t.Fatalf("forged pending row: %d ledger entries", n)
		}
		removed := member("leaver-" + randHex(4))
		lr := l.legacyGrant(t, a.id, l.bareAsset(t, a), removed)
		if _, err := l.app.SetMembershipStatus(ctx, a.id, removed, "removed"); err != nil {
			t.Fatal(err)
		}
		var expired string
		l.query(t, a.id, []any{&expired}, `INSERT INTO bb.grants(tenant_id,asset_id,membership_id,actions,expires_at) VALUES($1,$2,$3,'{view}',now()-interval '1 minute') RETURNING id::text`, a.id, l.bareAsset(t, a), a.mem)
		l.markLegacy(t, expired)
		for name, g := range map[string]string{"legacy row of a removed member": lr, "expired legacy row": expired} {
			if _, err := l.owner.AdoptGrant(ctx, a.id, g); !errors.Is(err, ErrWrongState) {
				t.Fatalf("%s: want ErrWrongState, got %v", name, err)
			}
		}
		ok := l.legacyGrant(t, a.id, l.bareAsset(t, a), a.mem)
		if res, err := l.owner.AdoptGrant(ctx, a.id, ok); err != nil || res != "change" {
			t.Fatalf("control: a valid legacy row is adopted: %q %v", res, err)
		}
	})

	t.Run("N1 adoption is idempotent across a lost commit", func(t *testing.T) {
		fresh(t)
		asset := l.bareAsset(t, a)
		g := l.legacyGrant(t, a.id, asset, a.mem)
		ph := l.owner
		ph.afterAppend = failing
		if _, err := ph.AdoptGrant(ctx, a.id, g); !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("setup: %v", err)
		}
		if res, err := l.owner.AdoptGrant(ctx, a.id, g); err != nil || res != "change" {
			t.Fatalf("retry: %q %v", res, err)
		}
		if f := l.facts(t, g); len(f) != 1 || !l.decide(t, a.id, asset, a.mem, "view") {
			t.Fatalf("retry must reuse the first entry: %d adoption entries", len(f))
		}
	})

	t.Run("F4 closing adoption is permanent and ledger-enforced", func(t *testing.T) {
		fresh(t)
		// a separate tenant, so closing does not affect the other subtests
		c := l.seed(t, "tenant-c-"+randHex(3))
		l.markMemberLegacy(t, c.mem) // its seeded owner membership predates 0009 (DATA-06)
		if _, err := l.owner.AdoptMembership(ctx, c.id, c.mem); err != nil {
			t.Fatal(err)
		}
		var seedG string
		l.query(t, c.id, []any{&seedG}, `SELECT id::text FROM bb.grants WHERE asset_id=$1`, c.asset)
		l.markLegacy(t, seedG)
		if _, err := l.owner.AdoptGrant(ctx, c.id, seedG); err != nil {
			t.Fatal(err)
		}
		late := l.legacyGrant(t, c.id, l.bareAsset(t, c), c.mem)
		if _, err := l.app.CloseAdoption(ctx, c.id); err == nil {
			t.Fatal("closing adoption is privileged")
		}
		if res, err := l.owner.CloseAdoption(ctx, c.id); err != nil || res != "change" {
			t.Fatalf("close: %q %v", res, err)
		}
		before := len(l.facts(t, late))
		if _, err := l.owner.AdoptGrant(ctx, c.id, late); !errors.Is(err, ErrWrongState) || len(l.facts(t, late)) != before {
			t.Fatalf("adoption after close must be refused before the ledger: %v", err)
		}
		l.fresh(t) // keep the authorization state within max_staleness on a slow host
		if ok, err := l.app.AccessAllowed(ctx, c.id, c.asset, c.mem, "view"); err != nil || !ok {
			t.Fatalf("control: a grant adopted before closing still works (%v %v)", ok, err)
		}
		// The superuser (triggers off) reopens the window in the main DB and adopts.
		asset := l.bareAsset(t, c)
		g := l.legacyGrant(t, c.id, asset, c.mem)
		l.asSuper(t, `ALTER TABLE bb.tenants DISABLE TRIGGER adoption_closed_guard`,
			fmt.Sprintf(`UPDATE bb.tenants SET adoption_closed_seq = NULL WHERE id = '%s'`, c.id), `ALTER TABLE bb.tenants ENABLE TRIGGER adoption_closed_guard`)
		if _, err := l.owner.AdoptGrant(ctx, c.id, g); err != nil {
			t.Fatalf("setup: the reopened DB accepts the adoption: %v", err)
		}
		if !l.dbOnly(t, c.id, asset, c.mem, "view") {
			t.Fatal("setup: the DB must allow on its own")
		}
		if ok, err := l.app.AccessAllowed(ctx, c.id, asset, c.mem, "view"); err != nil || ok {
			t.Fatalf("adoption after the ledgered close authorized a key release: %v %v", ok, err)
		}
		t.Log("adoption window reopened in the DB by the superuser + adopt: DB alone ALLOW → with the ledger DENY (close is a ledger fact)")
	})

	t.Run("F5 a create whose ledger append errored is abandoned", func(t *testing.T) {
		fresh(t)
		down, err := pgxpool.New(ctx, onDB(t, l.ledgerDSN, "no_such_ledger"))
		if err != nil {
			t.Fatal(err)
		}
		defer down.Close()
		lz := l.app
		lz.Ledger = ledger.Store{Pool: down}
		asset := l.bareAsset(t, a)
		_, err = lz.CreateGrant(ctx, a.id, GrantSpec{Asset: asset, Membership: a.mem, Actions: []string{"view"}})
		if !errors.Is(err, ErrOutcomeUnknown) || !strings.Contains(err.Error(), "abandon") {
			t.Fatalf("append error on create must be an unknown outcome with an abandon attempt: %v", err)
		}
		t.Logf("append error on create → %v", err)
	})

	t.Run("F6 SQL/Go digest disagreement is refused before the ledger", func(t *testing.T) {
		fresh(t)
		var def string
		if err := l.owner.Pool.QueryRow(ctx, `SELECT pg_get_functiondef('bb.grant_row_digest(uuid)'::regprocedure)`).Scan(&def); err != nil {
			t.Fatal(err)
		}
		if _, err := l.owner.Pool.Exec(ctx, `CREATE OR REPLACE FUNCTION bb.grant_row_digest(p_id uuid) RETURNS text LANGUAGE sql STABLE
			SET search_path = pg_catalog, pg_temp AS $$ SELECT pg_catalog.repeat('a', 32) $$`); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := l.owner.Pool.Exec(ctx, def); err != nil {
				t.Fatal(err)
			}
		}()
		all, _ := l.ledger.Since(ctx, 0, nil)
		_, err := l.app.CreateGrant(ctx, a.id, GrantSpec{Asset: l.bareAsset(t, a), Membership: a.mem, Actions: []string{"view"}})
		after, _ := l.ledger.Since(ctx, 0, nil)
		if err == nil || !strings.Contains(err.Error(), "disagree") || len(after) != len(all) {
			t.Fatalf("digest disagreement: err=%v, %d new ledger entries", err, len(after)-len(all))
		}
	})
}

// F4: the real migration path. Rows that exist when 0006 runs become legacy;
// rows inserted afterwards never are, for any role, and the flag is immutable.
func TestGrantLegacyMigration(t *testing.T) {
	ctx := context.Background()
	f := setup(t) // only for its server connection and role cleanup
	owner, pass, dbn := "bb_lgm_"+randHex(4), randHex(16), "bb_lgm_"+randHex(6)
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
		if n >= "migrations/0006" {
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
	sc, err := pgx.Connect(ctx, onDB(t, f.dsn, dbn)) // superuser: rows of a pre-0006 deployment
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close(ctx)
	insertGrant := func() (id string) {
		t.Helper()
		err := sc.QueryRow(ctx, `WITH t AS (INSERT INTO bb.tenants(id,slug,product) VALUES(gen_random_uuid(),'lg-'||substr(md5(random()::text),1,8),'data_pool') RETURNING id),
			s AS (INSERT INTO bb.subjects(issuer,subject) VALUES('https://idp.test', md5(random()::text)) RETURNING id),
			m AS (INSERT INTO bb.memberships(tenant_id,subject_id,role) SELECT t.id, s.id, 'owner' FROM t, s RETURNING id, tenant_id),
			w AS (INSERT INTO bb.workspaces(tenant_id,name) SELECT id, 'w' FROM t RETURNING id, tenant_id),
			a AS (INSERT INTO bb.assets(tenant_id,workspace_id,owner_id) SELECT w.tenant_id, w.id, m.id FROM w, m RETURNING id, tenant_id)
			INSERT INTO bb.grants(tenant_id,asset_id,membership_id,actions,expires_at) SELECT a.tenant_id, a.id, m.id, '{view}', now() + interval '1 day' FROM a, m RETURNING id::text`).Scan(&id)
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	pre := insertGrant()
	if err := Migrate(ctx, oc); err != nil {
		t.Fatal(err)
	}
	post := insertGrant() // superuser, triggers on
	var preLegacy, postLegacy, preInit bool
	if err := sc.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM bb.grant_legacy_ids WHERE grant_id=$1), EXISTS (SELECT 1 FROM bb.grant_legacy_ids WHERE grant_id=$2),
		(SELECT expires_at_initial = expires_at AND created_seq IS NULL FROM bb.grants WHERE id=$1)`, pre, post).Scan(&preLegacy, &postLegacy, &preInit); err != nil {
		t.Fatal(err)
	}
	if !preLegacy || postLegacy || !preInit {
		t.Fatalf("pre-0006 row legacy=%v (initial expiry kept, pending=%v); post-0006 row legacy=%v", preLegacy, preInit, postLegacy)
	}
	for _, s := range []string{
		fmt.Sprintf(`INSERT INTO bb.grant_legacy_ids SELECT id, tenant_id FROM bb.grants WHERE id = '%s'`, post),
		fmt.Sprintf(`DELETE FROM bb.grant_legacy_ids WHERE grant_id = '%s'`, pre),
		`UPDATE bb.grant_legacy_ids SET tenant_id = tenant_id`, `TRUNCATE bb.grant_legacy_ids`,
	} {
		if _, err := sc.Exec(ctx, s); pgCode(err) != "42501" {
			t.Fatalf("%s: the legacy set must be unwritable for every role (triggers on), got %v", s, err)
		}
	}
	t.Log("0006 on a populated DB: existing row recorded in bb.grant_legacy_ids, later insert not; set unwritable even for the superuser (triggers on)")
}
