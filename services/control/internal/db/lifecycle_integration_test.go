//go:build integration

package db

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/EyalWorkNow/blackbox/services/control/internal/storage"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// lc is the DATA-04 harness: main DB (fixture), a separate ledger database,
// and a real S3-compatible bucket with versioning enabled.
type lc struct {
	*fixture
	ledgerDB   string
	ledgerDSN  string // writer credentials
	ledgerOwn  string // ledger owner DSN (tests that simulate a skewed ledger clock)
	ledgerKey  []byte // receipt key (the main DB holds it too)
	stateKey   []byte // state key: ledger DB + decision process only
	ledgerID   string
	ledger     ledger.Store
	appPool    *pgxpool.Pool
	app, owner Lifecycle
	rec        Reconciler
	s3         storage.S3
}

func setupLifecycle(t *testing.T) *lc {
	t.Helper()
	ctx := context.Background()
	f := setup(t)
	l := &lc{fixture: f, ledgerDB: f.dbName + "_ledger"}
	owner, opass := "bb_lgown_"+randHex(4), randHex(16)
	writer, wpass := "bb_lgw_"+randHex(4), randHex(16)
	for _, s := range []string{
		fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE", owner, opass),
		fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE", writer, wpass),
		fmt.Sprintf("CREATE DATABASE %s OWNER %s", l.ledgerDB, owner),
	} {
		mustExec(t, f.super, s)
	}
	f.extra = append(f.extra, writer, owner)
	t.Cleanup(func() { _, _ = f.super.Exec(ctx, "DROP DATABASE IF EXISTS "+l.ledgerDB+" WITH (FORCE)") })
	c, err := pgx.Connect(ctx, withUser(t, f.dsn, l.ledgerDB, owner, opass, ""))
	if err != nil {
		t.Fatal(err)
	}
	l.ledgerKey, l.stateKey = []byte(randHex(32)), []byte(randHex(32))
	if err := errors.Join(ledger.Init(ctx, c), ledger.SetKey(ctx, c, l.ledgerKey), ledger.SetStateKey(ctx, c, l.stateKey), ledger.GrantWriter(ctx, c, writer)); err != nil {
		t.Fatal(err)
	}
	c.Close(ctx)
	oc, err := f.owner.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetLedgerKey(ctx, oc.Conn(), l.ledgerKey); err != nil {
		t.Fatal(err)
	}
	oc.Release()
	l.ledgerDSN = withUser(t, f.dsn, l.ledgerDB, writer, wpass, "")
	l.ledgerOwn = withUser(t, f.dsn, l.ledgerDB, owner, opass, "")
	lp, err := pgxpool.New(ctx, l.ledgerDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lp.Close)
	l.ledger = ledger.Store{Pool: lp, Key: l.ledgerKey, StateKey: l.stateKey}
	if l.ledgerID, err = l.ledger.ID(ctx); err != nil {
		t.Fatal(err)
	}
	if l.appPool, err = NewPool(ctx, withUser(t, f.dsn, f.dbName, f.appRole, f.appPass, "pool_max_conns=8")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.appPool.Close)
	l.app = Lifecycle{Sc: f.sc, Pool: l.appPool, Ledger: l.ledger, DisableAnchor: true}
	l.owner = Lifecycle{Sc: f.sc, Pool: f.owner, Ledger: l.ledger, DisableAnchor: true}
	// The seed inserted one owner membership per tenant as the owner, after the
	// migrations: a pending, non-legacy row. Mark it legacy as if it predated 0009
	// and adopt it, i.e. ledger its binding to its person (DATA-06).
	for _, tn := range []tenantRows{f.a, f.b} {
		l.markMemberLegacy(t, tn.mem)
		if _, err := l.owner.AdoptMembership(ctx, tn.id, tn.mem); err != nil {
			t.Fatalf("adopt seeded membership: %v", err)
		}
	}
	// The seed inserted one grant per tenant as the owner, after the migrations:
	// a pending, non-legacy row. Mark it legacy as if it predated 0006
	// (superuser, triggers off) and adopt it, i.e. ledger its creation (DATA-05).
	for _, tn := range []tenantRows{f.a, f.b} {
		var g string
		l.query(t, tn.id, []any{&g}, `SELECT id::text FROM bb.grants WHERE asset_id=$1`, tn.asset)
		l.markLegacy(t, g)
		if _, err := l.owner.AdoptGrant(ctx, tn.id, g); err != nil {
			t.Fatalf("adopt seeded grant: %v", err)
		}
	}
	l.rec = Reconciler{Owner: f.owner, Sc: f.sc, Ledger: l.ledger, LedgerID: l.ledgerID, DisableAnchor: true}
	l.s3 = newBucket(t)
	return l
}

func newBucket(t *testing.T) storage.S3 {
	t.Helper()
	ctx := context.Background()
	ep, ak, sk := os.Getenv("BLACKBOX_TEST_S3_ENDPOINT"), os.Getenv("BLACKBOX_TEST_S3_ACCESS_KEY"), os.Getenv("BLACKBOX_TEST_S3_SECRET_KEY")
	if ep == "" || ak == "" || sk == "" {
		t.Fatal("BLACKBOX_TEST_S3_ENDPOINT/_ACCESS_KEY/_SECRET_KEY not set (real object storage required; never skipped silently)")
	}
	c := s3.New(s3.Options{Region: "us-east-1", BaseEndpoint: aws.String(ep), UsePathStyle: true,
		Credentials: credentials.NewStaticCredentialsProvider(ak, sk, "")})
	b := "bb-it-" + randHex(6)
	if _, err := c.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &b}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{Bucket: &b,
		VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled}}); err != nil {
		t.Fatal(err)
	}
	return storage.S3{Client: c, Bucket: b}
}

// storedVersions counts every stored version + delete marker of key.
func storedVersions(t *testing.T, s storage.S3, key string) int {
	t.Helper()
	out, err := s.Client.ListObjectVersions(context.Background(), &s3.ListObjectVersionsInput{Bucket: &s.Bucket, Prefix: &key})
	if err != nil {
		t.Fatal(err)
	}
	return len(out.Versions) + len(out.DeleteMarkers)
}

// resetPools drops every pooled connection (after backends were terminated).
func (l *lc) resetPools() {
	for _, p := range []*pgxpool.Pool{l.owner.Pool, l.app.Pool, l.fixture.app, l.ledger.Pool} {
		p.Reset()
	}
}

// onDB returns dsn pointed at another database (same server, same user).
func onDB(t *testing.T, dsn, db string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + db
	return u.String()
}

func (l *lc) asOwner(t *testing.T, tenant, sql string, args ...any) {
	t.Helper()
	if err := l.sc.InTenant(context.Background(), l.owner.Pool, tenant, func(tx pgx.Tx) error { _, err := tx.Exec(context.Background(), sql, args...); return err }); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func (l *lc) query(t *testing.T, tenant string, dst []any, sql string, args ...any) {
	t.Helper()
	if err := l.sc.InTenant(context.Background(), l.owner.Pool, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), sql, args...).Scan(dst...)
	}); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func (l *lc) state(t *testing.T, tenant, asset string) (life string, held bool) {
	t.Helper()
	l.query(t, tenant, []any{&life, &held}, `SELECT lifecycle, legal_hold FROM bb.assets WHERE id=$1`, asset)
	return
}

// newAsset creates an asset with n S3-backed versions (each object written
// twice, so the versioned bucket holds 2 versions per key) and a view grant.
func (l *lc) newAsset(t *testing.T, tenant tenantRows, n int) (asset string, versions, keys []string) {
	t.Helper()
	ctx := context.Background()
	l.query(t, tenant.id, []any{&asset}, `INSERT INTO bb.assets(tenant_id,workspace_id,owner_id) VALUES($1,$2,$3) RETURNING id`, tenant.id, tenant.ws, tenant.mem)
	for i := 1; i <= n; i++ {
		var v string
		key := randHex(32)
		l.query(t, tenant.id, []any{&v}, `INSERT INTO bb.asset_versions(tenant_id,asset_id,seq,object_key,sha256,size_bytes,scan_state)
			VALUES($1,$2,$3,$4,decode(repeat('ab',32),'hex'),4,'clean') RETURNING id`, tenant.id, asset, i, key)
		key = tenant.id + "/" + key // storage key is tenant-namespaced (bb.purge_target)
		for range 2 {
			if _, err := l.s3.Client.PutObject(ctx, &s3.PutObjectInput{Bucket: &l.s3.Bucket, Key: &key, Body: bytes.NewReader([]byte("data"))}); err != nil {
				t.Fatal(err)
			}
		}
		versions, keys = append(versions, v), append(keys, key)
	}
	if _, err := l.app.CreateGrant(ctx, tenant.id, GrantSpec{Asset: asset, Membership: tenant.mem, Actions: []string{"view"}}); err != nil {
		t.Fatalf("create grant: %v", err)
	}
	return
}

func (l *lc) allowed(t *testing.T, tenant tenantRows, asset string) bool {
	t.Helper()
	ok, err := l.app.AccessAllowed(context.Background(), tenant.id, asset, tenant.mem, "view")
	if err != nil {
		t.Fatalf("access decision: %v", err)
	}
	return ok
}

func (l *lc) ledgerKinds(t *testing.T, target string) (kinds []string) {
	t.Helper()
	all, err := l.ledger.Since(context.Background(), 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range all {
		if e.TargetID == target {
			kinds = append(kinds, e.Kind)
		}
	}
	return
}

func TestDeletionLifecycle(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a := l.a
	l.asOwner(t, a.id, `UPDATE bb.tenants SET tombstone_retention='0 seconds' WHERE id=$1`, a.id) // purge due immediately in tests

	t.Run("decisions fail closed until reconciled", func(t *testing.T) {
		if _, err := l.app.AccessAllowed(ctx, a.id, a.asset, a.mem, "view"); !errors.Is(err, ErrAuthzPending) {
			t.Fatalf("never reconciled: want ErrAuthzPending, got %v", err)
		}
		if _, err := l.rec.Run(ctx); err != nil {
			t.Fatal(err)
		}
		if !l.allowed(t, a, a.asset) {
			t.Fatal("positive control: seeded view grant must allow")
		}
		if ok, _ := l.app.AccessAllowed(ctx, a.id, a.asset, a.mem, "download"); ok {
			t.Fatal("action not granted must deny")
		}
	})

	t.Run("soft delete and restore", func(t *testing.T) {
		asset, _, _ := l.newAsset(t, a, 1)
		for i, want := range []string{"change", "noop"} {
			if changed, err := l.app.Tombstone(ctx, a.id, asset); err != nil || changed != want {
				t.Fatalf("tombstone #%d: changed=%v err=%v", i, changed, err)
			}
		}
		if l.allowed(t, a, asset) {
			t.Fatal("tombstoned asset must deny")
		}
		if changed, err := l.app.Restore(ctx, a.id, asset); err != nil || changed != "change" {
			t.Fatalf("restore: %v %v", changed, err)
		}
		if !l.allowed(t, a, asset) {
			t.Fatal("restored asset (grant never revoked) must allow again")
		}
		err := l.sc.InTenant(ctx, l.appPool, a.id, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE bb.assets SET lifecycle='purged', version=version+1 WHERE id=$1`, asset)
			return err
		})
		if c := pgCode(err); c != "42501" {
			t.Fatalf("app sets lifecycle directly: want 42501, got %q", c)
		}
		// Every request is recorded, including the no-op repeat: the last request wins on replay.
		if got := strings.Join(l.ledgerKinds(t, asset), ","); got != "asset.tombstone,asset.tombstone,asset.restore" {
			t.Fatalf("ledger: %s", got)
		}
	})

	t.Run("retention blocks deletion", func(t *testing.T) {
		asset, _, _ := l.newAsset(t, a, 0)
		day := time.Now().Add(24 * time.Hour)
		if _, err := l.app.SetRetention(ctx, a.id, asset, day); err != nil {
			t.Fatal(err)
		}
		n0 := len(l.ledgerKinds(t, asset))
		if _, err := l.app.Tombstone(ctx, a.id, asset); !errors.Is(err, ErrRetained) {
			t.Fatalf("tombstone under retention: want ErrRetained, got %v", err)
		}
		if n := len(l.ledgerKinds(t, asset)); n != n0 {
			t.Fatalf("refused operation reached the ledger (%d → %d entries)", n0, n)
		}
		if _, err := l.app.SetRetention(ctx, a.id, asset, time.Now()); pgCode(err) != "42501" {
			t.Fatalf("app shortened retention: %v", err)
		}
		if _, err := l.app.SetRetention(ctx, a.id, asset, day.Add(24*time.Hour)); err != nil {
			t.Fatalf("extend retention: %v", err)
		}
	})

	t.Run("legal hold blocks purge; release is privileged", func(t *testing.T) {
		asset, _, _ := l.newAsset(t, a, 1)
		if _, err := l.app.SetLegalHold(ctx, a.id, asset, true); err != nil {
			t.Fatal(err)
		}
		if _, err := l.app.Tombstone(ctx, a.id, asset); err != nil {
			t.Fatal(err)
		}
		if _, err := l.app.BeginPurge(ctx, a.id, asset); !errors.Is(err, ErrLegalHold) {
			t.Fatalf("purge under hold: want ErrLegalHold, got %v", err)
		}
		if _, err := l.app.SetLegalHold(ctx, a.id, asset, false); pgCode(err) != "42501" {
			t.Fatalf("app released hold: %v", err)
		}
		if _, err := l.owner.SetLegalHold(ctx, a.id, asset, false); err != nil {
			t.Fatalf("privileged release: %v", err)
		}
		if st, err := l.app.BeginPurge(ctx, a.id, asset); err != nil || st != "change" {
			t.Fatalf("purge after release: %q %v", st, err)
		}
		if _, err := l.app.SetLegalHold(ctx, a.id, asset, true); err == nil {
			t.Fatal("hold accepted on a purging asset (destruction already started)")
		}
	})

	t.Run("concurrent legal hold and purge: never both", func(t *testing.T) {
		held, purged := 0, 0
		for range 15 {
			asset, _, _ := l.newAsset(t, a, 1)
			if _, err := l.app.Tombstone(ctx, a.id, asset); err != nil {
				t.Fatal(err)
			}
			// Setup: the purge must be due when the race starts. purge_after is the
			// tombstone's ledger time (retention 0 s) and the purge compares it with
			// its own transaction time; under host load the database clock was seen
			// behind purge_after (BB425 "purge not due", 1 of 30 runs). Wait on the
			// DATABASE clock, with a margin, instead of assuming it moved forward.
			for deadline := time.Now().Add(time.Minute); ; time.Sleep(20 * time.Millisecond) {
				var due bool
				l.query(t, a.id, []any{&due}, `SELECT clock_timestamp() >= purge_after + interval '100 milliseconds' FROM bb.assets WHERE id = $1`, asset)
				if due {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("setup: purge never became due")
				}
			}
			var wg sync.WaitGroup
			var holdErr, purgeErr error
			wg.Add(2)
			go func() { defer wg.Done(); _, holdErr = l.app.SetLegalHold(ctx, a.id, asset, true) }()
			go func() { defer wg.Done(); _, purgeErr = l.app.BeginPurge(ctx, a.id, asset) }()
			wg.Wait()
			life, h := l.state(t, a.id, asset)
			switch {
			case holdErr == nil && errors.Is(purgeErr, ErrLegalHold) && h && life == "tombstoned":
				held++
			case purgeErr == nil && errors.Is(holdErr, ErrWrongState) && !h && life == "purging":
				purged++
			default:
				t.Fatalf("inconsistent outcome: hold=%v purge=%v held=%v lifecycle=%s", holdErr, purgeErr, h, life)
			}
		}
		t.Logf("15 races: hold won %d, purge won %d, never both", held, purged)
	})

	t.Run("concurrent delete and restore converge and match the ledger", func(t *testing.T) {
		asset, _, _ := l.newAsset(t, a, 1)
		var wg sync.WaitGroup
		for i := range 12 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var err error
				if i%2 == 0 {
					_, err = l.app.Tombstone(ctx, a.id, asset)
				} else {
					_, err = l.app.Restore(ctx, a.id, asset)
				}
				if err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		before, _ := l.state(t, a.id, asset)
		rep, err := l.rec.Run(ctx)
		if err != nil || len(rep.Conflicts) > 0 {
			t.Fatalf("reconcile: %+v %v", rep, err)
		}
		if after, _ := l.state(t, a.id, asset); after != before {
			t.Fatalf("DB and ledger disagreed: %s before reconcile, %s after", before, after)
		}
		// Restore vs purge race: exactly one wins.
		if _, err := l.app.Tombstone(ctx, a.id, asset); err != nil {
			t.Fatal(err)
		}
		var rErr, pErr error
		wg.Add(2)
		go func() { defer wg.Done(); _, rErr = l.app.Restore(ctx, a.id, asset) }()
		go func() { defer wg.Done(); _, pErr = l.app.BeginPurge(ctx, a.id, asset) }()
		wg.Wait()
		life, _ := l.state(t, a.id, asset)
		if !((rErr == nil && errors.Is(pErr, ErrWrongState) && life == "active") || (pErr == nil && errors.Is(rErr, ErrConflict) && life == "purging")) {
			t.Fatalf("restore=%v purge=%v lifecycle=%s", rErr, pErr, life)
		}
	})

	t.Run("purge deletes every stored version; interrupted purge resumes; idempotent", func(t *testing.T) {
		asset, versions, keys := l.newAsset(t, a, 2)
		live, liveVersions, liveKeys := l.newAsset(t, a, 1)
		if n := storedVersions(t, l.s3, keys[0]); n != 2 {
			t.Fatalf("fixture: %d stored versions, want 2", n)
		}
		// A live object must never be deletable through the purge path.
		if st, err := l.app.DeleteObject(ctx, a.id, liveVersions[0], l.s3); !errors.Is(err, ErrWrongState) {
			t.Fatalf("delete object of live asset: state=%q err=%v", st, err)
		}
		if n := storedVersions(t, l.s3, liveKeys[0]); n != 2 {
			t.Fatalf("live object touched: %d versions left", n)
		}
		if _, err := l.app.Tombstone(ctx, a.id, asset); err != nil {
			t.Fatal(err)
		}
		if st, err := l.app.BeginPurge(ctx, a.id, asset); err != nil || st != "change" {
			t.Fatalf("begin purge: %q %v", st, err)
		}
		if st, err := l.app.BeginPurge(ctx, a.id, asset); err != nil || st != "noop" {
			t.Fatalf("repeat begin purge: %q %v", st, err)
		}
		var queued int
		l.query(t, a.id, []any{&queued}, `SELECT count(*) FROM bb.outbox WHERE kind='object.delete_requested' AND payload->>'asset_id'=$1::text`, asset)
		if queued != 2 {
			t.Fatalf("delete requests queued: %d", queued)
		}
		if st, err := l.app.DeleteObject(ctx, a.id, versions[0], l.s3); err != nil || st != "change" {
			t.Fatalf("first object: %q %v", st, err)
		}
		// --- worker "crashes" here; the event is redelivered ---
		if st, err := l.app.DeleteObject(ctx, a.id, versions[0], l.s3); err != nil || st != "noop" {
			t.Fatalf("redelivered first object: %q %v", st, err)
		}
		if l.allowed(t, a, asset) {
			t.Fatal("purging asset must deny")
		}
		if st, err := l.app.DeleteObject(ctx, a.id, versions[1], l.s3); err != nil || st != "change" {
			t.Fatalf("last object: %q %v", st, err)
		}
		if life, _ := l.state(t, a.id, asset); life != "purged" {
			t.Fatalf("after last object: %s", life)
		}
		for _, k := range keys {
			if n := storedVersions(t, l.s3, k); n != 0 {
				t.Fatalf("object %s: %d versions/markers still stored after purge", k, n)
			}
		}
		if got := strings.Join(l.ledgerKinds(t, asset), ","); got != "asset.tombstone,asset.purge,asset.purge" { // the repeated request is recorded too
			t.Fatalf("ledger: %s", got)
		}
		if _, err := l.app.Restore(ctx, a.id, asset); !errors.Is(err, ErrConflict) {
			t.Fatalf("restore after purge: %v", err)
		}
		// Audit preservation: the asset tombstone row, its grants and its events stay.
		var rows, grants, events int
		l.query(t, a.id, []any{&rows, &grants, &events}, `SELECT (SELECT count(*) FROM bb.assets WHERE id=$1 AND lifecycle='purged'),
			(SELECT count(*) FROM bb.grants WHERE asset_id=$1), (SELECT count(*) FROM bb.outbox WHERE payload->>'asset_id'=$1::text)`, asset)
		if rows != 1 || grants != 1 || events < 4 {
			t.Fatalf("audit trail lost: asset=%d grants=%d events=%d", rows, grants, events)
		}
		if !l.allowed(t, a, live) {
			t.Fatal("unrelated live asset must still allow")
		}
	})
}

func TestTenantOffboarding(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	b := l.b
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}
	keep, _, _ := l.newAsset(t, b, 1)
	held, _, _ := l.newAsset(t, b, 1)
	if _, err := l.app.SetLegalHold(ctx, b.id, held, true); err != nil {
		t.Fatal(err)
	}
	if !l.allowed(t, b, keep) {
		t.Fatal("positive control")
	}
	if err := l.owner.Offboard(ctx, b.id); err != nil {
		t.Fatal(err)
	}
	if err := l.owner.Offboard(ctx, b.id); err != nil {
		t.Fatalf("offboard must be idempotent: %v", err)
	}
	var open, active, devs int
	l.query(t, b.id, []any{&open, &active, &devs}, `SELECT (SELECT count(*) FROM bb.grants WHERE revoked_at IS NULL),
		(SELECT count(*) FROM bb.memberships WHERE status<>'removed'), (SELECT count(*) FROM bb.devices WHERE state<>'revoked')`)
	if open+active+devs != 0 {
		t.Fatalf("after offboarding: %d open grants, %d memberships, %d devices", open, active, devs)
	}
	var assets []string
	if err := l.sc.InTenant(ctx, l.owner.Pool, b.id, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text FROM bb.assets`)
		if err == nil {
			assets, err = pgx.CollectRows(rows, pgx.RowTo[string])
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	released := false
	purgeAll := func() {
		for _, as := range assets {
			st, err := l.app.BeginPurge(ctx, b.id, as)
			if as == held && !released {
				if !errors.Is(err, ErrLegalHold) {
					t.Fatalf("held asset purge: %v", err)
				}
				continue
			}
			if err != nil {
				t.Fatalf("purge %s: %v", as, err)
			}
			if st == "change" {
				var vs []string
				_ = l.sc.InTenant(ctx, l.appPool, b.id, func(tx pgx.Tx) error {
					rows, err := tx.Query(ctx, `SELECT id::text FROM bb.asset_versions WHERE asset_id=$1`, as)
					if err == nil {
						vs, err = pgx.CollectRows(rows, pgx.RowTo[string])
					}
					return err
				})
				for _, v := range vs {
					if _, err := l.app.DeleteObject(ctx, b.id, v, l.s3); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
	}
	purgeAll()
	finish := func() (done bool) {
		l.query(t, b.id, []any{&done}, `SELECT bb.finish_offboarding()`)
		return
	}
	if finish() {
		t.Fatal("tenant deleted while an asset is under legal hold")
	}
	if _, err := l.owner.SetLegalHold(ctx, b.id, held, false); err != nil {
		t.Fatal(err)
	}
	released = true
	purgeAll()
	if !finish() {
		t.Fatal("offboarding did not complete after hold release")
	}
	var state string
	var events int
	l.query(t, b.id, []any{&state, &events}, `SELECT (SELECT state FROM bb.tenants), (SELECT count(*) FROM bb.outbox)`)
	if state != "deleted" || events == 0 {
		t.Fatalf("tenant state %s, audit events %d", state, events)
	}
	if ok, err := l.app.AccessAllowed(ctx, b.id, keep, b.mem, "view"); err != nil || ok {
		t.Fatalf("deleted tenant: allowed=%v err=%v", ok, err)
	}
	// Tenant A is untouched.
	if !l.allowed(t, l.a, l.a.asset) {
		t.Fatal("other tenant affected by offboarding")
	}
}

// DATA-04 acceptance: a restored backup never silently restores revoked access.
func TestRestoreReconciliation(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a := l.a
	l.asOwner(t, a.id, `UPDATE bb.tenants SET tombstone_retention='0 seconds' WHERE id=$1`, a.id)
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}
	var grant, dev string
	l.query(t, a.id, []any{&grant, &dev}, `SELECT (SELECT id::text FROM bb.grants WHERE asset_id=$1), (SELECT id::text FROM bb.devices LIMIT 1)`, a.asset)
	mem2 := l.mkMember(t, a.id, "second-user")
	other, _, _ := l.newAsset(t, a, 1) // never revoked: positive control
	if _, err := l.app.CreateGrant(ctx, a.id, GrantSpec{Asset: other, Membership: mem2, Actions: []string{"view"}}); err != nil {
		t.Fatal(err)
	}
	gone, _, _ := l.newAsset(t, a, 1)
	purged, pVersions, pKeys := l.newAsset(t, a, 1)
	hold, _, _ := l.newAsset(t, a, 0)
	allowedFor := func(asset, m string) bool {
		ok, err := l.app.AccessAllowed(ctx, a.id, asset, m, "view")
		if err != nil {
			t.Fatalf("decision: %v", err)
		}
		return ok
	}
	if !allowedFor(a.asset, a.mem) || !allowedFor(other, mem2) || !allowedFor(gone, a.mem) {
		t.Fatal("baseline grants must allow")
	}

	// ---- BACKUP (a full copy of the database at this instant) ----
	backup := l.dbName + "_bk"
	snapshot := func(src, dst string) {
		t.Helper()
		mustExec(t, l.super, fmt.Sprintf(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='%s' AND pid<>pg_backend_pid()`, src))
		mustExec(t, l.super, fmt.Sprintf(`CREATE DATABASE %s TEMPLATE %s`, dst, src))
		l.resetPools()
	}
	snapshot(l.dbName, backup)
	ledgerAtBackup := l.ledgerDB + "_bk"
	snapshot(l.ledgerDB, ledgerAtBackup)
	t.Cleanup(func() {
		for _, d := range []string{backup, ledgerAtBackup, l.dbName + "_old", l.ledgerDB + "_tampered", l.ledgerDB + "_other"} {
			_, _ = l.super.Exec(ctx, "DROP DATABASE IF EXISTS "+d+" WITH (FORCE)")
		}
	})

	// ---- revocations and deletions after the backup ----
	steps := []error{}
	_, err := l.app.RevokeGrant(ctx, a.id, grant)
	steps = append(steps, err)
	_, err = l.app.SetMembershipStatus(ctx, a.id, mem2, "removed")
	steps = append(steps, err)
	_, err = l.app.SetDeviceState(ctx, a.id, dev, "revoked")
	steps = append(steps, err)
	_, err = l.app.Tombstone(ctx, a.id, gone)
	steps = append(steps, err)
	_, err = l.app.SetLegalHold(ctx, a.id, hold, true)
	steps = append(steps, err)
	_, err = l.app.Tombstone(ctx, a.id, purged)
	steps = append(steps, err)
	_, err = l.app.BeginPurge(ctx, a.id, purged)
	steps = append(steps, err)
	_, err = l.app.DeleteObject(ctx, a.id, pVersions[0], l.s3)
	steps = append(steps, err)
	if err := errors.Join(steps...); err != nil {
		t.Fatal(err)
	}
	if allowedFor(a.asset, a.mem) || allowedFor(other, mem2) || allowedFor(gone, a.mem) {
		t.Fatal("revocations not effective before restore")
	}
	if _, err := l.rec.Run(ctx); err != nil { // normal operation: reconciled recently
		t.Fatal(err)
	}

	// ---- RESTORE the backup in place: same name, so every pool now talks to it ----
	mustExec(t, l.super, fmt.Sprintf(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname IN ('%s','%s') AND pid<>pg_backend_pid()`, l.dbName, backup))
	mustExec(t, l.super, fmt.Sprintf(`ALTER DATABASE %s RENAME TO %s_old`, l.dbName, l.dbName))
	mustExec(t, l.super, fmt.Sprintf(`ALTER DATABASE %s RENAME TO %s`, backup, l.dbName))

	l.resetPools()
	var stillOpen bool // non-vacuous: the restored DB really holds the pre-revocation state
	l.query(t, a.id, []any{&stillOpen}, `SELECT revoked_at IS NULL FROM bb.grants WHERE id=$1`, grant)
	if !stillOpen {
		t.Fatal("test setup: restored database should still contain the revoked grant as active")
	}
	if _, err := l.app.AccessAllowed(ctx, a.id, a.asset, a.mem, "view"); !errors.Is(err, ErrAuthzPending) {
		t.Fatalf("restored database answered a decision before reconciliation: %v", err)
	}
	t.Log("restored DB (its own authz_state says 'reconciled 1s ago'): decisions fail closed — fingerprint changed")

	// Authoritative state unavailable / wrong / tampered / rolled back → stay closed.
	expectClosed := func(name string, r Reconciler, want error) {
		t.Helper()
		_, err := r.Run(ctx)
		if err == nil || (want != nil && !errors.Is(err, want)) {
			t.Fatalf("%s: reconcile must fail (want %v), got %v", name, want, err)
		}
		if _, err := l.app.AccessAllowed(ctx, a.id, a.asset, a.mem, "view"); !errors.Is(err, ErrAuthzPending) {
			t.Fatalf("%s: decisions not closed: %v", name, err)
		}
		t.Logf("%s: reconcile refused (%v); decisions closed", name, err)
	}
	ledgerAt := func(db string) ledger.Store {
		p, err := pgxpool.New(ctx, onDB(t, l.ledgerDSN, db))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		return ledger.Store{Pool: p, Key: l.ledgerKey}
	}
	down := ledgerAt("no_such_ledger_db")
	expectClosed("ledger unreachable", Reconciler{Owner: l.owner.Pool, Sc: l.sc, Ledger: down, LedgerID: l.ledgerID, DisableAnchor: true}, nil)

	mustExec(t, l.super, fmt.Sprintf(`CREATE DATABASE %s_other OWNER %s`, l.ledgerDB, l.ownerRole))
	oc, err := pgx.Connect(ctx, withUser(t, l.dsn, l.ledgerDB+"_other", l.ownerRole, l.ownerPass, ""))
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(ledger.Init(ctx, oc), ledger.SetKey(ctx, oc, l.ledgerKey)); err != nil {
		t.Fatal(err)
	}
	oc.Close(ctx)
	otherLedger := ledger.Store{Pool: func() *pgxpool.Pool {
		p, err := pgxpool.New(ctx, withUser(t, l.dsn, l.ledgerDB+"_other", l.ownerRole, l.ownerPass, ""))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		return p
	}(), Key: l.ledgerKey}
	expectClosed("different ledger", Reconciler{Owner: l.owner.Pool, Sc: l.sc, Ledger: otherLedger, LedgerID: l.ledgerID, DisableAnchor: true}, ErrWrongLedger)

	snapshot(l.ledgerDB, l.ledgerDB+"_tampered")
	tc, err := pgx.Connect(ctx, onDB(t, l.dsn, l.ledgerDB+"_tampered")) // superuser: can disable triggers
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`ALTER TABLE entries DISABLE TRIGGER append_only`,
		`UPDATE entries SET kind='asset.restore' WHERE seq=(SELECT max(seq) FROM entries WHERE kind='asset.tombstone')`} {
		if _, err := tc.Exec(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	tc.Close(ctx)
	expectClosed("tampered ledger (superuser edited an entry)", Reconciler{Owner: l.owner.Pool, Sc: l.sc, Ledger: ledgerAt(l.ledgerDB + "_tampered"), LedgerID: l.ledgerID, DisableAnchor: true}, ledger.ErrTampered)

	// ---- reconcile against the authoritative ledger ----
	rep, err := l.rec.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("reconciled %d ledger entries (seq %d→%d), conflicts %v", rep.Entries, rep.FromSeq, rep.ToSeq, rep.Conflicts)
	if allowedFor(a.asset, a.mem) {
		t.Error("RESURRECTED: revoked grant allowed after restore")
	}
	if allowedFor(other, mem2) {
		t.Error("RESURRECTED: removed membership allowed after restore")
	}
	if allowedFor(gone, a.mem) {
		t.Error("RESURRECTED: tombstoned asset allowed after restore")
	}
	var devState string
	l.query(t, a.id, []any{&devState}, `SELECT state FROM bb.devices WHERE id=$1`, dev)
	if devState != "revoked" {
		t.Errorf("RESURRECTED: device %s", devState)
	}
	if life, h := l.state(t, a.id, hold); !h {
		t.Errorf("legal hold placed after the backup was lost (lifecycle %s)", life)
	}
	if life, _ := l.state(t, a.id, purged); life != "purged" {
		t.Errorf("purged asset came back as %s", life)
	}
	if n := storedVersions(t, l.s3, pKeys[0]); n != 0 {
		t.Errorf("purged object still stored: %d", n)
	}
	if rep2, err := l.rec.Run(ctx); err != nil || rep2.Entries != 0 {
		t.Errorf("second reconcile must be a no-op: %+v %v", rep2, err)
	}
	// Positive control: a grant created (through the ledger) after reconciliation works.
	if _, err := l.app.CreateGrant(ctx, a.id, GrantSpec{Asset: other, Membership: a.mem, Actions: []string{"view"}}); err != nil {
		t.Fatal(err)
	}
	if !allowedFor(other, a.mem) {
		t.Error("unrevoked access must work after reconciliation")
	}

	// Ledger restored from an older backup than the database → gap → closed.
	expectClosed("ledger rolled back (older than the database)", Reconciler{Owner: l.owner.Pool, Sc: l.sc, Ledger: ledgerAt(ledgerAtBackup), LedgerID: l.ledgerID, DisableAnchor: true}, ledger.ErrGap)
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}

	// Staleness: no reconcile within max_staleness → closed (covers a disk
	// snapshot restore that keeps the fingerprint, and a lost ledger).
	l.asOwner(t, a.id, `UPDATE bb.authz_state SET max_staleness='1 second'`)
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	if _, err := l.app.AccessAllowed(ctx, a.id, other, a.mem, "view"); !errors.Is(err, ErrAuthzPending) {
		t.Fatalf("stale reconciliation must fail closed: %v", err)
	}
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if !allowedFor(other, a.mem) {
		t.Fatal("fresh reconcile must reopen decisions")
	}
}

// DATA-04 AI review round 1: one test per finding.
func TestLifecycleReviewRound1(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a, b := l.a, l.b
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}
	failing := l.app
	failing.afterAppend = func() error { return errors.New("simulated crash after ledger append") }

	t.Run("H1 phantom restore is superseded by the next request", func(t *testing.T) {
		asset, _, _ := l.newAsset(t, a, 0)
		if _, err := l.app.Tombstone(ctx, a.id, asset); err != nil {
			t.Fatal(err)
		}
		if _, err := failing.Restore(ctx, a.id, asset); !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("want ErrOutcomeUnknown, got %v", err)
		}
		if life, _ := l.state(t, a.id, asset); life != "tombstoned" {
			t.Fatalf("not committed, yet %s", life)
		}
		if st, err := l.app.Tombstone(ctx, a.id, asset); err != nil || st != "noop" { // user re-affirms the deletion
			t.Fatalf("re-tombstone: %q %v", st, err)
		}
		if _, err := l.rec.Run(ctx); err != nil {
			t.Fatal(err)
		}
		if life, _ := l.state(t, a.id, asset); life != "tombstoned" {
			t.Fatalf("phantom restore re-exposed the asset after reconcile: %s", life)
		}
	})

	t.Run("H2 no tracked change without a ledger receipt; old receipts cannot be replayed", func(t *testing.T) {
		asset, _, _ := l.newAsset(t, a, 0)
		if _, err := l.app.Tombstone(ctx, a.id, asset); err != nil {
			t.Fatal(err)
		}
		all, err := l.ledger.Since(ctx, 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		old := all[len(all)-1] // the tombstone receipt
		if _, err := l.app.Restore(ctx, a.id, asset); err != nil {
			t.Fatal(err)
		}
		var res string
		if err := l.sc.InTenant(ctx, l.appPool, a.id, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT bb.apply_entry($1,$2,$3,$4,$5,$6,'live')`, old.Seq, old.Kind, old.TargetID, old.Detail, old.At, old.MAC).Scan(&res)
		}); err != nil || res != "skipped" {
			t.Fatalf("replayed old receipt: %q %v", res, err)
		}
		if life, _ := l.state(t, a.id, asset); life != "active" {
			t.Fatalf("old receipt changed state: %s", life)
		}
		forged := old
		forged.Seq = all[len(all)-1].Seq + 1000
		err = l.sc.InTenant(ctx, l.appPool, a.id, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `SELECT bb.apply_entry($1,$2,$3,$4,$5,$6,'live')`, forged.Seq, forged.Kind, forged.TargetID, forged.Detail, forged.At, forged.MAC)
			return err
		})
		if pgCode(err) != "42501" {
			t.Fatalf("receipt with altered seq accepted: %v", err)
		}
		err = l.sc.InTenant(ctx, l.appPool, b.id, func(tx pgx.Tx) error { // genuine receipt of tenant A, used in tenant B
			_, err := tx.Exec(ctx, `SELECT bb.apply_entry($1,$2,$3,$4,$5,$6,'live')`, old.Seq, old.Kind, old.TargetID, old.Detail, old.At, old.MAC)
			return err
		})
		if err == nil {
			t.Fatal("tenant A receipt accepted in tenant B")
		}
	})

	t.Run("M3 offboarding is not undone by an older phantom restore", func(t *testing.T) {
		asset, _, _ := l.newAsset(t, b, 0)
		if _, err := l.app.Tombstone(ctx, b.id, asset); err != nil {
			t.Fatal(err)
		}
		if _, err := failing.Restore(ctx, b.id, asset); !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatal(err)
		}
		if err := l.owner.Offboard(ctx, b.id); err != nil {
			t.Fatal(err)
		}
		if _, err := l.rec.Run(ctx); err != nil {
			t.Fatal(err)
		}
		if life, _ := l.state(t, b.id, asset); life != "tombstoned" {
			t.Fatalf("offboarded tenant has a %s asset after reconcile", life)
		}
		if _, err := l.app.Restore(ctx, b.id, asset); !errors.Is(err, ErrWrongState) {
			t.Fatalf("restore in an offboarding tenant: %v", err)
		}
	})

	t.Run("M5 non-canonical ids are canonicalized, the chain stays valid", func(t *testing.T) {
		asset, _, _ := l.newAsset(t, a, 0)
		if _, err := l.app.Tombstone(ctx, strings.ToUpper(a.id), strings.ToUpper(asset)); err == nil {
			t.Log("upper-case ids accepted and canonicalized")
		}
		if _, err := l.rec.Run(ctx); err != nil {
			t.Fatalf("ledger poisoned: %v", err)
		}
	})

	t.Run("M6 no new versions on a non-active asset", func(t *testing.T) {
		asset, _, _ := l.newAsset(t, a, 0)
		if _, err := l.app.Tombstone(ctx, a.id, asset); err != nil {
			t.Fatal(err)
		}
		err := l.sc.InTenant(ctx, l.appPool, a.id, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO bb.asset_versions(tenant_id,asset_id,seq,object_key,sha256,size_bytes,scan_state)
				VALUES((SELECT bb.current_tenant()),$1,1,$2,decode(repeat('ab',32),'hex'),1,'pending')`, asset, randHex(32))
			return err
		})
		if pgCode(err) != "55000" {
			t.Fatalf("version added to tombstoned asset: %v", err)
		}
	})

	t.Run("M8 a tenant cannot purge another tenant's object by reusing its key", func(t *testing.T) {
		l.asOwner(t, b.id, `UPDATE bb.tenants SET state='active', tombstone_retention='0 seconds' WHERE id=$1`, b.id)
		_, _, aKeys := l.newAsset(t, a, 1)
		raw := strings.TrimPrefix(aKeys[0], a.id+"/")
		var bAsset, bVersion string
		l.query(t, b.id, []any{&bAsset}, `INSERT INTO bb.assets(tenant_id,workspace_id,owner_id) VALUES($1,$2,$3) RETURNING id`, b.id, b.ws, b.mem)
		l.query(t, b.id, []any{&bVersion}, `INSERT INTO bb.asset_versions(tenant_id,asset_id,seq,object_key,sha256,size_bytes,scan_state)
			VALUES($1,$2,1,$3,decode(repeat('ab',32),'hex'),1,'clean') RETURNING id`, b.id, bAsset, raw)
		for _, step := range []func() (string, error){
			func() (string, error) { return l.app.Tombstone(ctx, b.id, bAsset) },
			func() (string, error) { return l.app.BeginPurge(ctx, b.id, bAsset) },
			func() (string, error) { return l.app.DeleteObject(ctx, b.id, bVersion, l.s3) },
		} {
			if _, err := step(); err != nil {
				t.Fatal(err)
			}
		}
		if n := storedVersions(t, l.s3, aKeys[0]); n != 2 {
			t.Fatalf("tenant A's object was touched by tenant B's purge: %d versions left", n)
		}
	})
}

func TestOpTxIsAtomicWithCallerWork(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a := l.a
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}
	asset, _, _ := l.newAsset(t, a, 0)
	boom := errors.New("authorization check failed after the change")
	err := l.sc.InTenant(ctx, l.appPool, a.id, func(tx pgx.Tx) error {
		if _, err := l.app.OpTx(ctx, tx, a.id, ledger.AssetTombstone, asset, ""); err != nil {
			return err
		}
		return boom // caller aborts: the change must roll back with its transaction
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if st, _ := l.state(t, a.id, asset); st != "active" {
		t.Fatalf("change survived the caller's rollback: %s", st)
	}
	// The entry is in the ledger (append happened): replay applies it, deny-biased and documented.
	if !strings.Contains(strings.Join(l.ledgerKinds(t, asset), ","), "asset.tombstone") {
		t.Fatal("expected the appended entry in the ledger")
	}
	if ok, err := l.app.AccessAllowed(ctx, a.id, asset, a.mem, "view"); ok || err != nil {
		t.Fatalf("ledger-recorded tombstone must already deny: %v %v", ok, err)
	}
}

// Codex P1 on #7: a tombstone REPLAYED onto a backup where the asset is still
// active must keep the tenant's grace period (purge_after = tombstone time +
// tombstone_retention), so reconciliation can never make a purge due early.
func TestReplayedTombstoneKeepsGracePeriod(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a := l.a
	l.asOwner(t, a.id, `UPDATE bb.tenants SET tombstone_retention='30 days' WHERE id=$1`, a.id)
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}
	asset, _, _ := l.newAsset(t, a, 0)
	backup := l.dbName + "_gbk"
	t.Cleanup(func() {
		for _, d := range []string{backup, l.dbName + "_gold"} {
			_, _ = l.super.Exec(ctx, "DROP DATABASE IF EXISTS "+d+" WITH (FORCE)")
		}
	})
	mustExec(t, l.super, fmt.Sprintf(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='%s' AND pid<>pg_backend_pid()`, l.dbName))
	mustExec(t, l.super, fmt.Sprintf(`CREATE DATABASE %s TEMPLATE %s`, backup, l.dbName))
	l.resetPools()
	if _, err := l.app.Tombstone(ctx, a.id, asset); err != nil {
		t.Fatal(err)
	}
	mustExec(t, l.super, fmt.Sprintf(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname IN ('%s','%s') AND pid<>pg_backend_pid()`, l.dbName, backup))
	mustExec(t, l.super, fmt.Sprintf(`ALTER DATABASE %s RENAME TO %s_gold`, l.dbName, l.dbName))
	mustExec(t, l.super, fmt.Sprintf(`ALTER DATABASE %s RENAME TO %s`, backup, l.dbName))
	l.resetPools()
	if life, _ := l.state(t, a.id, asset); life != "active" {
		t.Fatalf("test setup: backup should hold the asset as active, got %s", life)
	}
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}
	var life string
	var grace bool
	l.query(t, a.id, []any{&life, &grace}, `SELECT lifecycle, purge_after = tombstoned_at + interval '30 days' AND purge_after > now() + interval '29 days' FROM bb.assets WHERE id=$1`, asset)
	if life != "tombstoned" || !grace {
		t.Fatalf("replayed tombstone: lifecycle=%s, grace period kept=%v", life, grace)
	}
	if _, err := l.app.BeginPurge(ctx, a.id, asset); err == nil {
		t.Fatal("purge must not be due right after a replayed tombstone")
	}
}
