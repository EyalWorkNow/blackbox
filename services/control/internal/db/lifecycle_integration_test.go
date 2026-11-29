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
	ledgerDSN  string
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
	role, pass := "bb_ledger_"+randHex(4), randHex(16)
	for _, s := range []string{
		fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE", role, pass),
		fmt.Sprintf("CREATE DATABASE %s OWNER %s", l.ledgerDB, role),
	} {
		mustExec(t, f.super, s)
	}
	f.extra = append(f.extra, role)
	t.Cleanup(func() { _, _ = f.super.Exec(ctx, "DROP DATABASE IF EXISTS "+l.ledgerDB+" WITH (FORCE)") })
	l.ledgerDSN = withUser(t, f.dsn, l.ledgerDB, role, pass, "")
	c, err := pgx.Connect(ctx, l.ledgerDSN)
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.Init(ctx, c); err != nil {
		t.Fatal(err)
	}
	c.Close(ctx)
	lp, err := pgxpool.New(ctx, l.ledgerDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lp.Close)
	l.ledger = ledger.Store{Pool: lp}
	if l.appPool, err = NewPool(ctx, withUser(t, f.dsn, f.dbName, f.appRole, f.appPass, "pool_max_conns=8")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.appPool.Close)
	l.app = Lifecycle{Sc: f.sc, Pool: l.appPool, Ledger: l.ledger}
	l.owner = Lifecycle{Sc: f.sc, Pool: f.owner, Ledger: l.ledger}
	l.rec = Reconciler{Owner: f.owner, Sc: f.sc, Ledger: l.ledger}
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
		for range 2 {
			if _, err := l.s3.Client.PutObject(ctx, &s3.PutObjectInput{Bucket: &l.s3.Bucket, Key: &key, Body: bytes.NewReader([]byte("data"))}); err != nil {
				t.Fatal(err)
			}
		}
		versions, keys = append(versions, v), append(keys, key)
	}
	l.asOwner(t, tenant.id, `INSERT INTO bb.grants(tenant_id,asset_id,membership_id,actions) VALUES($1,$2,$3,'{view}')`, tenant.id, asset, tenant.mem)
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
		for i, want := range []bool{true, false} {
			if changed, err := l.app.Tombstone(ctx, a.id, asset); err != nil || changed != want {
				t.Fatalf("tombstone #%d: changed=%v err=%v", i, changed, err)
			}
		}
		if l.allowed(t, a, asset) {
			t.Fatal("tombstoned asset must deny")
		}
		if changed, err := l.app.Restore(ctx, a.id, asset); err != nil || !changed {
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
		if got := strings.Join(l.ledgerKinds(t, asset), ","); got != "asset.tombstoned,asset.restored" {
			t.Fatalf("ledger: %s (idempotent repeat must not append)", got)
		}
	})

	t.Run("retention blocks deletion", func(t *testing.T) {
		asset, _, _ := l.newAsset(t, a, 0)
		inApp := func(sql string) error {
			return l.sc.InTenant(ctx, l.appPool, a.id, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, asset); return err })
		}
		if err := inApp(`UPDATE bb.assets SET retain_until=now()+interval '1 day', version=version+1 WHERE id=$1`); err != nil {
			t.Fatal(err)
		}
		if _, err := l.app.Tombstone(ctx, a.id, asset); !errors.Is(err, ErrRetained) {
			t.Fatalf("tombstone under retention: want ErrRetained, got %v", err)
		}
		if c := pgCode(inApp(`UPDATE bb.assets SET retain_until=now(), version=version+1 WHERE id=$1`)); c != "42501" {
			t.Fatalf("app shortened retention: %q", c)
		}
		if err := inApp(`UPDATE bb.assets SET retain_until=now()+interval '2 days', version=version+1 WHERE id=$1`); err != nil {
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
		if st, err := l.app.BeginPurge(ctx, a.id, asset); err != nil || st != "purging" {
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
			case purgeErr == nil && holdErr != nil && !h && life == "purging":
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
		if st, err := l.app.BeginPurge(ctx, a.id, asset); err != nil || st != "purging" {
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
		if st, err := l.app.DeleteObject(ctx, a.id, versions[0], l.s3); err != nil || st != "pending" {
			t.Fatalf("first object: %q %v", st, err)
		}
		// --- worker "crashes" here; the event is redelivered ---
		if st, err := l.app.DeleteObject(ctx, a.id, versions[0], l.s3); err != nil || st != "noop" {
			t.Fatalf("redelivered first object: %q %v", st, err)
		}
		if l.allowed(t, a, asset) {
			t.Fatal("purging asset must deny")
		}
		if st, err := l.app.DeleteObject(ctx, a.id, versions[1], l.s3); err != nil || st != "purged" {
			t.Fatalf("last object: %q %v", st, err)
		}
		for _, k := range keys {
			if n := storedVersions(t, l.s3, k); n != 0 {
				t.Fatalf("object %s: %d versions/markers still stored after purge", k, n)
			}
		}
		if got := strings.Join(l.ledgerKinds(t, asset), ","); got != "asset.tombstoned,asset.purge_started,asset.purged" {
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
			if st == "purging" {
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
	var grant, dev, subj, mem2 string
	l.query(t, a.id, []any{&grant, &dev}, `SELECT (SELECT id::text FROM bb.grants WHERE asset_id=$1), (SELECT id::text FROM bb.devices LIMIT 1)`, a.asset)
	if err := l.app.Pool.QueryRow(ctx, `SELECT bb.resolve_subject('https://idp.test','second-user')::text`).Scan(&subj); err != nil {
		t.Fatal(err)
	}
	l.query(t, a.id, []any{&mem2}, `INSERT INTO bb.memberships(tenant_id,subject_id,role) VALUES($1,$2,'member') RETURNING id::text`, a.id, subj)
	other, _, _ := l.newAsset(t, a, 1) // never revoked: positive control
	l.asOwner(t, a.id, `INSERT INTO bb.grants(tenant_id,asset_id,membership_id,actions) VALUES($1,$2,$3,'{view}')`, a.id, other, mem2)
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
	_, err = l.app.RemoveMembership(ctx, a.id, mem2)
	steps = append(steps, err)
	_, err = l.app.RevokeDevice(ctx, a.id, dev)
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
		return ledger.Store{Pool: p}
	}
	down := ledgerAt("no_such_ledger_db")
	expectClosed("ledger unreachable", Reconciler{Owner: l.owner.Pool, Sc: l.sc, Ledger: down}, nil)

	mustExec(t, l.super, fmt.Sprintf(`CREATE DATABASE %s_other OWNER %s`, l.ledgerDB, l.ownerRole))
	oc, err := pgx.Connect(ctx, withUser(t, l.dsn, l.ledgerDB+"_other", l.ownerRole, l.ownerPass, ""))
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.Init(ctx, oc); err != nil {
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
	}()}
	expectClosed("different ledger", Reconciler{Owner: l.owner.Pool, Sc: l.sc, Ledger: otherLedger}, ErrWrongLedger)

	snapshot(l.ledgerDB, l.ledgerDB+"_tampered")
	tc, err := pgx.Connect(ctx, onDB(t, l.dsn, l.ledgerDB+"_tampered")) // superuser: can disable triggers
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`ALTER TABLE entries DISABLE TRIGGER append_only`,
		`UPDATE entries SET kind='asset.restored' WHERE kind='asset.tombstoned' AND seq=(SELECT max(seq) FROM entries WHERE kind='asset.tombstoned')`} {
		if _, err := tc.Exec(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	tc.Close(ctx)
	expectClosed("tampered ledger (superuser edited an entry)", Reconciler{Owner: l.owner.Pool, Sc: l.sc, Ledger: ledgerAt(l.ledgerDB + "_tampered")}, ledger.ErrTampered)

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
	// Positive control: a grant created before the backup and never revoked still works.
	l.asOwner(t, a.id, `INSERT INTO bb.grants(tenant_id,asset_id,membership_id,actions) VALUES($1,$2,$3,'{view}')`, a.id, other, a.mem)
	if !allowedFor(other, a.mem) {
		t.Error("unrevoked access must work after reconciliation")
	}
	if rep2, err := l.rec.Run(ctx); err != nil || rep2.Entries != 0 {
		t.Errorf("second reconcile must be a no-op: %+v %v", rep2, err)
	}

	// Ledger restored from an older backup than the database → gap → closed.
	expectClosed("ledger rolled back (older than the database)", Reconciler{Owner: l.owner.Pool, Sc: l.sc, Ledger: ledgerAt(ledgerAtBackup)}, ledger.ErrGap)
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
