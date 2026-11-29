//go:build integration

package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DATA-03 acceptance: concurrent updates do not lose policy changes.
func TestTransactionBoundaries(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	pool, err := NewPool(ctx, withUser(t, f.dsn, f.dbName, f.appRole, f.appPass, "pool_max_conns=8"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	// in runs fn scoped to tenant and fails the test on error.
	in := func(t *testing.T, p *pgxpool.Pool, tenant string, fn func(pgx.Tx) error) {
		t.Helper()
		if err := f.sc.InTenant(ctx, p, tenant, fn); err != nil {
			t.Fatal(err)
		}
	}
	// exec runs one statement scoped to tenant and returns its error.
	exec := func(p *pgxpool.Pool, tenant, sql string, args ...any) error {
		return f.sc.InTenant(ctx, p, tenant, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err })
	}
	read := func(tx pgx.Tx, id string) (doc map[string]bool, v int, err error) {
		err = tx.QueryRow(ctx, `SELECT document, version FROM bb.policies WHERE id=$1`, id).Scan(&doc, &v)
		return
	}
	version := func(t *testing.T, tenant, id string) (v int) {
		t.Helper()
		in(t, pool, tenant, func(tx pgx.Tx) (err error) { _, v, err = read(tx, id); return })
		return
	}
	outbox := func(t *testing.T, tenant, kind string) (n int) {
		t.Helper()
		in(t, pool, tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM bb.outbox WHERE kind=$1`, kind).Scan(&n)
		})
		return
	}
	var pa, pb string
	in(t, pool, f.a.id, func(tx pgx.Tx) error { return tx.QueryRow(ctx, `SELECT id FROM bb.policies`).Scan(&pa) })
	in(t, pool, f.b.id, func(tx pgx.Tx) error { return tx.QueryRow(ctx, `SELECT id FROM bb.policies`).Scan(&pb) })

	t.Run("deterministic interleave: second writer gets ErrConflict, no event", func(t *testing.T) {
		tx1, tx2 := beginScoped(t, f, pool, f.a.id), beginScoped(t, f, pool, f.a.id)
		_, v1, err1 := read(tx1, pa)
		_, v2, err2 := read(tx2, pa)
		if err := errors.Join(err1, err2); err != nil || v1 != v2 {
			t.Fatalf("setup: v1=%d v2=%d err=%v", v1, v2, err)
		}
		ev0 := outbox(t, f.a.id, "policy.updated")
		if _, err := UpdatePolicy(ctx, tx1, pa, v1, []byte(`{"first":true}`)); err != nil {
			t.Fatal(err)
		}
		if err := tx1.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := UpdatePolicy(ctx, tx2, pa, v2, []byte(`{"second":true}`)); !errors.Is(err, ErrConflict) {
			t.Fatalf("stale writer: want ErrConflict, got %v", err)
		}
		_ = tx2.Rollback(ctx)
		if d := outbox(t, f.a.id, "policy.updated") - ev0; d != 1 {
			t.Fatalf("want exactly 1 event (winner only), got %d", d)
		}
	})

	t.Run("concurrent writers with retry lose nothing", func(t *testing.T) {
		const workers, edits, maxAttempts = 8, 5, 500
		start := version(t, f.a.id, pa)
		ev0 := outbox(t, f.a.id, "policy.updated")
		var wg sync.WaitGroup
		var mu sync.Mutex
		conflicts := 0
		errs := make(chan error, workers)
		for w := range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for e := range edits {
					key := fmt.Sprintf("w%d-e%d", w, e)
					for attempt := 0; ; attempt++ {
						if attempt == maxAttempts {
							errs <- fmt.Errorf("%s: no progress after %d attempts", key, maxAttempts)
							return
						}
						err := f.sc.InTenant(ctx, pool, f.a.id, func(tx pgx.Tx) error {
							doc, v, err := read(tx, pa)
							if err != nil {
								return err
							}
							doc[key] = true
							b, _ := json.Marshal(doc)
							_, err = UpdatePolicy(ctx, tx, pa, v, b)
							return err
						})
						if errors.Is(err, ErrConflict) { // only the CAS outcome is retryable
							mu.Lock()
							conflicts++
							mu.Unlock()
							continue
						}
						if err != nil {
							errs <- err
							return
						}
						break
					}
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
		var doc map[string]bool
		var v int
		in(t, pool, f.a.id, func(tx pgx.Tx) (err error) { doc, v, err = read(tx, pa); return })
		for w := range workers {
			for e := range edits {
				if !doc[fmt.Sprintf("w%d-e%d", w, e)] {
					t.Errorf("lost edit w%d-e%d", w, e)
				}
			}
		}
		if v != start+workers*edits {
			t.Errorf("version %d, want %d", v, start+workers*edits)
		}
		if d := outbox(t, f.a.id, "policy.updated") - ev0; d != workers*edits {
			t.Errorf("events %d, want %d", d, workers*edits)
		}
		t.Logf("%d edits, %d conflicts retried", workers*edits, conflicts)
	})

	t.Run("rollback discards change and event together", func(t *testing.T) {
		boom := errors.New("boom")
		v0, ev0 := version(t, f.a.id, pa), outbox(t, f.a.id, "policy.updated")
		err := f.sc.InTenant(ctx, pool, f.a.id, func(tx pgx.Tx) error {
			if _, err := UpdatePolicy(ctx, tx, pa, v0, []byte(`{"rolled":"back"}`)); err != nil {
				return err
			}
			return boom
		})
		if !errors.Is(err, boom) {
			t.Fatal(err)
		}
		if v1 := version(t, f.a.id, pa); v1 != v0 || outbox(t, f.a.id, "policy.updated") != ev0 {
			t.Fatalf("partial commit: version %d→%d", v0, v1)
		}
	})

	t.Run("foreign policy is ErrNotFound and untouched", func(t *testing.T) {
		vb0 := version(t, f.b.id, pb)
		err := f.sc.InTenant(ctx, pool, f.a.id, func(tx pgx.Tx) error {
			_, err := UpdatePolicy(ctx, tx, pb, vb0, []byte(`{"pwned":true}`))
			return err
		})
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("want ErrNotFound, got %v", err)
		}
		if vb1 := version(t, f.b.id, pb); vb1 != vb0 {
			t.Fatalf("foreign policy changed: %d→%d", vb0, vb1)
		}
	})

	t.Run("app cannot write policies around the CAS", func(t *testing.T) {
		for _, sql := range []string{
			`UPDATE bb.policies SET document='{"blind":true}', version=version+1 WHERE id=$1`, // the lost-update shape
			`UPDATE bb.policies SET document='{"blind":true}' WHERE id=$1`,
		} {
			if c := pgCode(exec(pool, f.a.id, sql, pa)); c != "42501" {
				t.Errorf("app %s: want 42501, got %q", sql, c)
			}
		}
	})

	t.Run("version guard holds for every role", func(t *testing.T) {
		for _, sql := range []string{
			`UPDATE bb.policies SET document='{}' WHERE id=$1`,
			`UPDATE bb.policies SET document='{}', version=version+2 WHERE id=$1`,
			`UPDATE bb.policies SET document='{}', version=1 WHERE id=$1`,
		} {
			if c := pgCode(exec(f.owner, f.a.id, sql, pa)); c != "40001" {
				t.Errorf("owner %s: want 40001, got %q", sql, c)
			}
		}
		for tbl, id := range map[string]string{"memberships": f.a.mem, "assets": f.a.asset} {
			if c := pgCode(exec(pool, f.a.id, `UPDATE bb.`+tbl+` SET version=version WHERE id=$1`, id)); c != "40001" {
				t.Errorf("%s blind write: want 40001, got %q", tbl, c)
			}
		}
		var dev string
		in(t, pool, f.a.id, func(tx pgx.Tx) error { return tx.QueryRow(ctx, `SELECT id FROM bb.devices`).Scan(&dev) })
		if c := pgCode(exec(f.owner, f.a.id, `UPDATE bb.devices SET version=version WHERE id=$1`, dev)); c != "40001" { // app has no UPDATE on devices since DATA-04
			t.Errorf("devices blind write: want 40001, got %q", c)
		}
	})

	newVersion := func(t *testing.T, seq int, scan string) (id string) {
		t.Helper()
		in(t, f.owner, f.a.id, func(tx pgx.Tx) error { // owner = scanner path: records the verdict
			return tx.QueryRow(ctx, `INSERT INTO bb.asset_versions(tenant_id,asset_id,seq,object_key,sha256,size_bytes,scan_state)
				VALUES((SELECT bb.current_tenant()),$1,$2,$3,decode(repeat('ab',32),'hex'),1,$4) RETURNING id`,
				f.a.asset, seq, randHex(32), scan).Scan(&id)
		})
		return
	}

	t.Run("publication is once, atomic and immutable", func(t *testing.T) {
		if err := exec(f.owner, f.a.id, `UPDATE bb.asset_versions SET scan_state='clean' WHERE id=$1`, f.a.version); err != nil {
			t.Fatal(err) // seed is opaque in a scanned workspace: not publishable until the scanner says clean
		}
		ev0 := outbox(t, f.a.id, "version.published")
		var wins, conflicts int
		var mu sync.Mutex
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				err := f.sc.InTenant(ctx, pool, f.a.id, func(tx pgx.Tx) error { return PublishVersion(ctx, tx, f.a.version) })
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					wins++
				case errors.Is(err, ErrConflict):
					conflicts++
				default:
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		if wins != 1 || conflicts != 3 {
			t.Fatalf("wins=%d conflicts=%d, want 1/3", wins, conflicts)
		}
		if d := outbox(t, f.a.id, "version.published") - ev0; d != 1 {
			t.Fatalf("version.published events: %d", d)
		}
		mutations := []string{
			`UPDATE bb.asset_versions SET sha256=decode(repeat('cd',32),'hex') WHERE id=$1`,
			`UPDATE bb.asset_versions SET size_bytes=size_bytes+1 WHERE id=$1`,
			`UPDATE bb.asset_versions SET published_at=NULL WHERE id=$1`,
			`UPDATE bb.asset_versions SET object_key=repeat('0',64) WHERE id=$1`,
		}
		for _, sql := range mutations {
			if c := pgCode(exec(pool, f.a.id, sql, f.a.version)); c != "42501" {
				t.Errorf("app %s: want 42501, got %q", sql, c)
			}
			if c := pgCode(exec(f.owner, f.a.id, sql, f.a.version)); c != "55000" {
				t.Errorf("owner %s: want 55000, got %q", sql, c)
			}
		}
		if err := exec(pool, f.a.id, `UPDATE bb.asset_versions SET scan_state='quarantined' WHERE id=$1`, f.a.version); err != nil {
			t.Errorf("late quarantine of published version must be allowed: %v", err)
		}
		if c := pgCode(exec(pool, f.a.id, `UPDATE bb.asset_versions SET scan_state='clean' WHERE id=$1`, f.a.version)); c != "42501" {
			t.Errorf("app released quarantine: want 42501, got %q", c)
		}
		err := f.sc.InTenant(ctx, pool, f.a.id, func(tx pgx.Tx) error { return PublishVersion(ctx, tx, f.b.version) })
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("publish foreign version: want ErrNotFound, got %v", err)
		}
	})

	t.Run("app cannot publish around the function", func(t *testing.T) {
		v := newVersion(t, 2, "clean")
		if c := pgCode(exec(pool, f.a.id, `UPDATE bb.asset_versions SET published_at=now() WHERE id=$1`, v)); c != "42501" {
			t.Errorf("direct publish: want 42501, got %q", c)
		}
		if c := pgCode(exec(pool, f.a.id, `INSERT INTO bb.asset_versions(tenant_id,asset_id,seq,object_key,sha256,size_bytes,scan_state,published_at)
			VALUES((SELECT bb.current_tenant()),$1,3,$2,decode(repeat('ab',32),'hex'),1,'clean',now())`, f.a.asset, randHex(32))); c != "42501" {
			t.Errorf("insert pre-published: want 42501, got %q", c)
		}
	})

	t.Run("pending and quarantined versions are not publishable", func(t *testing.T) {
		for i, scan := range []string{"pending", "quarantined"} {
			v := newVersion(t, 10+i, scan)
			err := f.sc.InTenant(ctx, pool, f.a.id, func(tx pgx.Tx) error { return PublishVersion(ctx, tx, v) })
			if !errors.Is(err, ErrNotPublishable) {
				t.Errorf("%s: want ErrNotPublishable, got %v", scan, err)
			}
		}
	})

	t.Run("outbox idempotency key", func(t *testing.T) {
		key := randHex(16)
		enq := func(tenant string, payload any) error {
			return f.sc.InTenant(ctx, pool, tenant, func(tx pgx.Tx) error { return Enqueue(ctx, tx, "test.idem", key, payload) })
		}
		for range 2 {
			if err := enq(f.a.id, map[string]int{"n": 1}); err != nil {
				t.Fatal(err)
			}
		}
		if n := outbox(t, f.a.id, "test.idem"); n != 1 {
			t.Fatalf("duplicate enqueue produced %d rows", n)
		}
		if err := enq(f.a.id, map[string]int{"n": 2}); !errors.Is(err, ErrIdemMismatch) {
			t.Fatalf("reused key, different payload: want ErrIdemMismatch, got %v", err)
		}
		if err := enq(f.b.id, map[string]int{"n": 1}); err != nil {
			t.Fatal(err)
		}
		if n := outbox(t, f.b.id, "test.idem"); n != 1 {
			t.Fatalf("same key in tenant B: %d rows, want 1 (keys are per tenant)", n)
		}
	})
}

// beginScoped opens a manual tenant-scoped transaction for interleaving tests.
func beginScoped(t *testing.T, f *fixture, pool *pgxpool.Pool, tenant string) pgx.Tx {
	t.Helper()
	ctx := context.Background()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(ctx) })
	var pid uint32
	var xs int64
	if err := tx.QueryRow(ctx, bindingSQL).Scan(&pid, &xs); err != nil {
		t.Fatal(err)
	}
	tok, err := f.sc.tokenFor(tenant, pid, xs)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('bb.scope', $1, true)`, tok); err != nil {
		t.Fatal(err)
	}
	return tx
}
