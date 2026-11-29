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
	pool, err := NewPool(ctx, f.appDSN+"&pool_max_conns=8")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	policyOf := func(tenant string) (id string) {
		err := f.sc.InTenant(ctx, pool, tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT id FROM bb.policies`).Scan(&id)
		})
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	pa, pb := policyOf(f.a.id), policyOf(f.b.id)

	read := func(tx pgx.Tx, id string) (doc map[string]bool, v int, err error) {
		err = tx.QueryRow(ctx, `SELECT document, version FROM bb.policies WHERE id=$1`, id).Scan(&doc, &v)
		return
	}
	outboxCount := func(tenant, kind string) (n int) {
		err := f.sc.InTenant(ctx, pool, tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM bb.outbox WHERE kind=$1`, kind).Scan(&n)
		})
		if err != nil {
			t.Fatal(err)
		}
		return
	}

	t.Run("deterministic interleave: second writer gets ErrConflict, no event", func(t *testing.T) {
		tx1, tx2 := beginScoped(t, f, pool, f.a.id), beginScoped(t, f, pool, f.a.id)
		_, v1, err1 := read(tx1, pa)
		_, v2, err2 := read(tx2, pa)
		if err := errors.Join(err1, err2); err != nil || v1 != v2 {
			t.Fatalf("setup: v1=%d v2=%d err=%v", v1, v2, err)
		}
		if _, err := UpdatePolicy(ctx, tx1, pa, v1, []byte(`{"first":true}`)); err != nil {
			t.Fatal(err)
		}
		if err := tx1.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		before := outboxCount(f.a.id, "policy.updated")
		if _, err := UpdatePolicy(ctx, tx2, pa, v2, []byte(`{"second":true}`)); !errors.Is(err, ErrConflict) {
			t.Fatalf("stale writer: want ErrConflict, got %v", err)
		}
		_ = tx2.Rollback(ctx)
		if after := outboxCount(f.a.id, "policy.updated"); after != before {
			t.Fatalf("conflicting write emitted an event: %d → %d", before, after)
		}
	})

	t.Run("concurrent writers with retry lose nothing", func(t *testing.T) {
		const workers, edits = 8, 5
		var start int
		_ = f.sc.InTenant(ctx, pool, f.a.id, func(tx pgx.Tx) (err error) { _, start, err = read(tx, pa); return })
		events0 := outboxCount(f.a.id, "policy.updated")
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
					for {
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
						if errors.Is(err, ErrConflict) || pgCode(err) == "40001" {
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
		_ = f.sc.InTenant(ctx, pool, f.a.id, func(tx pgx.Tx) (err error) { doc, v, err = read(tx, pa); return })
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
		if n := outboxCount(f.a.id, "policy.updated") - events0; n != workers*edits {
			t.Errorf("events %d, want %d", n, workers*edits)
		}
		t.Logf("%d edits, %d conflicts retried", workers*edits, conflicts)
	})

	t.Run("rollback discards change and event together", func(t *testing.T) {
		boom := errors.New("boom")
		var v0 int
		_ = f.sc.InTenant(ctx, pool, f.a.id, func(tx pgx.Tx) (err error) { _, v0, err = read(tx, pa); return })
		ev0 := outboxCount(f.a.id, "policy.updated")
		err := f.sc.InTenant(ctx, pool, f.a.id, func(tx pgx.Tx) error {
			if _, err := UpdatePolicy(ctx, tx, pa, v0, []byte(`{"rolled":"back"}`)); err != nil {
				return err
			}
			return boom
		})
		if !errors.Is(err, boom) {
			t.Fatal(err)
		}
		var v1 int
		_ = f.sc.InTenant(ctx, pool, f.a.id, func(tx pgx.Tx) (err error) { _, v1, err = read(tx, pa); return })
		if v1 != v0 || outboxCount(f.a.id, "policy.updated") != ev0 {
			t.Fatalf("partial commit: version %d→%d", v0, v1)
		}
	})

	t.Run("foreign policy is ErrNotFound and untouched", func(t *testing.T) {
		var vb0, vb1 int
		_ = f.sc.InTenant(ctx, pool, f.b.id, func(tx pgx.Tx) (err error) { _, vb0, err = read(tx, pb); return })
		err := f.sc.InTenant(ctx, pool, f.a.id, func(tx pgx.Tx) error {
			_, err := UpdatePolicy(ctx, tx, pb, vb0, []byte(`{"pwned":true}`))
			return err
		})
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("want ErrNotFound, got %v", err)
		}
		_ = f.sc.InTenant(ctx, pool, f.b.id, func(tx pgx.Tx) (err error) { _, vb1, err = read(tx, pb); return })
		if vb1 != vb0 {
			t.Fatalf("foreign policy changed: %d→%d", vb0, vb1)
		}
	})

	t.Run("database rejects blind and skipping version writes", func(t *testing.T) {
		for _, sql := range []string{
			`UPDATE bb.policies SET document='{"blind":true}' WHERE id=$1`,
			`UPDATE bb.policies SET document='{}', version=version+2 WHERE id=$1`,
			`UPDATE bb.policies SET document='{}', version=1 WHERE id=$1`,
		} {
			err := f.sc.InTenant(ctx, pool, f.a.id, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, pa); return err })
			if c := pgCode(err); c != "40001" {
				t.Errorf("%s: want 40001, got %q", sql, c)
			}
		}
		for _, tbl := range []string{"memberships", "devices", "assets"} {
			err := f.sc.InTenant(ctx, pool, f.a.id, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE bb.`+tbl+` SET version=version`)
				return err
			})
			if c := pgCode(err); c != "40001" {
				t.Errorf("%s blind write: want 40001, got %q", tbl, c)
			}
		}
	})

	t.Run("publication is once, atomic and immutable", func(t *testing.T) {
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
		if n := outboxCount(f.a.id, "version.published"); n != 1 {
			t.Fatalf("version.published events: %d", n)
		}
		inA := func(sql string) error {
			return f.sc.InTenant(ctx, pool, f.a.id, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, f.a.version); return err })
		}
		for _, sql := range []string{
			`UPDATE bb.asset_versions SET sha256=decode(repeat('cd',32),'hex') WHERE id=$1`,
			`UPDATE bb.asset_versions SET size_bytes=size_bytes+1 WHERE id=$1`,
			`UPDATE bb.asset_versions SET published_at=NULL WHERE id=$1`,
			`UPDATE bb.asset_versions SET object_key=repeat('0',64) WHERE id=$1`,
		} {
			if c := pgCode(inA(sql)); c != "55000" {
				t.Errorf("%s: want 55000, got %q", sql, c)
			}
		}
		if err := inA(`UPDATE bb.asset_versions SET scan_state='quarantined' WHERE id=$1`); err != nil {
			t.Errorf("late quarantine of published version must be allowed: %v", err)
		}
		err := f.sc.InTenant(ctx, pool, f.a.id, func(tx pgx.Tx) error { return PublishVersion(ctx, tx, f.b.version) })
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("publish foreign version: want ErrNotFound, got %v", err)
		}
	})

	t.Run("outbox idempotency key", func(t *testing.T) {
		key := randHex(16)
		for range 2 {
			if err := f.sc.InTenant(ctx, pool, f.a.id, func(tx pgx.Tx) error {
				return Enqueue(ctx, tx, "test.idem", key, map[string]int{"n": 1})
			}); err != nil {
				t.Fatal(err)
			}
		}
		if n := outboxCount(f.a.id, "test.idem"); n != 1 {
			t.Fatalf("duplicate enqueue produced %d rows", n)
		}
	})
}

// beginScoped opens a manual tenant-scoped transaction for interleaving tests.
func beginScoped(t *testing.T, f *fixture, pool *pgxpool.Pool, tenant string) pgx.Tx {
	t.Helper()
	ctx := context.Background()
	tok, err := f.sc.Token(tenant)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(ctx) })
	if _, err := tx.Exec(ctx, `SELECT set_config('bb.scope', $1, true)`, tok); err != nil {
		t.Fatal(err)
	}
	return tx
}
