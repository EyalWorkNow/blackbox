//go:build integration

package db

import (
	"context"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPurgeScheduler(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a, b := l.a, l.b
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}
	l.asOwner(t, a.id, `UPDATE bb.tenants SET tombstone_retention='0 seconds' WHERE id=$1`, a.id)
	l.asOwner(t, b.id, `UPDATE bb.tenants SET tombstone_retention='0 seconds' WHERE id=$1`, b.id)
	gone := func(tn tenantRows) string {
		as, _, _ := l.newAsset(t, tn, 1)
		if _, err := l.app.Tombstone(ctx, tn.id, as); err != nil {
			t.Fatal(err)
		}
		return as
	}
	dueA, dueB := gone(a), gone(b)
	held := gone(a)
	if _, err := l.app.SetLegalHold(ctx, a.id, held, true); err != nil {
		t.Fatal(err)
	}
	l.asOwner(t, b.id, `UPDATE bb.tenants SET tombstone_retention='30 days' WHERE id=$1`, b.id)
	notDue := gone(b)
	live, _, _ := l.newAsset(t, a, 1)

	role, pass := "bb_purge_"+randHex(4), randHex(16)
	mustExec(t, l.super, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE", role, pass))
	l.extra = append(l.extra, role)
	oc, err := l.owner.Pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := GrantPurgeScheduler(ctx, oc.Conn(), l.appRole); err == nil {
		t.Error("runtime role accepted as purge scheduler")
	}
	if err := GrantPurgeScheduler(ctx, oc.Conn(), role); err != nil {
		t.Fatal(err)
	}
	oc.Release()
	lister, err := pgxpool.New(ctx, withUser(t, l.dsn, l.dbName, role, pass, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer lister.Close()

	t.Run("listing role sees lifecycle columns only, writes nothing", func(t *testing.T) {
		for _, s := range []string{
			`SELECT owner_id FROM bb.assets LIMIT 1`, `SELECT count(*) FROM bb.grants`, `SELECT count(*) FROM bb.asset_versions`,
			`SELECT count(*) FROM bb.tenants`, `UPDATE bb.assets SET legal_hold = false`, `SELECT key FROM bb.ledger_key`,
			`SELECT bb.apply_entry(1,'asset.purge',gen_random_uuid(),'',now(),'\x00','live')`,
		} {
			_, err := lister.Exec(ctx, s)
			if c := pgCode(err); c != "42501" {
				t.Errorf("%s: want 42501, got %q (%v)", s, c, err)
			}
		}
	})

	s := PurgeScheduler{Lister: lister, Life: l.app, Max: 10}
	t.Run("dry run changes nothing", func(t *testing.T) {
		dry := s
		dry.DryRun = true
		rep, err := dry.Run(ctx)
		if err != nil || len(rep.Due) != 2 {
			t.Fatalf("due=%v err=%v", rep.Due, err)
		}
		if st, _ := l.state(t, a.id, dueA); st != "tombstoned" {
			t.Fatalf("dry run purged: %s", st)
		}
	})
	t.Run("Max caps one run", func(t *testing.T) {
		one := s
		one.Max = 1
		rep, err := one.Run(ctx)
		if err != nil || rep.Started != 1 {
			t.Fatalf("%+v %v", rep, err)
		}
	})
	t.Run("all due assets across tenants; held, not-due and live untouched; idempotent", func(t *testing.T) {
		rep, err := s.Run(ctx)
		if err != nil || rep.Started != 1 || len(rep.Failed) != 0 {
			t.Fatalf("%+v %v", rep, err)
		}
		for as, want := range map[string]string{dueA: "purging", held: "tombstoned", live: "active"} {
			if st, _ := l.state(t, a.id, as); st != want {
				t.Errorf("tenant A asset: %s, want %s", st, want)
			}
		}
		for as, want := range map[string]string{dueB: "purging", notDue: "tombstoned"} {
			if st, _ := l.state(t, b.id, as); st != want {
				t.Errorf("tenant B asset: %s, want %s", st, want)
			}
		}
		again, err := s.Run(ctx)
		if err != nil || again.Started != 0 || len(again.Due) != 0 {
			t.Fatalf("second run not idempotent: %+v %v", again, err)
		}
	})
	t.Run("stale candidate is re-validated by the database", func(t *testing.T) {
		stale := gone(a)
		dry := s
		dry.DryRun = true
		if rep, _ := dry.Run(ctx); len(rep.Due) != 1 {
			t.Fatalf("setup: %v", rep.Due)
		}
		if _, err := l.app.SetLegalHold(ctx, a.id, stale, true); err != nil { // hold arrives after listing
			t.Fatal(err)
		}
		if _, err := l.app.BeginPurge(ctx, a.id, stale); err == nil {
			t.Fatal("purge of a held asset accepted")
		}
		if st, _ := l.state(t, a.id, stale); st != "tombstoned" {
			t.Fatalf("held asset %s", st)
		}
	})
	if _, err := (PurgeScheduler{Lister: lister, Life: l.app}).Run(ctx); err == nil {
		t.Fatal("unbounded scheduler accepted")
	}
}
