//go:build integration

package db

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// OPS (upgrade/rollback): Migrate refuses a database migrated by a newer
// binary and refuses to apply a pending migration out of order within its
// hundred-block (0005 pending while 0008 is applied). A pending file of a
// LOWER block than an applied one (e.g. 0009 after 0200) is allowed: the
// integration registry reserves such numbers.
func TestMigrateOrderingGuards(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	c, err := f.owner.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Release()
	if err := Migrate(ctx, c.Conn()); err != nil {
		t.Fatalf("re-running migrations must be a no-op: %v", err)
	}
	exec := func(q string) {
		t.Helper()
		if _, err := c.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO public.bb_schema_migrations(name, sha256) VALUES ('migrations/9999_from_a_newer_release.sql', 'x')`)
	err = Migrate(ctx, c.Conn())
	if !errors.Is(err, ErrSchemaNewer) {
		t.Fatalf("older binary on a newer schema: %v", err)
	}
	t.Logf("newer schema: %v", err)
	exec(`DELETE FROM public.bb_schema_migrations WHERE name = 'migrations/9999_from_a_newer_release.sql'`)

	var sum string
	if err := c.QueryRow(ctx, `DELETE FROM public.bb_schema_migrations WHERE name = 'migrations/0005_purge_scheduler.sql' RETURNING sha256`).Scan(&sum); err != nil {
		t.Fatal(err)
	}
	err = Migrate(ctx, c.Conn())
	if err == nil || !strings.Contains(err.Error(), "out of order") {
		t.Fatalf("out-of-order pending migration: %v", err)
	}
	t.Logf("out of order: %v", err)
	if _, err := c.Exec(ctx, `INSERT INTO public.bb_schema_migrations(name, sha256) VALUES ('migrations/0005_purge_scheduler.sql', $1)`, sum); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, c.Conn()); err != nil {
		t.Fatalf("restored history: %v", err)
	}
}
