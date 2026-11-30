//go:build integration

package db

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/jackc/pgx/v5/pgxpool"
)

// OPS restore drill: the operator scripts infra/ops/backup.sh and restore.sh
// (real pg_dump / pg_restore 18 of the main DB AND the ledger) followed by the
// documented procedure (switch to the restored DB, run the reconciler against
// the LIVE ledger). Revocations and purges made after the backup must not come
// back, object versions purged after the backup stay gone, and decisions stay
// closed until reconciliation succeeds. Runbook: docs/ops/backup-restore.md.
func TestOpsBackupRestoreDrill(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a := l.a
	pgExec := os.Getenv("BLACKBOX_TEST_PG_EXEC")
	if pgExec == "" {
		t.Fatal("BLACKBOX_TEST_PG_EXEC not set (real pg_dump/pg_restore 18 required; never skipped silently)")
	}
	u, _ := url.Parse(l.dsn)
	super := u.User.Username()
	lu, _ := url.Parse(l.ledgerOwn)
	scripts, _ := filepath.Abs("../../../../infra/ops")
	run := func(script string, env ...string) string {
		t.Helper()
		cmd := exec.Command("bash", filepath.Join(scripts, script))
		cmd.Env = append(os.Environ(), append([]string{"BB_PG_EXEC=" + pgExec, "BB_PG_USER=" + super, "BLACKBOX_ENV=test"}, env...)...)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Run(); err != nil {
			t.Fatalf("%s: %v\n%s", script, err, out.String())
		}
		t.Logf("%s:\n%s", script, strings.TrimSpace(out.String()))
		return out.String()
	}
	l.asOwner(t, a.id, `UPDATE bb.tenants SET tombstone_retention='0 seconds' WHERE id=$1`, a.id)
	// Slow shared CI/dev hosts: the drill is about restore, not staleness.
	if _, err := l.owner.Pool.Exec(ctx, `UPDATE bb.authz_state SET max_staleness = '1 hour' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}
	var grant string
	l.query(t, a.id, []any{&grant}, `SELECT id::text FROM bb.grants WHERE asset_id=$1`, a.asset)
	control, _, _ := l.newAsset(t, a, 1) // never touched: positive control
	purged, pVersions, pKeys := l.newAsset(t, a, 1)
	if !l.allowed(t, a, a.asset) || !l.allowed(t, a, control) || !l.allowed(t, a, purged) {
		t.Fatal("baseline must allow")
	}
	if n := storedVersions(t, l.s3, pKeys[0]); n != 2 {
		t.Fatalf("setup: %d stored versions", n)
	}

	// ---- BACKUP (operator script) ----
	dir := filepath.Join(t.TempDir(), "bk")
	manifest := run("backup.sh", "BB_MAIN_DB="+l.dbName, "BB_LEDGER_DB="+l.ledgerDB, "BB_BACKUP_DIR="+dir)
	if !strings.Contains(manifest, "backup OK") || !strings.Contains(manifest, "main.dump") {
		t.Fatal("backup manifest incomplete")
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("backup dir mode: %v %v", fi.Mode().Perm(), err)
	}

	// ---- after the backup: revoke, tombstone + purge (all S3 versions deleted) ----
	steps := []error{}
	_, err := l.app.RevokeGrant(ctx, a.id, grant)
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
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if l.allowed(t, a, a.asset) || l.allowed(t, a, purged) || storedVersions(t, l.s3, pKeys[0]) != 0 {
		t.Fatal("revocation / purge not effective before the restore")
	}

	// ---- RESTORE the main DB only (operator script) into a new database ----
	target := l.dbName + "_rs"
	t.Cleanup(func() {
		for _, d := range []string{target, l.dbName + "_pre_restore", l.ledgerDB + "_rs"} {
			_, _ = l.super.Exec(ctx, "DROP DATABASE IF EXISTS "+d+" WITH (FORCE)")
		}
	})
	run("restore.sh", "BB_BACKUP_DIR="+dir, "BB_TARGET_MAIN_DB="+target, "BB_MAIN_OWNER="+l.ownerRole)
	// Refuses to overwrite an existing database.
	cmd := exec.Command("bash", filepath.Join(scripts, "restore.sh"))
	cmd.Env = append(os.Environ(), "BB_PG_EXEC="+pgExec, "BB_PG_USER="+super, "BLACKBOX_ENV=test", "BB_BACKUP_DIR="+dir, "BB_TARGET_MAIN_DB="+target, "BB_MAIN_OWNER="+l.ownerRole)
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "exists") {
		t.Fatalf("restore over an existing database must refuse: %v %s", err, out)
	}
	// A tampered backup is refused before anything is created.
	tampered := filepath.Join(t.TempDir(), "bk2")
	if err := os.CopyFS(tampered, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(filepath.Join(tampered, "main.dump"), os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.Write([]byte("x"))
	_ = f.Close()
	cmd = exec.Command("bash", filepath.Join(scripts, "restore.sh"))
	cmd.Env = append(os.Environ(), "BB_PG_EXEC="+pgExec, "BB_PG_USER="+super, "BLACKBOX_ENV=test", "BB_BACKUP_DIR="+tampered, "BB_TARGET_MAIN_DB="+target+"_x", "BB_MAIN_OWNER="+l.ownerRole)
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "checksum mismatch") {
		t.Fatalf("tampered backup must be refused: %v %s", err, out)
	}

	// Switch the service to the restored database (stands in for changing the DSNs).
	mustExec(t, l.super, fmt.Sprintf(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname IN ('%s','%s') AND pid<>pg_backend_pid()`, l.dbName, target))
	mustExec(t, l.super, fmt.Sprintf(`ALTER DATABASE %s RENAME TO %s_pre_restore`, l.dbName, l.dbName))
	mustExec(t, l.super, fmt.Sprintf(`ALTER DATABASE %s RENAME TO %s`, target, l.dbName))
	l.resetPools()

	var stillOpen bool
	var life string
	l.query(t, a.id, []any{&stillOpen, &life}, `SELECT (SELECT revoked_at IS NULL FROM bb.grants WHERE id=$1), (SELECT lifecycle FROM bb.assets WHERE id=$2)`, grant, purged)
	if !stillOpen || life != "active" {
		t.Fatalf("setup: restored DB should hold the pre-backup state (grant open=%v, asset %s)", stillOpen, life)
	}
	if _, err := l.app.AccessAllowed(ctx, a.id, control, a.mem, "view"); !errors.Is(err, ErrAuthzPending) {
		t.Fatalf("restored database answered before reconciliation: %v", err)
	}
	t.Log("after pg_restore: decisions closed (fingerprint changed) until reconcile")

	// Ledger copy from the backup is OLDER than what the DB must catch up to:
	// using it (ledger restored by mistake) is refused and decisions stay closed.
	run("restore.sh", "BB_BACKUP_DIR="+dir, "BB_TARGET_MAIN_DB="+l.dbName+"_unused", "BB_MAIN_OWNER="+l.ownerRole,
		"BB_TARGET_LEDGER_DB="+l.ledgerDB+"_rs", "BB_LEDGER_OWNER="+lu.User.Username(), "BB_I_UNDERSTAND_LEDGER_ROLLBACK=yes")
	t.Cleanup(func() { _, _ = l.super.Exec(ctx, "DROP DATABASE IF EXISTS "+l.dbName+"_unused WITH (FORCE)") })

	// Reconcile against the LIVE ledger (the documented procedure).
	rep, err := l.rec.Run(ctx)
	if err != nil {
		t.Fatalf("reconcile after restore: %v", err)
	}
	t.Logf("reconciled after restore: seq %d -> %d, applied %d, conflicts %v", rep.FromSeq, rep.ToSeq, rep.Applied, rep.Conflicts)
	if l.allowed(t, a, a.asset) {
		t.Fatal("RESURRECTED: grant revoked after the backup allowed after restore + reconcile")
	}
	if l.allowed(t, a, purged) {
		t.Fatal("RESURRECTED: asset purged after the backup allowed after restore + reconcile")
	}
	if !l.allowed(t, a, control) {
		t.Fatal("positive control must allow")
	}
	l.query(t, a.id, []any{&life}, `SELECT lifecycle FROM bb.assets WHERE id=$1`, purged)
	if n := storedVersions(t, l.s3, pKeys[0]); n != 0 || life == "active" {
		t.Fatalf("purged object came back: %d stored versions, lifecycle %s", n, life)
	}
	t.Logf("no resurrection: revoked grant DENY, purged asset lifecycle=%s with 0 stored versions, control ALLOW", life)

	// Using the ledger restored from the same backup is refused.
	lp, err := pgxpool.New(ctx, onDB(t, l.ledgerDSN, l.ledgerDB+"_rs"))
	if err != nil {
		t.Fatal(err)
	}
	defer lp.Close()
	old := Reconciler{Owner: l.owner.Pool, Sc: l.sc, Ledger: ledger.Store{Pool: lp, Key: l.ledgerKey}, LedgerID: l.ledgerID, DisableAnchor: true}
	if _, err := old.Run(ctx); err == nil {
		t.Fatal("reconcile against a ledger older than the database must be refused")
	} else {
		t.Logf("ledger restored from the backup (older than the DB): reconcile refused (%v)", err)
	}
	if _, err := l.app.AccessAllowed(ctx, a.id, control, a.mem, "view"); !errors.Is(err, ErrAuthzPending) {
		t.Fatalf("refused reconcile must close decisions: %v", err)
	}
	if _, err := l.rec.Run(ctx); err != nil { // back to the live ledger
		t.Fatal(err)
	}
	if !l.allowed(t, a, control) || l.allowed(t, a, a.asset) {
		t.Fatal("live-ledger reconcile must reopen decisions with the revocation in force")
	}
}
