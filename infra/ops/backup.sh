#!/usr/bin/env bash
# Logical backup of the BLACKBOX control-plane databases (runbook: docs/ops/backup-restore.md).
#   BB_PG_EXEC      command prefix that provides PostgreSQL 18 client tools and reaches the server,
#                   e.g. "docker exec -i bb-pool-pg" or "env PGHOST=db.internal PGSSLMODE=verify-full PGPASSFILE=/secure/pgpass"
#   BB_PG_USER      role for pg_dump: superuser or a dedicated BYPASSRLS + pg_read_all_data role
#                   (FORCE RLS makes pg_dump as the schema owner fail; that is intended)
#   BB_MAIN_DB      main database (e.g. bb_pool)       BB_LEDGER_DB   revocation ledger database (e.g. bb_ledger)
#   BB_BACKUP_DIR   new, empty directory; created 0700. Backups contain key material
#                   (bb.scope_key, ledger MAC keys): encrypt at rest and restrict like the keys themselves.
#   BB_BACKUP_SIGN_KEY  optional (required in production): ssh private key file; writes MANIFEST.sig
#                   (`ssh-keygen -Y sign -n bb-backup`). Unsigned MANIFESTs are integrity-only.
#   Credentials: never on the command line. Use a ~/.pgpass / PGPASSFILE (mode 0600) or the server's local
#   socket auth inside the container (`docker exec`), e.g. BB_PG_EXEC="env PGPASSFILE=/secure/pgpass PGHOST=db".
# Order matters: the main DB is dumped FIRST, the ledger SECOND, so the ledger copy is never older than
# the main copy (the reconciler refuses a ledger that is older than the database it reconciles).
# Object storage is NOT copied here: it is protected by bucket versioning (+ replication / object lock in
# production); the manifest records only what the databases reference.
set -euo pipefail
: "${BB_PG_USER:?} ${BB_MAIN_DB:?} ${BB_LEDGER_DB:?} ${BB_BACKUP_DIR:?}"
exec_=${BB_PG_EXEC-}
[ ! -e "$BB_BACKUP_DIR" ] || [ -z "$(ls -A "$BB_BACKUP_DIR")" ] || { echo "backup: $BB_BACKUP_DIR is not empty" >&2; exit 2; }
mkdir -p "$BB_BACKUP_DIR" && chmod 700 "$BB_BACKUP_DIR"
umask 077
sha() { if sha256sum --version 2>/dev/null | grep -q GNU; then sha256sum "$1"; else shasum -a 256 "$1"; fi; }
q() { $exec_ psql -X -qAt -v ON_ERROR_STOP=1 -U "$BB_PG_USER" -d "$1" -c "$2"; }
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
main_state=$(q "$BB_MAIN_DB" "SELECT coalesce(ledger_id::text,'none') || ' ' || reconciled_seq FROM bb.authz_state WHERE id = 1")
$exec_ pg_dump -U "$BB_PG_USER" -Fc -d "$BB_MAIN_DB" >"$BB_BACKUP_DIR/main.dump"
$exec_ pg_dump -U "$BB_PG_USER" -Fc -d "$BB_LEDGER_DB" >"$BB_BACKUP_DIR/ledger.dump"
ledger_state=$(q "$BB_LEDGER_DB" "SELECT (SELECT ledger_id::text FROM ledger_meta WHERE id = 1) || ' ' || coalesce(max(seq), 0) FROM entries")
$exec_ pg_dumpall -U "$BB_PG_USER" --globals-only --no-role-passwords >"$BB_BACKUP_DIR/globals.sql"
version=$($exec_ pg_dump --version)
{
  echo "started_utc=$started"
  echo "finished_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "pg_dump=$version"
  echo "main_db=$BB_MAIN_DB authz_state(ledger_id reconciled_seq)=$main_state"
  echo "ledger_db=$BB_LEDGER_DB ledger(ledger_id head_seq)=$ledger_state"
  (cd "$BB_BACKUP_DIR" && for f in main.dump ledger.dump globals.sql; do sha "$f"; done)
} >"$BB_BACKUP_DIR/MANIFEST"
for f in main.dump ledger.dump; do [ -s "$BB_BACKUP_DIR/$f" ] || { echo "backup: $f is empty" >&2; exit 1; }; done
if [ -n "${BB_BACKUP_SIGN_KEY:-}" ]; then
  ssh-keygen -Y sign -q -f "$BB_BACKUP_SIGN_KEY" -n bb-backup "$BB_BACKUP_DIR/MANIFEST" && echo "MANIFEST signed: MANIFEST.sig"
fi
cat "$BB_BACKUP_DIR/MANIFEST"
echo "backup OK: $BB_BACKUP_DIR"
