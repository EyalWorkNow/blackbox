#!/usr/bin/env bash
# Restores a backup made by backup.sh into NEW databases (runbook: docs/ops/backup-restore.md).
#   BB_PG_EXEC, BB_PG_USER   as in backup.sh (BB_PG_USER needs CREATEDB and must be able to set ownership)
#   BB_BACKUP_DIR            backup directory (MANIFEST checksums are verified first)
#   BB_TARGET_MAIN_DB        new database for the main DB; must not exist
#   BB_MAIN_OWNER            schema owner role (NOSUPERUSER NOBYPASSRLS) that owns the new database
#   BB_TARGET_LEDGER_DB      optional: ALSO restore the ledger (only if the live ledger is LOST).
#   BB_LEDGER_OWNER          required with BB_TARGET_LEDGER_DB
#   BB_I_UNDERSTAND_LEDGER_ROLLBACK=yes  required with BB_TARGET_LEDGER_DB: restoring the ledger rolls back
#                            revocations made after the backup; without the rollback anchor (ADR-0010)
#                            a joint DB+ledger restore is NOT detected and can resurrect revoked access.
# After the restore, authorization stays CLOSED (fingerprint changed) until `control reconcile` succeeds
# against the live ledger.
set -euo pipefail
: "${BB_PG_USER:?} ${BB_BACKUP_DIR:?} ${BB_TARGET_MAIN_DB:?} ${BB_MAIN_OWNER:?}"
exec_=${BB_PG_EXEC-}
ident='^[a-z_][a-z0-9_]{0,62}$'
for v in "$BB_TARGET_MAIN_DB" "$BB_MAIN_OWNER" "${BB_TARGET_LEDGER_DB:-x}" "${BB_LEDGER_OWNER:-x}"; do
  [[ $v =~ $ident ]] || { echo "restore: invalid identifier $v" >&2; exit 2; }
done
cd "$BB_BACKUP_DIR"
sha() { if sha256sum --version 2>/dev/null | grep -q GNU; then sha256sum "$1"; else shasum -a 256 "$1"; fi; }
n=0
while read -r h f; do
  [ -f "$f" ] && [ "$(sha "$f" | cut -d' ' -f1)" = "$h" ] || { echo "restore: MANIFEST checksum mismatch ($f)" >&2; exit 1; }
  n=$((n + 1))
done < <(grep -E '^[0-9a-f]{64}  ' MANIFEST)
[ "$n" = 3 ] || { echo "restore: MANIFEST checksum mismatch (expected 3 entries, got $n)" >&2; exit 1; }
psql_() { $exec_ psql -X -qAt -v ON_ERROR_STOP=1 -U "$BB_PG_USER" -d postgres -c "$1"; }
restore_one() { # db owner dumpfile
  local c
  c=$(psql_ "SELECT count(*) FROM pg_database WHERE datname = '$1'") || { echo "restore: cannot query the server" >&2; exit 1; }
  [ "$c" = 0 ] || { echo "restore: database $1 exists" >&2; exit 2; }
  psql_ "CREATE DATABASE $1 OWNER $2"
  $exec_ pg_restore -U "$BB_PG_USER" --exit-on-error --single-transaction -d "$1" <"$3"
  echo "restored $3 -> $1"
}
if [ -n "${BB_TARGET_LEDGER_DB:-}" ]; then
  [ "${BB_I_UNDERSTAND_LEDGER_ROLLBACK:-}" = yes ] || { echo "restore: ledger restore needs BB_I_UNDERSTAND_LEDGER_ROLLBACK=yes (see header)" >&2; exit 2; }
  : "${BB_LEDGER_OWNER:?}"
fi
restore_one "$BB_TARGET_MAIN_DB" "$BB_MAIN_OWNER" main.dump
if [ -n "${BB_TARGET_LEDGER_DB:-}" ]; then
  restore_one "$BB_TARGET_LEDGER_DB" "$BB_LEDGER_OWNER" ledger.dump
fi
echo "restore OK. Next: point BLACKBOX_PG_DSN / BLACKBOX_PG_OWNER_DSN at $BB_TARGET_MAIN_DB, run \`control reconcile\`;"
echo "decisions fail closed (DEPENDENCY_UNAVAILABLE, /v1/readyz 503) until it reconciles."
