#!/usr/bin/env bash
# Restores a backup made by backup.sh into NEW databases (runbook: docs/ops/backup-restore.md).
#   restore.sh [--allow-unsigned]
#   BB_PG_EXEC, BB_PG_USER   as in backup.sh (BB_PG_USER needs CREATEDB and must be able to set ownership)
#   BB_BACKUP_DIR            backup directory (MANIFEST signature, exact file set and checksums are verified first)
#   BB_TARGET_MAIN_DB        new database for the main DB; must not exist
#   BB_MAIN_OWNER            schema owner role (NOSUPERUSER NOBYPASSRLS) that owns the new database
#   BB_TARGET_LEDGER_DB      optional: ALSO restore the ledger (only if the live ledger is LOST).
#   BB_LEDGER_OWNER          required with BB_TARGET_LEDGER_DB
#   BB_I_UNDERSTAND_LEDGER_ROLLBACK=yes  required with BB_TARGET_LEDGER_DB: restoring the ledger rolls back
#                            revocations made after the backup. With the rollback anchor (ADR-0010, wired since
#                            #30) a joint DB+ledger restore is detected and decisions/reconciles fail closed until
#                            a human re-bootstraps the anchor; with BLACKBOX_ROLLBACK_ANCHOR=disabled-dev-only
#                            (dev/test) it is NOT detected and can resurrect revoked access.
#   BB_BACKUP_ALLOWED_SIGNERS  required unless BLACKBOX_ENV is dev/test or --allow-unsigned is given: ssh allowed_signers file; MANIFEST.sig must
#                            verify (`ssh-keygen -Y verify`, namespace bb-backup, identity BB_BACKUP_SIGNER_ID,
#                            default bb-backup). Without it the MANIFEST is INTEGRITY-ONLY: it detects accidental or
#                            naive tampering, not an attacker who can rewrite the dumps AND the MANIFEST.
# After the restore, authorization stays CLOSED (fingerprint changed) until `control reconcile` succeeds
# against the live ledger.
set -euo pipefail
allow_unsigned=
case "${1:-}" in --allow-unsigned) allow_unsigned=1 ;; "") ;; *) echo "usage: restore.sh [--allow-unsigned]" >&2; exit 2 ;; esac
: "${BB_PG_USER:?} ${BB_BACKUP_DIR:?} ${BB_TARGET_MAIN_DB:?} ${BB_MAIN_OWNER:?}"
# Outside dev/test (same rule as anchorwire / config.Safety) an unsigned MANIFEST is refused unless the
# operator explicitly accepts integrity-only verification with --allow-unsigned.
if [ -z "${BB_BACKUP_ALLOWED_SIGNERS:-}" ] && [ -z "$allow_unsigned" ] && [ "${BLACKBOX_ENV:-}" != dev ] && [ "${BLACKBOX_ENV:-}" != test ]; then
  echo "restore: BB_BACKUP_ALLOWED_SIGNERS is required outside BLACKBOX_ENV=dev/test (or pass --allow-unsigned to accept an integrity-only MANIFEST)" >&2; exit 2
fi
exec_=${BB_PG_EXEC-}
ident='^[a-z_][a-z0-9_]{0,62}$'
for v in "$BB_TARGET_MAIN_DB" "$BB_MAIN_OWNER" "${BB_TARGET_LEDGER_DB:-x}" "${BB_LEDGER_OWNER:-x}"; do
  [[ $v =~ $ident ]] || { echo "restore: invalid identifier $v" >&2; exit 2; }
done
cd "$BB_BACKUP_DIR"
sha() { if sha256sum --version 2>/dev/null | grep -q GNU; then sha256sum "$1"; else shasum -a 256 "$1"; fi; }
if [ -n "${BB_BACKUP_ALLOWED_SIGNERS:-}" ]; then
  [ -f MANIFEST.sig ] || { echo "restore: MANIFEST.sig missing (signature required by BB_BACKUP_ALLOWED_SIGNERS)" >&2; exit 1; }
  ssh-keygen -Y verify -f "$BB_BACKUP_ALLOWED_SIGNERS" -I "${BB_BACKUP_SIGNER_ID:-bb-backup}" -n bb-backup -s MANIFEST.sig <MANIFEST >/dev/null 2>&1 \
    || { echo "restore: MANIFEST signature does not verify" >&2; exit 1; }
  echo "MANIFEST signature verified (${BB_BACKUP_SIGNER_ID:-bb-backup})"
else
  echo "WARNING: MANIFEST not signature-checked (integrity only; set BB_BACKUP_ALLOWED_SIGNERS)" >&2
fi
# The checksummed set must be EXACTLY main.dump, ledger.dump, globals.sql (no extra, no missing, no duplicates).
files=$(grep -E '^[0-9a-f]{64}  ' MANIFEST | awk '{print $2}' | sort | tr '\n' ' ')
[ "$files" = "globals.sql ledger.dump main.dump " ] || { echo "restore: MANIFEST must list exactly main.dump, ledger.dump, globals.sql (got: $files)" >&2; exit 1; }
while read -r h f; do
  [ -f "$f" ] && [ "$(sha "$f" | cut -d' ' -f1)" = "$h" ] || { echo "restore: MANIFEST checksum mismatch ($f)" >&2; exit 1; }
done < <(grep -E '^[0-9a-f]{64}  ' MANIFEST)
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
