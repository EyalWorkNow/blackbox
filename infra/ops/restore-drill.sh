#!/usr/bin/env bash
# Restore drill (docs/ops/backup-restore.md): runs TestOpsBackupRestoreDrill, which drives
# infra/ops/backup.sh and restore.sh with real pg_dump/pg_restore 18 against throwaway loopback
# PostgreSQL 18.7 + RustFS 1.0.6 containers. Override IT/ports to avoid collisions.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
exec make integration IT="${IT:-bb-e2-dr}" IT_PG_PORT="${IT_PG_PORT:-57555}" IT_S3_PORT="${IT_S3_PORT:-57556}" \
  IT_BAO_PORT="${IT_BAO_PORT:-57557}" IT_ARGS="-timeout 30m -run TestOpsBackupRestoreDrill -v"
