#!/usr/bin/env bash
# make ent-down: stop and remove the slice containers, volumes and local images. Keeps $STATE
# (dev keys, CA) unless BB_ENT_PURGE=1. Touches only the $BB_ENT_NAME (default bb-ent) compose project and its images.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd -P) # physical path: Docker bind mounts cannot follow host symlinks
STATE=${BB_ENT_STATE:-$HERE/.state}
# shellcheck source=ports.sh
source "$HERE/ports.sh"
env BB_ENT_DB_PASSWORD=x BB_ENT_KC_ADMIN_PASSWORD=x BB_APP_DB_PASSWORD=x BB_LEDGER_WRITER_PASSWORD=x \
  BB_SCOPE_KEY=x BB_OWNER_DB_PASSWORD=x BB_LEDGER_KEY=x BB_LEDGER_STATE_KEY=x BB_LEDGER_ID=x \
  BB_ANCHOR_S3_ACCESS_KEY=x BB_ANCHOR_S3_SECRET_KEY=x BB_ANCHOR_PUBLIC_KEY=x BB_ANCHOR_DEV_SEED=x \
  docker compose -f "$HERE/compose.yaml" -p "$BB_ENT_NAME" down -v --remove-orphans
for i in platform gateway control db keycloak; do docker image rm -f "$BB_ENT_NAME-$i:dev" >/dev/null 2>&1 || true; done
if [ "${BB_ENT_PURGE:-0}" = 1 ]; then rm -rf "$STATE"; fi
