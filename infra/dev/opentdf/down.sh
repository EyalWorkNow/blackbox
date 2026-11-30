#!/usr/bin/env bash
# make ent-down: stop and remove the slice containers, volumes and local images. Keeps $STATE
# (dev keys, CA) unless BB_ENT_PURGE=1. Touches only the bb-ent compose project and bb-ent-* images.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd -P) # physical path: Docker bind mounts cannot follow host symlinks
STATE=${BB_ENT_STATE:-$HERE/.state}
env BB_ENT_DB_PASSWORD=x BB_ENT_KC_ADMIN_PASSWORD=x BB_APP_DB_PASSWORD=x BB_LEDGER_WRITER_PASSWORD=x \
  BB_SCOPE_KEY=x BB_OWNER_DB_PASSWORD=x BB_LEDGER_KEY=x BB_LEDGER_STATE_KEY=x BB_LEDGER_ID=x \
  docker compose -f "$HERE/compose.yaml" -p bb-ent down -v --remove-orphans
for i in platform gateway control db keycloak; do docker image rm -f "bb-ent-$i:dev" >/dev/null 2>&1 || true; done
if [ "${BB_ENT_PURGE:-0}" = 1 ]; then rm -rf "$STATE"; fi
