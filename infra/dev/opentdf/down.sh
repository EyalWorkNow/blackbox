#!/usr/bin/env bash
# make ent-down: stop and remove the slice containers and volumes. Keeps $STATE (dev keys)
# unless BB_ENT_PURGE=1. Touches only the bb-ent compose project.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd -P) # physical path: Docker bind mounts cannot follow host symlinks
STATE=${BB_ENT_STATE:-$HERE/.state}
BB_ENT_DB_PASSWORD=x BB_ENT_KC_ADMIN_PASSWORD=x \
  docker compose -f "$HERE/compose.yaml" -p bb-ent down -v --remove-orphans
docker image rm -f bb-ent-platform:dev bb-ent-gateway:dev >/dev/null 2>&1 || true
if [ "${BB_ENT_PURGE:-0}" = 1 ]; then rm -rf "$STATE"; fi
