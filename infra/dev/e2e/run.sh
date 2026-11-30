#!/usr/bin/env bash
# make e2e: ONE reproducible integration run (MASTER_DIRECTIVE follow-up §5). From a clean
# state it starts the Enterprise stack (infra/dev/opentdf: Keycloak, OpenTDF platform/KAS,
# gateway, control plane, PostgreSQL) plus RustFS (document store) and a dev OpenBao for the
# Secrets Broker, then runs the
# 13-step end-to-end test (services/control/e2e, build tag e2e) and tears everything down.
# Every secret is generated here per run and lives only in $STATE (gitignored) and the
# throwaway containers. Exit code = test result. BB_E2E_KEEP=1 leaves the stack running.
#
# Names and ports (override for parallel runs): BB_E2E_NAME (default bb-x), BB_E2E_PORT_BASE
# (default 571 -> stack 57100-57181, RustFS 57190, OpenBao 57191, sandbox broker 57192, control API 57193).
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd -P)
ROOT=$(cd "$HERE/../../.." && pwd)
export BB_ENT_NAME=${BB_E2E_NAME:-bb-x} BB_ENT_PORT_BASE=${BB_E2E_PORT_BASE:-571}
export BB_ENT_WAIT_ITER=${BB_ENT_WAIT_ITER:-600}
export BB_ENT_STATE="$HERE/.state/ent"
STATE="$HERE/.state"
S3_IMAGE=rustfs/rustfs:1.0.6 # same pin as the Makefile integration target
BAO_IMAGE=openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9
export BB_E2E_S3_PORT=${BB_ENT_PORT_BASE}90 BB_E2E_BAO_PORT=${BB_ENT_PORT_BASE}91 BB_E2E_BROKER_PORT=${BB_ENT_PORT_BASE}92 BB_E2E_CTL_API_PORT=${BB_ENT_PORT_BASE}93
LOG="$STATE/e2e-run.log"
export BB_E2E_SUMMARY="$STATE/e2e-summary.json" # machine-readable per-step statuses

down() {
  BB_ENT_PURGE=${1:-0} bash "$ROOT/infra/dev/opentdf/down.sh" >/dev/null 2>&1
  docker rm -f "$BB_ENT_NAME-bao" "$BB_ENT_NAME-s3" >/dev/null 2>&1
  local ids; ids=$(docker ps -aq --filter "name=^$BB_ENT_NAME-[0-9a-f]{8}") # leftover sandboxes
  if [ -n "$ids" ]; then docker rm -f $ids >/dev/null 2>&1; fi
  return 0
}

# The whole run is one function, parsed before it starts: editing this file mid-run cannot corrupt it.
main() {
down 1
rm -rf "$STATE"; mkdir -p "$STATE"; chmod 700 "$STATE"
umask 077

# Per-run dev secrets (never committed, never printed).
cat >"$STATE/e2e.env" <<S
BB_E2E_S3_USER=e2e-$(openssl rand -hex 6)
BB_E2E_S3_PASS=$(openssl rand -hex 24)
BB_E2E_BAO_TOKEN=$(openssl rand -hex 24)
S
set -a; source "$STATE/e2e.env"; set +a
export BB_E2E_S3_ENDPOINT=http://127.0.0.1:$BB_E2E_S3_PORT BB_E2E_BAO_ADDR=http://127.0.0.1:$BB_E2E_BAO_PORT

{
  echo "[e2e] OpenBao 2.7.3 dev server on 127.0.0.1:$BB_E2E_BAO_PORT"
  docker run -d --name "$BB_ENT_NAME-bao" --rm -p "127.0.0.1:$BB_E2E_BAO_PORT:8200" -e "BAO_DEV_ROOT_TOKEN_ID=$BB_E2E_BAO_TOKEN" \
    "$BAO_IMAGE" server -dev -dev-listen-address=0.0.0.0:8200 >/dev/null || exit 1
  echo "[e2e] RustFS 1.0.6 (document store) on 127.0.0.1:$BB_E2E_S3_PORT"
  docker run -d --name "$BB_ENT_NAME-s3" --rm -p "127.0.0.1:$BB_E2E_S3_PORT:9000" -e "RUSTFS_ACCESS_KEY=$BB_E2E_S3_USER" \
    -e "RUSTFS_SECRET_KEY=$BB_E2E_S3_PASS" "$S3_IMAGE" /data >/dev/null || exit 1
  echo "[e2e] Enterprise stack $BB_ENT_NAME (ports ${BB_ENT_PORT_BASE}xx)"
  if ! bash "$ROOT/infra/dev/opentdf/up.sh"; then echo "e2e: stack failed to start"; exit 1; fi
  for _ in $(seq 60); do curl -sf -o /dev/null "$BB_E2E_BAO_ADDR/v1/sys/health" && break; sleep 1; done
  for _ in $(seq 60); do curl -s -o /dev/null "$BB_E2E_S3_ENDPOINT/" && break; sleep 1; done
  # shellcheck disable=SC1091
  source "$BB_ENT_STATE/env"
  export BB_E2E_NAME=$BB_ENT_NAME
  cd "$ROOT" && go test -count=1 -tags e2e -run TestE2E -v -timeout 40m ./services/control/e2e/
} 2>&1 | tee "$LOG"
rc=${PIPESTATUS[0]}
if [ "${BB_E2E_KEEP:-0}" != 1 ]; then down 1; fi
echo "e2e: exit $rc (raw log: $LOG; summary: $BB_E2E_SUMMARY)"
return "$rc"
}
main "$@"; exit $?
