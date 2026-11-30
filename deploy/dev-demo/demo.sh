#!/usr/bin/env bash
# One command for the complete DEV demonstration environment (docs/ops/install.md):
#   make demo-up     start the Data Pool stack (PostgreSQL 18.7 + Keycloak 26.8.2 + ledger + reconciler +
#                    control) in the background, wait until GET /readyz on the ops listener is 200, seed synthetic demo data
#   make demo-down   stop control/reconciler, remove containers + volumes (generated dev secrets are kept;
#                    DEMO_PURGE=1 also deletes them)
# Optional: DEMO_WITH_ENT=1 also runs the enterprise slice (`make ent-up` / `make ent-down`; OpenTDF + KAS gateway).
# Synthetic only: tenants "acme-demo" and "globex-demo", Keycloak users acme-admin, acme-analyst, globex-admin,
# investor-one, investor-two (TOTP), outsider; passwords/TOTP secrets are random per install in
# infra/dev/datapool/secrets/users.env (git-ignored). No production credentials, no customer data. DEV ONLY.
# Name/ports: BB_POOL_NAME and BB_POOL_*_PORT as in infra/dev/datapool/up.sh.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
pool="$root/infra/dev/datapool"
export BB_POOL_NAME=${BB_POOL_NAME:-bb-pool} BB_POOL_PG_PORT=${BB_POOL_PG_PORT:-18210} BB_POOL_KC_PORT=${BB_POOL_KC_PORT:-18220}
export BB_POOL_API_PORT=${BB_POOL_API_PORT:-18230} BB_POOL_OPS_PORT=${BB_POOL_OPS_PORT:-18231}
state="$pool/secrets/demo-$BB_POOL_NAME"
api=http://127.0.0.1:$BB_POOL_API_PORT
case ${1:-} in
up)
  mkdir -p "$state" && chmod 700 "$state"
  if [ -f "$state/up.pid" ] && kill -0 "$(cat "$state/up.pid")" 2>/dev/null; then echo "demo already running (pid $(cat "$state/up.pid"))"; exit 0; fi
  nohup bash "$pool/up.sh" >"$state/up.log" 2>&1 &
  echo $! >"$state/up.pid"
  echo "starting (log: $state/up.log); Keycloak can take minutes on a loaded host"
  for _ in $(seq "${DEMO_WAIT:-2400}"); do
    kill -0 "$(cat "$state/up.pid")" 2>/dev/null || { tail -20 "$state/up.log"; echo "demo-up FAILED"; exit 1; }
    [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$BB_POOL_OPS_PORT/readyz")" = 200 ] && break
    sleep 1
  done
  [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$BB_POOL_OPS_PORT/readyz")" = 200 ] || { echo "demo-up: not ready in time"; exit 1; }
  if [ ! -f "$state/seeded" ]; then
    (cd "$pool" && ./provision.sh tenant acme-demo acme-admin && ./provision.sh tenant globex-demo globex-admin) | tee "$state/tenants.txt"
    acme=$(sed -n 's/^tenant \([0-9a-f-]*\) .*/\1/p' "$state/tenants.txt" | head -1)
    (cd "$pool" && ./provision.sh member "$acme" acme-analyst member) >/dev/null
    touch "$state/seeded"
  fi
  [ "${DEMO_WITH_ENT:-0}" = 1 ] && make -C "$root" ent-up
  echo "demo-up OK: API $api  metrics http://127.0.0.1:$BB_POOL_OPS_PORT/metrics  IdP http://127.0.0.1:$BB_POOL_KC_PORT/realms/blackbox"
  echo "tenants: $(tr '\n' ' ' <"$state/tenants.txt")"
  echo "users + passwords: $pool/secrets/users.env (dev only)"
  ;;
down)
  [ "${DEMO_WITH_ENT:-0}" = 1 ] && make -C "$root" ent-down
  if [ -f "$state/up.pid" ]; then
    pid=$(cat "$state/up.pid"); pkill -P "$pid" 2>/dev/null || true; kill "$pid" 2>/dev/null || true
  fi
  (cd "$pool" && docker compose down -v --remove-orphans)
  rm -rf "$state"
  [ "${DEMO_PURGE:-0}" = 1 ] && rm -rf "$pool/secrets"
  echo "demo-down OK"
  ;;
*) echo "usage: demo.sh up|down" >&2; exit 2 ;;
esac
