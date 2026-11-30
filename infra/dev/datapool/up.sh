#!/usr/bin/env bash
# DEV-ONLY: brings up the Data Pool stack and a control server on 127.0.0.1:18230.
#   ./up.sh            # stack + migrations + users, then runs control in the foreground
# Overrides (side-by-side stacks): BB_POOL_NAME (bb-pool), BB_POOL_PG_PORT (18210),
# BB_POOL_KC_PORT (18220), BB_POOL_API_PORT (18230), BB_POOL_OPS_PORT (18231, GET /metrics).
# Roles: bb_super (container superuser, provisioning only), bb_owner (non-superuser
# schema owner, migrations + reconciler), bb_app (NOSUPERUSER NOBYPASSRLS runtime
# role), bb_ledger_owner / _writer / _reader (revocation ledger, database bb_ledger).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
cd "$here"
export BB_POOL_NAME=${BB_POOL_NAME:-bb-pool} BB_POOL_PG_PORT=${BB_POOL_PG_PORT:-18210} BB_POOL_KC_PORT=${BB_POOL_KC_PORT:-18220}
api_port=${BB_POOL_API_PORT:-18230} ops_port=${BB_POOL_OPS_PORT:-18231}
pgc=$BB_POOL_NAME-pg
./gen-secrets.sh
docker compose up -d
kc_ok=
for _ in $(seq "${BB_POOL_KC_WAIT:-600}"); do curl -fsS -o /dev/null http://127.0.0.1:$BB_POOL_KC_PORT/realms/master 2>/dev/null && kc_ok=1 && break; sleep 1; done
[ -n "$kc_ok" ] || { echo "keycloak not ready after ${BB_POOL_KC_WAIT:-600}s" >&2; exit 1; }
for _ in $(seq 60); do docker exec "$pgc" pg_isready -q && break; sleep 1; done
./kc-setup.sh "$BB_POOL_NAME-kc"
set -a; . secrets/pg.env; . secrets/app.env; set +a
docker exec -i "$pgc" psql -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres \
  -v owner_pw="$BB_OWNER_PASSWORD" -v app_pw="$BB_APP_PASSWORD" -v lo_pw="$BB_LEDGER_OWNER_PASSWORD" \
  -v lw_pw="$BB_LEDGER_WRITER_PASSWORD" -v lr_pw="$BB_LEDGER_READER_PASSWORD" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE', r, pw)
  FROM (VALUES ('bb_owner', :'owner_pw'), ('bb_app', :'app_pw'), ('bb_ledger_owner', :'lo_pw'),
               ('bb_ledger_writer', :'lw_pw'), ('bb_ledger_reader', :'lr_pw')) v(r, pw)
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) \gexec
SELECT 'CREATE DATABASE bb_pool OWNER bb_owner' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'bb_pool') \gexec
SELECT 'CREATE DATABASE bb_ledger OWNER bb_ledger_owner' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'bb_ledger') \gexec
SQL
(cd "$root" && go build -trimpath -o bin/control ./services/control/cmd/control)
pg() { printf 'postgres://%s:%s@127.0.0.1:%s/%s?sslmode=disable' "$1" "$2" "$BB_POOL_PG_PORT" "$3"; }
# Every control command enforces config.Safety at startup; BLACKBOX_ENV=dev permits these plaintext loopback DSNs.
ledger_id=$(BLACKBOX_ENV=dev BLACKBOX_LEDGER_OWNER_DSN="$(pg bb_ledger_owner "$BB_LEDGER_OWNER_PASSWORD" bb_ledger)" \
  BLACKBOX_LEDGER_KEY_FILE="$here/secrets/ledger.key" BLACKBOX_LEDGER_WRITER_ROLE=bb_ledger_writer \
  "$root/bin/control" ledger-init | python3 -I -c 'import json,sys; print(json.loads(sys.stdin.read())["ledger_id"])')
docker exec -i -e PGPASSWORD="$BB_LEDGER_OWNER_PASSWORD" "$pgc" psql -q -v ON_ERROR_STOP=1 -h 127.0.0.1 \
  -U bb_ledger_owner -d bb_ledger -c 'GRANT SELECT ON entries, ledger_meta TO bb_ledger_reader'
BLACKBOX_ENV=dev BLACKBOX_PG_OWNER_DSN="$(pg bb_owner "$BB_OWNER_PASSWORD" bb_pool)" BLACKBOX_APP_ROLE=bb_app \
  BLACKBOX_SCOPE_KEY_FILE="$here/secrets/scope.key" BLACKBOX_LEDGER_KEY_FILE="$here/secrets/ledger.key" "$root/bin/control" migrate
# Reconciler worker (owner credentials, separate process). Without it every pool
# request fails closed (DEPENDENCY_UNAVAILABLE) once max_staleness (60 s) passes.
BLACKBOX_PG_OWNER_DSN="$(pg bb_owner "$BB_OWNER_PASSWORD" bb_pool)" BLACKBOX_SCOPE_KEY_FILE="$here/secrets/scope.key" \
  BLACKBOX_LEDGER_READER_DSN="$(pg bb_ledger_reader "$BB_LEDGER_READER_PASSWORD" bb_ledger)" \
  BLACKBOX_LEDGER_KEY_FILE="$here/secrets/ledger.key" BLACKBOX_LEDGER_ID="$ledger_id" BLACKBOX_RECONCILE_EVERY=20s BLACKBOX_ENV=dev BLACKBOX_ROLLBACK_ANCHOR=disabled-dev-only \
  "$root/bin/control" reconcile >"$here/secrets/reconcile.log" 2>&1 &
trap 'kill $! 2>/dev/null' EXIT
echo "provision a tenant with ./provision.sh tenant <slug> <keycloak-username>, then call http://127.0.0.1:$api_port/v1/..."
run_env=(BLACKBOX_ENV=dev BLACKBOX_LISTEN_ADDR=127.0.0.1:$api_port BLACKBOX_OPS_LISTEN_ADDR=127.0.0.1:$ops_port BLACKBOX_DATAPOOL=enabled
  BLACKBOX_PG_DSN="$(pg bb_app "$BB_APP_PASSWORD" bb_pool)"
  BLACKBOX_LEDGER_DSN="$(pg bb_ledger_writer "$BB_LEDGER_WRITER_PASSWORD" bb_ledger)"
  BLACKBOX_SCOPE_KEY_FILE="$here/secrets/scope.key"
  BLACKBOX_OIDC_ISSUER=http://127.0.0.1:$BB_POOL_KC_PORT/realms/blackbox BLACKBOX_OIDC_AUDIENCE=bb-control
  BLACKBOX_OIDC_ALLOWED_AZP=bb-portal,bb-desktop
  BLACKBOX_REDEEM_STEPUP_AMR=otp,hwk BLACKBOX_REDEEM_STEPUP_MAX_AGE=15m)
env "${run_env[@]}" "$root/bin/control" config check
# Warm the realm's discovery endpoint (first hit is slow on a loaded host). control exits 2 when a
# dependency is unreachable at start (config already checked above): restart it a few times (dev only).
curl -fsS -m 120 -o /dev/null "http://127.0.0.1:$BB_POOL_KC_PORT/realms/blackbox/.well-known/openid-configuration" || true
for attempt in 1 2 3 4 5 6; do
  rc=0; env "${run_env[@]}" "$root/bin/control" || rc=$?
  [ "$rc" = 2 ] || exit "$rc"
  echo "control exited 2 (dependency unavailable at start); retry $attempt" >&2; sleep 10
done
exit 2
