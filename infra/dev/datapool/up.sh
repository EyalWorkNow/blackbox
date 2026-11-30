#!/usr/bin/env bash
# DEV-ONLY: brings up the Data Pool stack and a control server on 127.0.0.1:$BB_POOL_API_PORT.
#   ./up.sh            # stack + migrations + users, then runs control in the foreground
#   BLACKBOX_WEB_DIR=<apps/datapool-web/dist> ./up.sh   # also serves the web app on the API origin
# BB_POOL_DPOP=required: DPoP-bound tokens (Keycloak bb-portal + control).
# Names/ports: env.sh (BB_POOL_PREFIX, BB_POOL_PG_PORT, BB_POOL_KC_PORT, BB_POOL_API_PORT).
# Roles: bb_super (container superuser, provisioning only), bb_owner (non-superuser
# schema owner, migrations + reconciler), bb_app (NOSUPERUSER NOBYPASSRLS runtime
# role), bb_ledger_owner / _writer / _reader (revocation ledger, database bb_ledger).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
cd "$here"
. ./env.sh
./gen-secrets.sh
docker compose up -d
for _ in $(seq "${BB_POOL_KC_WAIT:-120}"); do curl -fsS -o /dev/null http://127.0.0.1:$BB_POOL_KC_PORT/realms/master 2>/dev/null && break; sleep 1; done
for _ in $(seq 60); do docker exec "$BB_POOL_PREFIX-pg" pg_isready -q && break; sleep 1; done
./kc-setup.sh "$BB_POOL_PREFIX-kc" "http://127.0.0.1:$BB_POOL_API_PORT"
set -a; . secrets/pg.env; . secrets/app.env; set +a
docker exec -i "$BB_POOL_PREFIX-pg" psql -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres \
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
pg() { printf "postgres://%s:%s@127.0.0.1:$BB_POOL_PG_PORT/%s?sslmode=disable" "$1" "$2" "$3"; }
ledger_id=$(BLACKBOX_LEDGER_OWNER_DSN="$(pg bb_ledger_owner "$BB_LEDGER_OWNER_PASSWORD" bb_ledger)" \
  BLACKBOX_LEDGER_KEY_FILE="$here/secrets/ledger.key" BLACKBOX_LEDGER_STATE_KEY_FILE="$here/secrets/ledger-state.key" \
  BLACKBOX_LEDGER_WRITER_ROLE=bb_ledger_writer "$root/bin/control" ledger-init | python3 -I -c 'import json,sys; print(json.loads(sys.stdin.read())["ledger_id"])')
docker exec -i -e PGPASSWORD="$BB_LEDGER_OWNER_PASSWORD" "$BB_POOL_PREFIX-pg" psql -q -v ON_ERROR_STOP=1 -h 127.0.0.1 \
  -U bb_ledger_owner -d bb_ledger -c 'GRANT SELECT ON entries, ledger_meta TO bb_ledger_reader'
BLACKBOX_PG_OWNER_DSN="$(pg bb_owner "$BB_OWNER_PASSWORD" bb_pool)" BLACKBOX_APP_ROLE=bb_app \
  BLACKBOX_SCOPE_KEY_FILE="$here/secrets/scope.key" BLACKBOX_LEDGER_KEY_FILE="$here/secrets/ledger.key" "$root/bin/control" migrate
# Reconciler worker (owner credentials, separate process). Without it every pool
# request fails closed (DEPENDENCY_UNAVAILABLE) once max_staleness (60 s) passes.
BLACKBOX_PG_OWNER_DSN="$(pg bb_owner "$BB_OWNER_PASSWORD" bb_pool)" BLACKBOX_SCOPE_KEY_FILE="$here/secrets/scope.key" \
  BLACKBOX_LEDGER_READER_DSN="$(pg bb_ledger_reader "$BB_LEDGER_READER_PASSWORD" bb_ledger)" \
  BLACKBOX_LEDGER_KEY_FILE="$here/secrets/ledger.key" BLACKBOX_LEDGER_ID="$ledger_id" BLACKBOX_RECONCILE_EVERY=20s BLACKBOX_ROLLBACK_ANCHOR=disabled-dev-only \
  "$root/bin/control" reconcile >"$here/secrets/reconcile.log" 2>&1 &
trap 'kill $! 2>/dev/null' EXIT
webenv=()
[ -n "${BLACKBOX_WEB_DIR:-}" ] && webenv=(BLACKBOX_WEB_DIR="$BLACKBOX_WEB_DIR" BLACKBOX_WEB_OIDC_CLIENT_ID=bb-portal)
echo "provision a tenant with ./provision.sh <slug> <keycloak-username>, then call http://127.0.0.1:$BB_POOL_API_PORT/v1/..."
env BLACKBOX_ENV=dev BLACKBOX_LISTEN_ADDR=127.0.0.1:$BB_POOL_API_PORT BLACKBOX_DATAPOOL=enabled \
  BLACKBOX_PG_DSN="$(pg bb_app "$BB_APP_PASSWORD" bb_pool)" \
  BLACKBOX_LEDGER_DSN="$(pg bb_ledger_writer "$BB_LEDGER_WRITER_PASSWORD" bb_ledger)" \
  BLACKBOX_SCOPE_KEY_FILE="$here/secrets/scope.key" BLACKBOX_LEDGER_STATE_KEY_FILE="$here/secrets/ledger-state.key" \
  BLACKBOX_ROLLBACK_ANCHOR=disabled-dev-only BLACKBOX_OIDC_ISSUER="$BB_POOL_ISSUER" BLACKBOX_OIDC_AUDIENCE=bb-control \
  BLACKBOX_OIDC_ALLOWED_AZP=bb-portal,bb-desktop \
  BLACKBOX_REDEEM_STEPUP_AMR=otp,hwk BLACKBOX_REDEEM_STEPUP_MAX_AGE=15m \
  BLACKBOX_DPOP="$BB_POOL_DPOP" BLACKBOX_PUBLIC_URL="http://127.0.0.1:$BB_POOL_API_PORT" \
  ${webenv[@]+"${webenv[@]}"} "$root/bin/control"
