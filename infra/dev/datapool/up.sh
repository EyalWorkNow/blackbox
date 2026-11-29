#!/usr/bin/env bash
# DEV-ONLY: brings up the Data Pool stack and a control server on 127.0.0.1:18230.
#   ./up.sh            # stack + migrations + users, then runs control in the foreground
# Roles: bb_super (container superuser, provisioning only), bb_owner (non-superuser
# schema owner, migrations), bb_app (NOSUPERUSER NOBYPASSRLS runtime role).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
cd "$here"
./gen-secrets.sh
docker compose up -d
for _ in $(seq 120); do curl -fsS -o /dev/null http://127.0.0.1:18220/realms/master 2>/dev/null && break; sleep 1; done
for _ in $(seq 60); do docker exec bb-pool-pg pg_isready -q && break; sleep 1; done
./kc-setup.sh
set -a; . secrets/pg.env; . secrets/app.env; set +a
docker exec -i bb-pool-pg psql -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres \
  -v owner_pw="$BB_OWNER_PASSWORD" -v app_pw="$BB_APP_PASSWORD" <<'SQL'
SELECT format('CREATE ROLE bb_owner LOGIN PASSWORD %L NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE', :'owner_pw')
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bb_owner') \gexec
SELECT format('CREATE ROLE bb_app LOGIN PASSWORD %L NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE', :'app_pw')
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bb_app') \gexec
SELECT 'CREATE DATABASE bb_pool OWNER bb_owner' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'bb_pool') \gexec
SQL
(cd "$root" && go build -trimpath -o bin/control ./services/control/cmd/control)
BLACKBOX_PG_OWNER_DSN="postgres://bb_owner:$BB_OWNER_PASSWORD@127.0.0.1:18210/bb_pool?sslmode=disable" \
BLACKBOX_APP_ROLE=bb_app BLACKBOX_SCOPE_KEY_FILE="$here/secrets/scope.key" "$root/bin/control" migrate
echo "provision a tenant with ./provision.sh <slug> <keycloak-username>, then call http://127.0.0.1:18230/v1/..."
exec env BLACKBOX_ENV=dev BLACKBOX_LISTEN_ADDR=127.0.0.1:18230 BLACKBOX_DATAPOOL=enabled \
  BLACKBOX_PG_DSN="postgres://bb_app:$BB_APP_PASSWORD@127.0.0.1:18210/bb_pool?sslmode=disable" \
  BLACKBOX_SCOPE_KEY_FILE="$here/secrets/scope.key" \
  BLACKBOX_OIDC_ISSUER=http://127.0.0.1:18220/realms/blackbox BLACKBOX_OIDC_AUDIENCE=bb-control \
  BLACKBOX_OIDC_ALLOWED_AZP=bb-portal,bb-desktop "$root/bin/control"
