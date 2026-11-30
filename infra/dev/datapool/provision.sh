#!/usr/bin/env bash
# DEV-ONLY provisioning (stands in for the IAM provisioning path, not built yet):
#   ./provision.sh tenant <slug> <keycloak-username>        new tenant + workspace + owner
#   ./provision.sh member <tenant-id> <keycloak-username> <member|admin|auditor>
# Runs as the non-superuser schema owner under a scope it signs for this one
# transaction (same token format as db.Scoper), so FORCE RLS still applies.
# The membership itself is created by `control member-create` (ledgered, DATA-06).
# BB_TOMBSTONE_RETENTION (e.g. "0 seconds") sets a new tenant's bin period
# (default 30 days): the web-app e2e journey uses 0 to show a purge.
# Supervisor console: a new tenant is bound to control's tenant-bound Supervisor
# roles (bb_sup_kill, bb_sup_audit; up.sh) with the DEV Supervisor admin role
# (sup.bind_tenant_role). In production that is the Supervisor admin's step, not
# provisioning's. Unbound, POST /v1/security/kill answers DEPENDENCY_UNAVAILABLE.
set -euo pipefail
cd "$(dirname "$0")"
cmd=$1 arg=$2 user=$3 role=${4:-owner}
set -a; . secrets/kc.env; . secrets/app.env; set +a
kc() { docker exec -i "${BB_POOL_NAME:-bb-pool}-kc" /opt/keycloak/bin/kcadm.sh "$@"; }
kc config credentials --server http://127.0.0.1:8080 --realm master \
  --user "$KC_BOOTSTRAP_ADMIN_USERNAME" --password "$KC_BOOTSTRAP_ADMIN_PASSWORD" >/dev/null
sub=$(kc get users -r blackbox -q "username=$user" -q exact=true --fields id --format csv --noquotes | head -1)
[ -n "$sub" ] || { echo "no keycloak user $user" >&2; exit 1; }
case $cmd in
  tenant) tid=$(python3 -c 'import uuid;print(uuid.uuid4())'); slug=$arg; role=owner ;;
  member) tid=$arg; slug= ;;
  *) echo "usage: see header" >&2; exit 2 ;;
esac
docker exec -i -e PGPASSWORD="$BB_OWNER_PASSWORD" "${BB_POOL_NAME:-bb-pool}-pg" psql -qAt -v ON_ERROR_STOP=1 -h 127.0.0.1 -U bb_owner -d bb_pool \
  -v tid="$tid" -v slug="$slug" -v sub="$sub" -v role="$role" -v iss=http://127.0.0.1:${BB_POOL_PORT_BASE:-182}20/realms/blackbox -v tret="${BB_TOMBSTONE_RETENTION:-30 days}" <<'SQL'
BEGIN;
SELECT set_config('bb.scope', m || '.' || encode(hmac(convert_to(m, 'UTF8'), (SELECT key FROM bb.scope_key WHERE id = 1), 'sha256'), 'hex'), true) IS NOT NULL AS scoped
  FROM (SELECT :'tid' || '.' || (extract(epoch FROM now())::int8 + 60) || '.' || pg_backend_pid() || '.'
               || (extract(epoch FROM transaction_timestamp()) * 1000000)::int8 AS m) s \gset
SELECT :'slug' <> '' AS new_tenant \gset
\if :new_tenant
INSERT INTO bb.tenants(id, slug, product, tombstone_retention) VALUES (:'tid', :'slug', 'data_pool', :'tret'::interval);
INSERT INTO bb.workspaces(tenant_id, name) VALUES (:'tid', 'main');
\endif
SELECT 'tenant ' || :'tid' || '  workspace ' || id FROM bb.workspaces;
COMMIT;
SQL
# The membership is created through the revocation ledger, bound to the person (DATA-06).
root=$(cd ../../.. && pwd)
(cd "$root" && go build -trimpath -o bin/control ./services/control/cmd/control)
pg() { printf "postgres://%s:%s@127.0.0.1:${BB_POOL_PORT_BASE:-182}10/%s?sslmode=disable" "$1" "$2" "$3"; }
BLACKBOX_ENV=dev BLACKBOX_PG_OWNER_DSN="$(pg bb_owner "$BB_OWNER_PASSWORD" bb_pool)" BLACKBOX_SCOPE_KEY_FILE="$PWD/secrets/scope.key" \
  BLACKBOX_LEDGER_DSN="$(pg bb_ledger_writer "$BB_LEDGER_WRITER_PASSWORD" bb_ledger)" BLACKBOX_TENANT_ID="$tid" \
  BLACKBOX_MEMBER_ISSUER=http://127.0.0.1:${BB_POOL_PORT_BASE:-182}20/realms/blackbox BLACKBOX_MEMBER_SUBJECT="$sub" BLACKBOX_MEMBER_ROLE="$role" \
  BLACKBOX_MEMBER_DISPLAY_NAME="$sub" "$root/bin/control" member-create
# A new tenant has no pre-0006/0009 rows: close both adoption windows now (one-shot ledger facts).
if [ -n "$slug" ]; then
  for k in grant membership; do
    BLACKBOX_ENV=dev BLACKBOX_PG_OWNER_DSN="$(pg bb_owner "$BB_OWNER_PASSWORD" bb_pool)" BLACKBOX_SCOPE_KEY_FILE="$PWD/secrets/scope.key" \
      BLACKBOX_LEDGER_DSN="$(pg bb_ledger_writer "$BB_LEDGER_WRITER_PASSWORD" bb_ledger)" \
      "$root/bin/control" close-adoption -kind "$k" -tenant "$tid"
  done
fi
if [ -n "$slug" ]; then
  docker exec -i -e PGPASSWORD="$BB_SUP_ADMIN_PASSWORD" "${BB_POOL_NAME:-bb-pool}-pg" psql -qAt -v ON_ERROR_STOP=1 -h 127.0.0.1 -U bb_sup_admin -d bb_pool \
    -c "SELECT sup.bind_tenant_role('bb_sup_kill', '$tid', 'kill'), sup.bind_tenant_role('bb_sup_audit', '$tid', 'audit')" >/dev/null
fi
