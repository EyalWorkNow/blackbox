#!/usr/bin/env bash
# DEV-ONLY provisioning (stands in for the IAM provisioning path, not built yet):
#   ./provision.sh tenant <slug> <keycloak-username>        new tenant + workspace + owner
#   ./provision.sh member <tenant-id> <keycloak-username> <member|admin|auditor>
# BB_TOMBSTONE_RETENTION (e.g. "0 seconds") sets a new tenant's bin period
# (default 30 days): the web-app e2e journey uses 0 to show a purge.
# Runs as the non-superuser schema owner under a scope it signs for this one
# transaction (same token format as db.Scoper), so FORCE RLS still applies.
set -euo pipefail
cd "$(dirname "$0")"
. ./env.sh
cmd=$1 arg=$2 user=$3 role=${4:-owner}
set -a; . secrets/kc.env; . secrets/app.env; set +a
kc() { docker exec -i "$BB_POOL_PREFIX-kc" /opt/keycloak/bin/kcadm.sh "$@"; }
kc config credentials --server http://127.0.0.1:8080 --realm master \
  --user "$KC_BOOTSTRAP_ADMIN_USERNAME" --password "$KC_BOOTSTRAP_ADMIN_PASSWORD" >/dev/null
sub=$(kc get users -r blackbox -q "username=$user" -q exact=true --fields id --format csv --noquotes | head -1)
[ -n "$sub" ] || { echo "no keycloak user $user" >&2; exit 1; }
case $cmd in
  tenant) tid=$(python3 -c 'import uuid;print(uuid.uuid4())'); slug=$arg; role=owner ;;
  member) tid=$arg; slug= ;;
  *) echo "usage: see header" >&2; exit 2 ;;
esac
docker exec -i -e PGPASSWORD="$BB_OWNER_PASSWORD" "$BB_POOL_PREFIX-pg" psql -qAt -v ON_ERROR_STOP=1 -h 127.0.0.1 -U bb_owner -d bb_pool \
  -v tid="$tid" -v slug="$slug" -v sub="$sub" -v role="$role" -v iss="$BB_POOL_ISSUER" -v tret="${BB_TOMBSTONE_RETENTION:-30 days}" <<'SQL'
BEGIN;
SELECT set_config('bb.scope', m || '.' || encode(hmac(convert_to(m, 'UTF8'), (SELECT key FROM bb.scope_key WHERE id = 1), 'sha256'), 'hex'), true) IS NOT NULL AS scoped
  FROM (SELECT :'tid' || '.' || (extract(epoch FROM now())::int8 + 60) || '.' || pg_backend_pid() || '.'
               || (extract(epoch FROM transaction_timestamp()) * 1000000)::int8 AS m) s \gset
SELECT :'slug' <> '' AS new_tenant \gset
\if :new_tenant
INSERT INTO bb.tenants(id, slug, product, tombstone_retention) VALUES (:'tid', :'slug', 'data_pool', :'tret'::interval);
INSERT INTO bb.workspaces(tenant_id, name) VALUES (:'tid', 'main');
\endif
INSERT INTO bb.memberships(tenant_id, subject_id, role, display_name)
  VALUES (:'tid', bb.resolve_subject(:'iss', :'sub'), :'role', :'sub');
SELECT 'tenant ' || :'tid' || '  workspace ' || id FROM bb.workspaces;
SELECT 'membership ' || id FROM bb.memberships WHERE subject_id = bb.resolve_subject(:'iss', :'sub');
COMMIT;
SQL
