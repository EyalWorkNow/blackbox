#!/usr/bin/env bash
# DEV-ONLY: brings up the Data Pool stack and a control server on 127.0.0.1:18230
# (BB_POOL_NAME / BB_POOL_PORT_BASE select another name and 1xx port block for parallel stacks).
# The reconciler runs WITH the rollback anchor (RustFS Object Lock WORM + DEV Ed25519 signer):
# LOCAL verification only, see docs/ops/rollback-anchor.md.
#   ./up.sh            # stack + migrations + users, then runs control in the foreground
#   BLACKBOX_WEB_DIR=<apps/datapool-web/dist> ./up.sh   # also serves the web app on the API origin
#   BB_POOL_DPOP=required   DPoP-bound tokens (Keycloak bb-portal + control); BB_POOL_KC_WAIT=<s> Keycloak boot wait
# Roles: bb_super (container superuser, provisioning only), bb_owner (non-superuser
# schema owner, migrations + reconciler), bb_app (NOSUPERUSER NOBYPASSRLS runtime
# role), bb_ledger_owner / _writer / _reader (revocation ledger, database bb_ledger).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
cd "$here"
N=${BB_POOL_NAME:-bb-pool} P=${BB_POOL_PORT_BASE:-182}
export BB_POOL_NAME=$N BB_POOL_PORT_BASE=$P
./gen-secrets.sh
docker compose up -d
kc_ok=
for _ in $(seq "${BB_POOL_KC_WAIT:-600}"); do curl -fsS -o /dev/null http://127.0.0.1:${P}20/realms/master 2>/dev/null && kc_ok=1 && break; sleep 1; done
[ -n "$kc_ok" ] || { echo "keycloak not ready after ${BB_POOL_KC_WAIT:-600}s" >&2; exit 1; }
for _ in $(seq 60); do docker exec "$N-pg" pg_isready -q && break; sleep 1; done
BB_POOL_DPOP=${BB_POOL_DPOP:-disabled-dev-only} ./kc-setup.sh "$N-kc" "http://127.0.0.1:${P}30"
set -a; . secrets/pg.env; . secrets/app.env; . secrets/anchor.env; set +a
docker exec -i "$N-pg" psql -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres \
  -v owner_pw="$BB_OWNER_PASSWORD" -v app_pw="$BB_APP_PASSWORD" -v lo_pw="$BB_LEDGER_OWNER_PASSWORD" \
  -v lw_pw="$BB_LEDGER_WRITER_PASSWORD" -v lr_pw="$BB_LEDGER_READER_PASSWORD" \
  -v sk_pw="$BB_SUP_KILL_PASSWORD" -v sa_pw="$BB_SUP_AUDIT_PASSWORD" -v sd_pw="$BB_SUP_ADMIN_PASSWORD" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE', r, pw)
  FROM (VALUES ('bb_owner', :'owner_pw'), ('bb_app', :'app_pw'), ('bb_ledger_owner', :'lo_pw'),
               ('bb_ledger_writer', :'lw_pw'), ('bb_ledger_reader', :'lr_pw'),
               ('bb_sup_kill', :'sk_pw'), ('bb_sup_audit', :'sa_pw'), ('bb_sup_admin', :'sd_pw')) v(r, pw)
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) \gexec
SELECT 'CREATE DATABASE bb_pool OWNER bb_owner' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'bb_pool') \gexec
SELECT 'CREATE DATABASE bb_ledger OWNER bb_ledger_owner' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'bb_ledger') \gexec
SQL
(cd "$root" && go build -trimpath -o bin/control ./services/control/cmd/control)
pg() { printf "postgres://%s:%s@127.0.0.1:${P}10/%s?sslmode=disable" "$1" "$2" "$3"; }
# Every control command enforces config.Safety at start-up: BLACKBOX_ENV=dev permits these plaintext loopback DSNs.
ledger_id=$(BLACKBOX_ENV=dev BLACKBOX_LEDGER_OWNER_DSN="$(pg bb_ledger_owner "$BB_LEDGER_OWNER_PASSWORD" bb_ledger)" \
  BLACKBOX_LEDGER_KEY_FILE="$here/secrets/ledger.key" BLACKBOX_LEDGER_STATE_KEY_FILE="$here/secrets/ledger-state.key" \
  BLACKBOX_LEDGER_WRITER_ROLE=bb_ledger_writer "$root/bin/control" ledger-init | python3 -I -c 'import json,sys; print(json.loads(sys.stdin.read())["ledger_id"])')
docker exec -i -e PGPASSWORD="$BB_LEDGER_OWNER_PASSWORD" "$N-pg" psql -q -v ON_ERROR_STOP=1 -h 127.0.0.1 \
  -U bb_ledger_owner -d bb_ledger -c 'GRANT SELECT ON entries, ledger_meta TO bb_ledger_reader'
BLACKBOX_ENV=dev BLACKBOX_PG_OWNER_DSN="$(pg bb_owner "$BB_OWNER_PASSWORD" bb_pool)" BLACKBOX_APP_ROLE=bb_app \
  BLACKBOX_SCOPE_KEY_FILE="$here/secrets/scope.key" BLACKBOX_LEDGER_KEY_FILE="$here/secrets/ledger.key" "$root/bin/control" migrate
# Supervisor console roles (migration 0202): tenant_kill / tenant_audit for control, admin to bind
# tenants (provision.sh). Each gets exactly its role's privileges (control sup-grant).
for rk in bb_sup_kill:tenant_kill bb_sup_audit:tenant_audit bb_sup_admin:admin; do
  BLACKBOX_ENV=dev BLACKBOX_PG_OWNER_DSN="$(pg bb_owner "$BB_OWNER_PASSWORD" bb_pool)" BLACKBOX_SUP_ROLE="${rk%%:*}" \
    BLACKBOX_SUP_ROLE_KIND="${rk#*:}" "$root/bin/control" sup-grant
done
# Rollback anchor: Object Lock bucket + FIRST checkpoint (one-time; in production a human approves the
# inspected ledger head, here the dev script approves the head it sees).
anchor_read=(BLACKBOX_ENV=dev BLACKBOX_ROLLBACK_ANCHOR=worm BLACKBOX_LEDGER_ID="$ledger_id"
  BLACKBOX_ANCHOR_WORM_ENDPOINT="http://127.0.0.1:${P}40" BLACKBOX_ANCHOR_WORM_BUCKET=bb-anchor BLACKBOX_ANCHOR_WORM_PREFIX="ledger/$ledger_id/"
  BLACKBOX_ANCHOR_WORM_CREDENTIALS_FILE="$here/secrets/worm.cred" BLACKBOX_ANCHOR_PUBLIC_KEY="$BB_ANCHOR_PUBLIC_KEY")
anchor_env=("${anchor_read[@]}" BLACKBOX_ANCHOR_SIGNER=dev-ed25519 BLACKBOX_ANCHOR_SIGNER_KEY_REF="$BB_ANCHOR_DEV_SEED"
  BLACKBOX_ANCHOR_RETAIN=24h BLACKBOX_PG_OWNER_DSN="$(pg bb_owner "$BB_OWNER_PASSWORD" bb_pool)" BLACKBOX_SCOPE_KEY_FILE="$here/secrets/scope.key"
  BLACKBOX_LEDGER_READER_DSN="$(pg bb_ledger_reader "$BB_LEDGER_READER_PASSWORD" bb_ledger)" BLACKBOX_LEDGER_KEY_FILE="$here/secrets/ledger.key")
for _ in $(seq 60); do curl -s -o /dev/null "http://127.0.0.1:${P}40/" && break; sleep 1; done
if [ ! -f "secrets/anchor-bootstrapped-$ledger_id" ]; then
  lhead=$(docker exec -i -e PGPASSWORD="$BB_LEDGER_OWNER_PASSWORD" "$N-pg" psql -qAt -h 127.0.0.1 -U bb_ledger_owner -d bb_ledger \
    -c "SELECT encode(hash, 'hex') FROM entries ORDER BY seq DESC LIMIT 1")
  env "${anchor_env[@]}" BLACKBOX_ANCHOR_DEV_CREATE_BUCKET=1 BLACKBOX_ANCHOR_BOOTSTRAP_HEAD="${lhead:-empty}" "$root/bin/control" anchor-bootstrap
  touch "secrets/anchor-bootstrapped-$ledger_id"
fi
# Reconciler worker + checkpoint writer (owner credentials, separate process). Without it every pool
# request fails closed (DEPENDENCY_UNAVAILABLE) once max_staleness (60 s) passes.
env "${anchor_env[@]}" BLACKBOX_RECONCILE_EVERY=20s "$root/bin/control" reconcile >"$here/secrets/reconcile.log" 2>&1 &
trap 'kill $! 2>/dev/null' EXIT
echo "provision a tenant with ./provision.sh tenant <slug> <keycloak-username>, then call http://127.0.0.1:${P}30/v1/... (readiness: http://127.0.0.1:${P}31/readyz)"
run_env=("${anchor_read[@]}" BLACKBOX_LISTEN_ADDR=127.0.0.1:${P}30 BLACKBOX_OPS_LISTEN_ADDR=127.0.0.1:${P}31 BLACKBOX_DATAPOOL=enabled
  BLACKBOX_PG_DSN="$(pg bb_app "$BB_APP_PASSWORD" bb_pool)"
  BLACKBOX_LEDGER_DSN="$(pg bb_ledger_writer "$BB_LEDGER_WRITER_PASSWORD" bb_ledger)"
  BLACKBOX_SUP_KILL_DSN="$(pg bb_sup_kill "$BB_SUP_KILL_PASSWORD" bb_pool)" BLACKBOX_SUP_AUDIT_DSN="$(pg bb_sup_audit "$BB_SUP_AUDIT_PASSWORD" bb_pool)"
  BLACKBOX_SCOPE_KEY_FILE="$here/secrets/scope.key" BLACKBOX_LEDGER_STATE_KEY_FILE="$here/secrets/ledger-state.key"
  BLACKBOX_OIDC_ISSUER=http://127.0.0.1:${P}20/realms/blackbox BLACKBOX_OIDC_AUDIENCE=bb-control
  BLACKBOX_OIDC_ALLOWED_AZP=bb-portal,bb-desktop
  BLACKBOX_REDEEM_STEPUP_AMR=otp,hwk BLACKBOX_REDEEM_STEPUP_MAX_AGE=15m
  BLACKBOX_DPOP="${BB_POOL_DPOP:-disabled-dev-only}" BLACKBOX_PUBLIC_URL="http://127.0.0.1:${P}30")
[ -n "${BLACKBOX_WEB_DIR:-}" ] && run_env+=(BLACKBOX_WEB_DIR="$BLACKBOX_WEB_DIR" BLACKBOX_WEB_OIDC_CLIENT_ID=bb-portal)
env "${run_env[@]}" "$root/bin/control" config check
# Warm the realm's discovery endpoint (first hit is slow on a loaded host). control exits 2 when a
# dependency is unreachable at start (config already checked above): restart it a few times (dev only).
curl -fsS -m 120 -o /dev/null "http://127.0.0.1:${P}20/realms/blackbox/.well-known/openid-configuration" || true
for attempt in 1 2 3 4 5 6; do
  rc=0; env "${run_env[@]}" "$root/bin/control" || rc=$?
  [ "$rc" = 2 ] || exit "$rc"
  echo "control exited 2 (dependency unavailable at start); retry $attempt" >&2; sleep 10
done
exit 2
