#!/usr/bin/env bash
# dev-demo acceptance run (deploy/dev-demo/README.md §Acceptance). DEV ONLY, loopback only.
# Brings up infra/dev/datapool under its own name/ports, then checks, in order:
#   A0 make demo-up (demo.sh up): readiness reached, synthetic tenants seeded
#   A1 control config check passes (up.sh runs it before starting the server)
#   A2 GET /v1/healthz 200 {"status":"ok"}
#   A3 GET /readyz on the OPS listener 200 with database, ledger, authz_ready = ok; /v1/readyz is 404 on the API port
#   A4 GET /metrics on the ops listener: bb_ready 1; /metrics is NOT served on the API port
#   A5 unauthenticated GET /v1/me -> 401 in the standard error shape
#   A6 backup.sh of bb_pool + bb_ledger, restore.sh into a new database, MANIFEST verified
#   A7 teardown leaves no containers or volumes of this stack
# Override: BB_POOL_NAME (bb-demo) BB_POOL_PG_PORT/KC_PORT/API_PORT/OPS_PORT (18210/18220/18230/18231)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
pool="$root/infra/dev/datapool"
export BB_POOL_NAME=${BB_POOL_NAME:-bb-demo} BB_POOL_PG_PORT=${BB_POOL_PG_PORT:-18210} BB_POOL_KC_PORT=${BB_POOL_KC_PORT:-18220}
export BB_POOL_API_PORT=${BB_POOL_API_PORT:-18230} BB_POOL_OPS_PORT=${BB_POOL_OPS_PORT:-18231}
api=http://127.0.0.1:$BB_POOL_API_PORT ops=http://127.0.0.1:$BB_POOL_OPS_PORT
work=${BB_DEMO_WORK:-$(mktemp -d)}   # BB_DEMO_WORK: keep logs there
mkdir -p "$work" && rm -rf "$work/backup"
state="$pool/secrets/demo-$BB_POOL_NAME"
log=$state/up.log
ok() { echo "PASS $*"; }
die() { echo "FAIL $*"; echo "--- up.sh log (tail)"; tail -30 "$log" || true; exit 1; }
teardown() {
  set +e
  cp "$log" "$work/up.log" 2>/dev/null
  bash "$here/demo.sh" down >"$work/down.log" 2>&1
  left=$(docker ps -aq --filter "name=^${BB_POOL_NAME}-"; docker volume ls -q --filter "name=^${BB_POOL_NAME}_")
  [ -z "$left" ] && echo "PASS A7 teardown (make demo-down): no containers/volumes left for $BB_POOL_NAME" || echo "FAIL A7 left: $left"
  [ -n "${BB_DEMO_WORK:-}" ] || rm -rf "$work"
}
trap teardown EXIT
# A0: the one-command demo environment (make demo-up): stack up, ops /readyz 200, synthetic data seeded.
bash "$here/demo.sh" up >"$work/demo-up.log" 2>&1 || { cat "$work/demo-up.log"; die "A0 demo-up"; }
grep -q '^demo-up OK' "$work/demo-up.log" || die "A0 demo-up"
ok "A0 make demo-up: $(grep -c '^tenant ' "$state/tenants.txt") synthetic tenants seeded ($(cut -d' ' -f1,2 "$state/tenants.txt" | tr '\n' ' '))"
grep -q '^config OK: env=dev' "$log" || die "A1 config check"
ok "A1 $(grep '^config OK' "$log")"
[ "$(curl -fsS "$api/v1/healthz")" = '{"status":"ok"}' ] || die "A2 healthz"
ok "A2 healthz"
for _ in $(seq 90); do
  code=$(curl -s -o "$work/ready" -w '%{http_code}' "$ops/readyz"); [ "$code" = 200 ] && break; sleep 1
done
[ "$code" = 200 ] || die "A3 readyz $code $(cat "$work/ready")"
python3 -I -c 'import json,sys; c=json.load(open(sys.argv[1]))["checks"]; assert all(c[k]=="ok" for k in ("database","ledger","authz_ready")), c; print("PASS A3 readyz (ops listener)", json.dumps(c, sort_keys=True))' "$work/ready"
[ "$(curl -s -o /dev/null -w '%{http_code}' "$api/v1/readyz")" = 404 ] || die "A3 /v1/readyz must not be served on the API port"
m=$(curl -fsS "$ops/metrics"); grep -qx 'bb_ready 1' <<<"$m" || die "A4 metrics: $m"
[ "$(curl -s -o /dev/null -w '%{http_code}' "$api/metrics")" = 404 ] || die "A4 /metrics on the API port"
ok "A4 metrics ($(grep -c '^bb_' <<<"$m") series; not on the API port)"
out=$(curl -s -w '\n%{http_code}' "$api/v1/me")
[ "$(tail -1 <<<"$out")" = 401 ] && grep -q '"code":"AUTH_REQUIRED"' <<<"$out" || die "A5 unauthenticated /v1/me: $out"
ok "A5 unauthenticated /v1/me -> 401 AUTH_REQUIRED"
set -a; . "$pool/secrets/pg.env"; set +a
export BB_PG_EXEC="docker exec -i $BB_POOL_NAME-pg" BB_PG_USER=$POSTGRES_USER
BB_MAIN_DB=bb_pool BB_LEDGER_DB=bb_ledger BB_BACKUP_DIR="$work/backup" bash "$root/infra/ops/backup.sh" >"$work/backup.log" 2>&1 || { cat "$work/backup.log"; die "A6 backup"; }
BB_BACKUP_DIR="$work/backup" BB_TARGET_MAIN_DB=bb_pool_restored BB_MAIN_OWNER=bb_owner bash "$root/infra/ops/restore.sh" >"$work/restore.log" 2>&1 || { cat "$work/restore.log"; die "A6 restore"; }
n=$(docker exec -i "$BB_POOL_NAME-pg" psql -qAt -U "$POSTGRES_USER" -d bb_pool_restored -c 'SELECT count(*) FROM public.bb_schema_migrations')
ok "A6 backup+restore ($(grep -cE '(\.dump|globals\.sql)$' "$work/backup/MANIFEST") files checksummed; restored DB has $n migrations)"
grep -E '^(main_db|ledger_db|pg_dump)=' "$work/backup/MANIFEST"
