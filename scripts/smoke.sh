#!/usr/bin/env bash
# Real-binary smoke test: negative config cases must refuse to start (exit 2),
# positive case must serve /v1/healthz on loopback only.
set -euo pipefail
bin=$1
# Ask the OS for a free port so we never talk to an unrelated server.
port=${SMOKE_PORT:-$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')}

expect_exit2() {
  set +e; "$@" >/dev/null 2>&1; local rc=$?; set -e
  [ "$rc" = 2 ] || { echo "FAIL: '$*' exited $rc, want 2"; exit 1; }
}
expect_exit2 env BLACKBOX_ENV=dev BLACKBOX_LISTEN_ADDR="0.0.0.0:$port" "$bin"
expect_exit2 env -u BLACKBOX_ENV BLACKBOX_LISTEN_ADDR="127.0.0.1:$port" "$bin"
expect_exit2 env BLACKBOX_ENV=bogus BLACKBOX_LISTEN_ADDR="127.0.0.1:$port" "$bin"
expect_exit2 env BLACKBOX_ENV=dev BLACKBOX_LISTEN_ADDR="localhost:$port" "$bin"
expect_exit2 env BLACKBOX_ENV=dev BLACKBOX_LISTEN_ADDR="127.0.0.1:abc" "$bin"

# Production-unsafe settings are refused at startup by EVERY command (config.Safety), exit 2.
expect_exit2 env BLACKBOX_ENV=prod BLACKBOX_ROLLBACK_ANCHOR=disabled-dev-only "$bin" migrate
expect_exit2 env -u BLACKBOX_ENV BLACKBOX_PG_OWNER_DSN='postgres://u@db.example/x?sslmode=verify-full&sslmode=disable' "$bin" reconcile
expect_exit2 env BLACKBOX_ENV=prod BLACKBOX_LEDGER_OWNER_DSN='host=db.example application_name=sslmode=verify-full' "$bin" ledger-init

BLACKBOX_ENV=dev BLACKBOX_LISTEN_ADDR="127.0.0.1:$port" "$bin" &
pid=$!
trap 'kill $pid 2>/dev/null || true' EXIT
for _ in $(seq 100); do
  kill -0 $pid 2>/dev/null || { echo "FAIL: server exited"; exit 1; }
  curl -fsS "http://127.0.0.1:$port/v1/healthz" >/dev/null 2>&1 && break
  sleep 0.1
done
body=$(curl -fsS "http://127.0.0.1:$port/v1/healthz")
[ "$body" = '{"status":"ok"}' ] || { echo "FAIL: health body $body"; exit 1; }
out=$(curl -s -w '\n%{http_code}' "http://127.0.0.1:$port/v1/unknown")
[ "$(tail -1 <<<"$out")" = 404 ] || { echo "FAIL: unknown route status"; exit 1; }
grep -q '"code":"NOT_FOUND"' <<<"$out" || { echo "FAIL: unknown route body not standard JSON"; exit 1; }
# Graceful shutdown must exit 0.
kill -TERM $pid; wait $pid; rc=$?
[ "$rc" = 0 ] || { echo "FAIL: SIGTERM exit $rc"; exit 1; }
trap - EXIT
echo "smoke OK"
