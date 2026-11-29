#!/usr/bin/env bash
# Real-binary smoke test: negative config cases must refuse to start (exit 2),
# positive case must serve /v1/healthz on loopback only.
set -euo pipefail
bin=$1
port=${SMOKE_PORT:-18080}

expect_exit2() {
  set +e; "$@" >/dev/null 2>&1; local rc=$?; set -e
  [ "$rc" = 2 ] || { echo "FAIL: '$*' exited $rc, want 2"; exit 1; }
}
expect_exit2 env BLACKBOX_ENV=dev BLACKBOX_LISTEN_ADDR="0.0.0.0:$port" "$bin"
expect_exit2 env -u BLACKBOX_ENV BLACKBOX_LISTEN_ADDR="127.0.0.1:$port" "$bin"
expect_exit2 env BLACKBOX_ENV=bogus BLACKBOX_LISTEN_ADDR="127.0.0.1:$port" "$bin"

BLACKBOX_ENV=dev BLACKBOX_LISTEN_ADDR="127.0.0.1:$port" "$bin" &
pid=$!
trap 'kill $pid 2>/dev/null || true' EXIT
for _ in $(seq 100); do
  curl -fsS "http://127.0.0.1:$port/v1/healthz" >/dev/null 2>&1 && break
  sleep 0.1
done
body=$(curl -fsS "http://127.0.0.1:$port/v1/healthz")
[ "$body" = '{"status":"ok"}' ] || { echo "FAIL: health body $body"; exit 1; }
code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/v1/unknown")
[ "$code" = 404 ] || { echo "FAIL: unknown route returned $code"; exit 1; }
echo "smoke OK"
