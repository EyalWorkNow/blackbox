#!/usr/bin/env bash
# Health probe for monitoring / orchestration (docs/ops/health-monitoring.md).
#   healthcheck.sh <api-base-url> [ops-base-url]
# exit 0: live and ready; 1: live but NOT ready (prints failing checks); 2: not live.
set -uo pipefail
api=${1:?usage: healthcheck.sh <api-base-url> [ops-base-url]} ops=${2:-}
body=$(curl -fsS -m 5 "$api/v1/healthz" 2>/dev/null) || { echo "NOT LIVE: $api/v1/healthz unreachable"; exit 2; }
[ "$body" = '{"status":"ok"}' ] || { echo "NOT LIVE: unexpected healthz body"; exit 2; }
ready=$(curl -sS -m 10 -w '\n%{http_code}' "$api/v1/readyz" 2>/dev/null)
code=$(tail -1 <<<"$ready")
echo "readyz $code $(head -1 <<<"$ready")"
if [ -n "$ops" ]; then
  curl -fsS -m 10 "$ops/metrics" | grep -E '^bb_(ready|check_ok)' || echo "metrics unreachable: $ops/metrics"
fi
[ "$code" = 200 ] && exit 0 || exit 1
