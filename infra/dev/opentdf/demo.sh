#!/usr/bin/env bash
# make ent-demo: from a CLEAN state (containers, volumes, dev keys and secrets removed), bring
# the real stack up, run the end-to-end demo (services/bbhelper/enttest, build tag ent) and
# tear the stack down again. Exits non-zero on any failure. BB_ENT_KEEP=1 leaves it running.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd -P)
ROOT=$(cd "$HERE/../../.." && pwd)
# The demo's CLI runs (bbhelper protect/open, raw attacker requests) each use a fresh DPoP
# key, i.e. no enrolled device, so it runs with device binding explicitly disabled. Device
# binding is exercised by apps/desktop/scripts/e2e-real.sh (required) and bbkasdecide tests.
export BB_ENT_DEVICE_BINDING="${BB_ENT_DEVICE_BINDING:-disabled-dev-only}"
BB_ENT_PURGE=1 bash "$HERE/down.sh" >/dev/null 2>&1
if ! bash "$HERE/up.sh"; then
  echo "ent-demo: stack failed to start" >&2
  bash "$HERE/down.sh" >/dev/null 2>&1
  exit 1
fi
# shellcheck disable=SC1091
source "$HERE/.state/env"
(cd "$ROOT/services/bbhelper" && go test -count=1 -tags ent -run TestEnterpriseDemo -v -timeout 15m ./enttest/)
rc=$?
if [ "${BB_ENT_KEEP:-0}" != 1 ]; then bash "$HERE/down.sh" >/dev/null 2>&1; fi
echo "ent-demo: exit $rc"
exit $rc
