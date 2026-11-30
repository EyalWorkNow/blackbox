#!/usr/bin/env bash
# DEV-ONLY seed hook of `make demo-up` (full.sh runs it once after readiness with DEMO_ENV_FILE).
# Synthetic companies Acme, Globex and Initech: Keycloak users (admin API, random per-machine passwords,
# TOTP for owners/admins/investors, appended to the stack's CREDENTIALS file), companies with owners
# through the revocation ledger, and documents, grants (active/expired/revoked), data rooms,
# invitations (used/pending/revoked) and activity through the control API's own handlers
# (services/control/cmd/demoseed). No real data.
set -euo pipefail
[ -n "${DEMO_ENV_FILE:-}" ] && [ -f "$DEMO_ENV_FILE" ] || { echo "DEMO_ENV_FILE not set" >&2; exit 2; }
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
set -a
# shellcheck disable=SC1090
. "$DEMO_ENV_FILE"
# shellcheck disable=SC1090
. "$DEMO_ENT_ENV" # BB_APP_DB_PASSWORD, BB_ENT_DB_PASSWORD, BB_LEDGER_STATE_KEY
set +a
export BLACKBOX_ENV=dev # demoseed refuses anything else, and a non-loopback database
bin=$(dirname "$DEMO_ENV_FILE")/bin/demoseed
(cd "$ROOT" && go build -trimpath -o "$bin" ./services/control/cmd/demoseed)
"$bin"
