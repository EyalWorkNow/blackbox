# dev-demo

**Status: IMPLEMENTED + INTEGRATION_TESTED** (acceptance A0–A7 passed; nine earlier attempts failed on Keycloak start latency / dev-script robustness on a heavily loaded host — see docs/work/evidence/OPS.md §dev-demo). Loopback only. DEV ONLY: plain HTTP,
`start-dev` Keycloak, generated throwaway credentials, rollback anchor explicitly disabled (`disabled-dev-only`).
Never expose it beyond 127.0.0.1 and never load real data into it.

## Contents
`infra/dev/datapool` (compose + scripts) + `control` built from source. Config template: `dev-demo.env.example`
(what `up.sh` passes to `control`; secrets are generated into `infra/dev/datapool/secrets/`, git-ignored).

## Requirements
- Hardware: 4 GB RAM free (PostgreSQL 384 MB + Keycloak 900 MB limits + Go build), 2 vCPU, 3 GB disk (images).
- Network: outbound HTTPS for images and Go modules during install; at runtime loopback only.
  Ports (overridable): PostgreSQL 18210, Keycloak 18220, API 18230, ops/metrics 18231.
- Software: docs/ops/install.md §Prerequisites.

## Install / start / stop
```
make demo-up        # one command: background stack, waits for ops /readyz 200, seeds synthetic tenants + users
make demo-down      # stop and remove containers + volumes (DEMO_PURGE=1: also generated dev secrets)
infra/dev/datapool/up.sh                 # alternative: foreground; Ctrl-C stops control and the reconciler
```
Provision a tenant: `infra/dev/datapool/provision.sh tenant <slug> acme-admin`.

## Upgrade
`git pull && infra/dev/datapool/up.sh` — rebuilds `control`, applies new migrations (`control migrate`,
ordering + checksum guards), restarts the reconciler. A schema newer than the binary is refused
(docs/ops/upgrades-migrations-rollback.md).

## Acceptance criteria (all automated in `smoke.sh`)
| # | Criterion |
|---|---|
| A0 | `make demo-up` (deploy/dev-demo/demo.sh up) reaches readiness and seeds the synthetic tenants `acme-demo`, `globex-demo` |
| A1 | `control config check` passes with the demo configuration |
| A2 | `GET /v1/healthz` → 200 `{"status":"ok"}` |
| A3 | `GET /readyz` (ops listener) → 200 with `database`, `ledger`, `authz_ready` = ok (after the first reconcile) |
| A4 | `GET /metrics` on the ops port has `bb_ready 1`; `/metrics` is 404 on the API port |
| A5 | unauthenticated `GET /v1/me` → 401 `AUTH_REQUIRED` (standard error shape) |
| A6 | `infra/ops/backup.sh` of `bb_pool` + `bb_ledger` and `restore.sh` into a new database succeed, checksums verified |
| A7 | `make demo-down` leaves no containers or volumes of the stack |
```
BB_POOL_NAME=bb-demo deploy/dev-demo/smoke.sh       # PASS A0..A7, exit 0
```

## Troubleshooting
| Symptom | Cause / fix |
|---|---|
| ops-listener `/readyz` 503 `authz_ready: fail` | reconciler not running or failing: see `infra/dev/datapool/secrets/reconcile.log` |
| every pool call `DEPENDENCY_UNAVAILABLE` | same as above (fail closed after 60 s without reconcile) |
| `control` exits 2 at start | `config error:` lines on stderr, or OIDC discovery unreachable (Keycloak still starting) |
| port already allocated | another stack uses the ports: set `BB_POOL_NAME` and `BB_POOL_PORT_BASE` (e.g. 575 → 575xx) |
| `BLACKBOX_ROLLBACK_ANCHOR … only with BLACKBOX_ENV=dev` | reconciler started without `BLACKBOX_ENV=dev` |
| Keycloak never healthy | not enough memory for the 900 MB limit |
