# Health checks, monitoring and alerting

## Endpoints (`services/control/cmd/control`)

| Endpoint | Listener | Meaning | Use for |
|---|---|---|---|
| `GET /v1/healthz` → 200 `{"status":"ok"}` | API (public) | process is up; touches no dependency | liveness probe |
| `GET /readyz` → 200 `ready` / 503 `not_ready`, `checks` map | ops (`BLACKBOX_OPS_LISTEN_ADDR`) only | every readiness check passes | readiness probe, load-balancer membership |
| `GET /metrics` (Prometheus text 0.0.4) | ops only | counters + readiness gauges | scraping |

Readiness is **not** served on the public API listener (review finding: an unauthenticated, unthrottled endpoint
that hits the database, ledger and authorization state per call is a pool-exhaustion DoS). On the ops listener the
evaluation is cached for 2 s and computed by one caller at a time (`TestReadinessCached`: 51 concurrent probes →
1 evaluation); `/metrics` reuses the cached result. Without `BLACKBOX_OPS_LISTEN_ADDR` there is no readiness
endpoint at all. Outside dev the ops listener may not bind every interface unless
`BLACKBOX_OPS_LISTEN_ALLOW_ANY=yes` (it has no authentication: bind it to a monitoring network).

Readiness checks of a data-pool server (`poolChecks`):

| Check | Passes when | Fails → |
|---|---|---|
| `database` | `bb_app` pool ping | every request fails |
| `ledger` | ledger writer pool ping | tracked changes and decisions fail closed |
| `authz_ready` | `pool.authz_ready()` true: reconciled with the ledger within `max_staleness` (60 s default) AND same database fingerprint | every pool request returns `DEPENDENCY_UNAVAILABLE` (fail closed) |
| `rollback_anchor` | the wired reader Anchor (#30): the probe calls `Anchor.Snapshot` with the check timeout, which starts the single-flight WORM refresh when due (≤ one WORM read per `ANCHOR_REFRESH`), so an idle server stays ready while the WORM verifies and turns 503 when it stops (`TestReadyzAnchorIdleServer`: real RustFS Object Lock + writer; idle > MaxAge → 200; WORM broken → 503; WORM back → 200). Previously: when an `AnchorStatus` is wired (interface in `cmd/control/datapool.go`, implementation from the F-anchor workstream): its `Status(ctx)`; without one: dev informational `disabled-dev-only`, staging/prod **always fails** | a non-dev server never reports ready until the anchor is wired (deliberate; OPS-F1) |

`/v1/healthz` stays liveness-only and does not call the anchor (a failing anchor must take an instance out of
rotation, not get it restarted).

Check errors are logged (`readiness check failed`, with the check name) and never returned to the client.
Each check has a 5 s timeout and runs under `context.Background()`, never under the first caller's request context (`TestReadinessIgnoresCallerContext`). Tests: `TestReadyz` (unit, includes "no error detail leaks"),
`TestReadyzReflectsDependencies` (integration: real PostgreSQL + ledger; stale authz state → 503, reconcile → 200,
ledger unreachable → 503, prod without anchor → 503, a wired healthy anchor → 200 in prod, a failing anchor → 503 in dev).

Probe script: `infra/ops/healthcheck.sh <api-url> <ops-url>` — exit 0 ready, 1 live-not-ready, 2 not live.

## Metrics

| Series | Type | Notes |
|---|---|---|
| `bb_http_responses_total{class="1xx".."5xx"}` | counter | every API response, by status class |
| `bb_ready` | gauge | 1 iff all readiness checks pass (evaluated at scrape) |
| `bb_check_ok{check=…}` | gauge | per check; informational checks report 0 |
| `bb_build_info{go_version, vcs_revision}` | gauge | always 1 |

Not yet exported (gaps OPS-G1): reconcile lag (`authz_state.reconciled_seq` vs ledger head), outbox depth and
dead letters (`db.Relay.DeadLetters`), purge backlog, ledger append latency, anchor checkpoint age, KAS
decision rates. The reconciler worker logs `reconciled from_seq to_seq applied conflicts` and
`reconcile failed (authorization fails closed)` as JSON lines — alert on the log until the metrics exist.

The ops listener serves `/readyz` and `/metrics` only (everything else 404); neither is served on the API listener
(`TestMetricsOnlyOnOpsListener`, contract test `GET /v1/readyz → 404`).

## Alert rules (DESIGNED, Prometheus syntax; not deployed anywhere)
```yaml
groups:
- name: blackbox-control
  rules:
  - alert: BlackboxNotReady            # fail-closed state: users get DEPENDENCY_UNAVAILABLE
    expr: bb_ready == 0
    for: 2m
    labels: {severity: page}
  - alert: BlackboxAuthzNotReconciled  # reconciler down/failing, or DB restored/replaced (fingerprint)
    expr: bb_check_ok{check="authz_ready"} == 0
    for: 1m
    labels: {severity: page}
  - alert: BlackboxLedgerUnreachable
    expr: bb_check_ok{check="ledger"} == 0
    for: 1m
    labels: {severity: page}
  - alert: BlackboxDown
    expr: up{job="blackbox-control"} == 0
    for: 1m
    labels: {severity: page}
  - alert: BlackboxServerErrors
    expr: rate(bb_http_responses_total{class="5xx"}[5m]) > 0.1
    for: 10m
    labels: {severity: ticket}
```
Log-based alerts (until metrics exist): any `reconcile failed`; `ledger: hash chain broken`;
`reconcile: database was reconciled against a different ledger`; any `ErrRolledBack` / `rollback anchor`
message; `handler panic`. Each maps to a playbook in `incident-response.md`.
