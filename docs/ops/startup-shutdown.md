# Service startup and shutdown

## Order (data pool)
| Step | Process | Ready when |
|---|---|---|
| 1 | PostgreSQL (main) and PostgreSQL (ledger; may be the same cluster in dev, separate in production) | `pg_isready` |
| 2 | IdP (Keycloak) | `/realms/<realm>` 200 |
| 3 | `control ledger-init` (first install only) | prints `ledger_id` → configure `BLACKBOX_LEDGER_ID` |
| 4 | `control migrate` (every install/upgrade) | exit 0 |
| 5 | `control reconcile` (long-running worker, owner credentials) | logs `reconciled …` |
| 6 | `control config check`, then `control` (API) | ops-listener `/readyz` 200 |
`control` itself starts without the reconciler, but reports `authz_ready: fail` (503) and every pool request fails
closed until step 5 has reconciled within `max_staleness`.

Exit codes of `control`: 2 = invalid configuration or a dependency (OIDC discovery, database, ledger) unreachable
at start; 1 = listener failure; 0 = graceful stop.

Secrets Broker (VAULT F1, separate track): OpenBao → `bbidissuer` (own OS user; socket ready) → broker (its uid
must equal `BLACKBOX_IDISSUER_BROKER_UID`). Not part of the data-pool order above and not in `make demo-up`.

## Shutdown
1. Remove the instance from the load balancer (readiness), or rely on the orchestrator.
2. `SIGTERM` `control`: stops accepting, drains in-flight requests up to 10 s, exits 0 (`scripts/smoke.sh`
   asserts exit 0 after SIGTERM).
3. `SIGTERM` the reconciler (exits cleanly on context cancellation). Stopping it is safe: decisions close after
   `max_staleness`, they never open.
4. Databases last.

Tested: `make smoke` (real binary: five refusals with exit 2, healthz, 404 shape, SIGTERM → 0) and
`deploy/dev-demo/smoke.sh` (full stack up and down, no containers or volumes left). Process supervision
(systemd units / Kubernetes manifests) is not provided (gap OPS-D1).
