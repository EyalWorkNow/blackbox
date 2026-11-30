# multi-tenant-hosted (BLACKBOX-operated SaaS)

**Status: BLOCKED.** Not supported; nothing here has been run.
Blockers:
- OPS-F1 (anchor not wired) — joint DB+ledger rollback undetected; reconciler refuses outside dev.
- No HA for the main DB, the ledger (spof.md S1/S2) or the capability authority (S5).
- Tenant isolation is enforced by RLS + scope tokens (INTEGRATION_TESTED in the DATA tracks) but has no
  independent penetration test or HUMAN_REVIEWED status.
- No tenant offboarding/export CLI (OPS-O1/O2); no per-tenant crypto-erasure (deletion-lifecycle.md §6).
- No on-call, incident owners or status page (incident-response.md).
- Scope-key and ledger-key rotation gaps (OPS-K1/K2) are unacceptable for a shared deployment.

## Intended topology
Per region: N stateless `control` API instances, 1 reconciler (leader-elected), PostgreSQL HA cluster for the
main DB, a separately administered ledger cluster, versioned object storage, rollback anchor in a separate cloud
account (rollback-anchor.md §3), shared IdP with per-tenant realms or organizations, Prometheus + alerting
(health-monitoring.md).

## Hardware / network
Not sized (no load test, OPS-G4).

## Config template
Same variables as `deploy/single-tenant/single-tenant.env.example`; `BLACKBOX_ENV=prod`.

## Install / upgrade / troubleshooting
Not defined beyond docs/ops (blocked).

## Acceptance criteria
All of single-tenant's, plus: HA failover tests for DB and ledger with no fail-open; cross-tenant isolation
penetration test; tenant export + offboarding CLI with dual approval; key rotation without downtime (multi-key
scope key, versioned ledger keys); capacity test with published limits; on-call and incident ownership; human
security approval.
