# single-tenant (customer-managed)

**Status: DOCUMENTED-ONLY — BLOCKED for production.** Not supported. Nothing in this directory has been run.
Blockers:
- OPS-F1: the rollback anchor (ADR-0010) is not wired into `control`; `control reconcile` refuses to run
  outside `BLACKBOX_ENV=dev`, and ops-listener `/readyz` is 503 outside dev by design. A joint DB+ledger restore would
  not be detected.
- No process supervision artifacts (systemd units / container images for `control`) — OPS-D1.
- No HUMAN_REVIEWED / RELEASE_APPROVED.

## Intended topology
One customer, one tenant. Hosts (VMs or one Kubernetes namespace):
| Component | Instances | Notes |
|---|---|---|
| `control` API | 2 (stateless) behind TLS-terminating proxy (`BLACKBOX_TRUSTED_PROXY_CIDRS`) | `BLACKBOX_ENV=prod` |
| `control reconcile` | 1 (+ supervisor restart) | spof.md S3 |
| PostgreSQL 18 main | primary + synchronous replica, TLS `verify-full` | PITR (WAL archive) |
| PostgreSQL 18 ledger | separate cluster or at least separate instance + credentials | separate backups |
| Object store | S3-compatible with versioning (+ Object Lock for the anchor bucket) | |
| IdP | customer OIDC (Keycloak or other) with MFA (`amr` otp/hwk) | https issuer |
| Anchor | WORM bucket + KMS key (docs/ops/rollback-anchor.md) | not wired: blocker |

## Hardware / network (estimates, not load-tested — OPS-G4)
API: 2 vCPU / 2 GB each. Reconciler: 1 vCPU / 512 MB. PostgreSQL: 4 vCPU / 16 GB / SSD each. Network: only the
proxy is reachable by users; API → DB 5432 (TLS), API → IdP 443, ops port reachable from monitoring only.

## Config template
`single-tenant.env.example`. Validate with `control config check` (refuses non-`verify-full` DSNs, http issuer,
group/world-readable key files, the anchor opt-out).

## Install / upgrade / troubleshooting
Follow docs/ops/install.md order (startup-shutdown.md), upgrades-migrations-rollback.md, backup-restore.md,
health-monitoring.md. Troubleshooting table: deploy/dev-demo/README.md applies to the same symptoms.

## Acceptance criteria (to be met before this package can be called supported)
1. Anchor wired into `control` + reconciler; joint-restore test passes against real WORM/KMS.
2. `control config check` passes with `BLACKBOX_ENV=prod`; ops-listener `/readyz` 200 with every check ok.
3. Restore drill (backup-restore.md) passes against the production-like topology, incl. PITR.
4. Failover of the main DB primary with no fail-open (decisions closed or correct throughout).
5. Key rotation procedures OPS-K1 executed in staging.
6. Human security review and release approval.
