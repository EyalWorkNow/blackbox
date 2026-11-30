# Operations runbooks (workstream E)

Status vocabulary: `docs/plan/MASTER_DIRECTIVE.md`. "Tested" below means exercised by a command in
`docs/work/evidence/OPS.md` against the local stack; nothing here has run against a production or
cloud environment. No item is HUMAN_REVIEWED or RELEASE_APPROVED.

| Runbook | Scope | Script / command | Status |
|---|---|---|---|
| [install.md](install.md) | Fresh installation, prerequisites, clean-environment test | `deploy/dev-demo/smoke.sh`, `infra/ops/clean-env-test.sh` | INTEGRATION_TESTED (clean env + dev-demo A0–A7) |
| [configuration.md](configuration.md) | Every setting, `control config check`, unsafe-prod refusals | `control config check` | UNIT_TESTED |
| [startup-shutdown.md](startup-shutdown.md) | Order of processes, graceful stop | `scripts/smoke.sh`, `deploy/dev-demo/smoke.sh` | INTEGRATION_TESTED (dev) |
| [health-monitoring.md](health-monitoring.md) | `/v1/healthz`, ops-listener `/readyz`, `/metrics`, alert rules | `infra/ops/healthcheck.sh` | INTEGRATION_TESTED (endpoints); alert rules DESIGNED |
| [backup-restore.md](backup-restore.md) | pg_dump/pg_restore of main DB + ledger, object versions, restore drill | `infra/ops/backup.sh`, `restore.sh`, `restore-drill.sh` | INTEGRATION_TESTED |
| [key-rotation.md](key-rotation.md) | Scope, ledger, capability, KAS, signing keys: supported vs gap | — | PARTIALLY_IMPLEMENTED (gaps listed) |
| [certificate-rotation.md](certificate-rotation.md) | Dev mTLS CA/leaf rotation, expiry check | `infra/ops/cert-expiry.sh` | UNIT_TESTED (expiry check); rotation documented only |
| [upgrades-migrations-rollback.md](upgrades-migrations-rollback.md) | Migration ordering/checksums/owner refusal, upgrades, failed upgrades, app vs data rollback and the anchor | `control migrate` | INTEGRATION_TESTED (guards); procedures documented |
| [incident-response.md](incident-response.md) | Key compromise, gateway compromise, rollback detected, audit chain broken | — | DOCUMENTED (not drilled) |
| [offboarding-decommission.md](offboarding-decommission.md) | Tenant offboarding (`Lifecycle.Offboard`), secure decommissioning | — | Offboard INTEGRATION_TESTED (DATA-04); decommission documented only |
| [spof.md](spof.md) | Single points of failure and their operational consequences | — | DOCUMENTED |
| [supply-chain.md](supply-chain.md) | Pinning, SBOM, licenses, vulnerability scans, provenance, reproducible builds, required human settings | `infra/ops/workflow-audit.rb`, `license-check.py`, `repro-build.sh` | IMPLEMENTED (CI job runs on the PR) |
| [github-owner-setup.md](github-owner-setup.md) | Branch protection, required checks, CODEOWNERS, tag ruleset, release environment, signing secrets, secret scanning (owner steps, not applied by agents) | `gh api` commands | DOCUMENTED |
| [rollback-anchor.md](rollback-anchor.md) | WORM + KMS checkpoints (ROLLBACK track) | — | DESIGNED (existing) |
| [code-signing.md](code-signing.md) | Desktop release signing (DESKTOP track) | — | existing |

Deployment packages: `deploy/` (dev-demo, single-tenant, enterprise-onprem, multi-tenant-hosted).
Only `deploy/dev-demo` is tested; the others are DOCUMENTED-ONLY or BLOCKED and are not supported.
