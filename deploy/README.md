# Deployment packages

| Package | Status | Supported? |
|---|---|---|
| [dev-demo](dev-demo/) | IMPLEMENTED; acceptance run (smoke.sh) not yet green on the shared host — Keycloak start latency (docs/work/evidence/OPS.md §dev-demo) | demo/evaluation only, never production |
| [single-tenant](single-tenant/) (customer-managed) | DOCUMENTED-ONLY; BLOCKED for production by OPS-F1 (rollback anchor not wired; `control reconcile` refuses outside dev) | no |
| [enterprise-onprem](enterprise-onprem/) | BLOCKED: OPS-F1 + OPEN-008 (OpenTDF commercial distribution not cleared) + KAS/capability HA (spof.md S5/S6) | no |
| [multi-tenant-hosted](multi-tenant-hosted/) | BLOCKED: OPS-F1 + no HA ledger/DB + no tenant export/offboarding CLI + no human security approval | no |

"Supported" requires HUMAN_REVIEWED and RELEASE_APPROVED, which no package has.
