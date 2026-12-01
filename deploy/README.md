# Deployment packages

| Package | Status | Supported? |
|---|---|---|
| [dev-demo](dev-demo/) | IMPLEMENTED + INTEGRATION_TESTED (A0–A7 green on the 10th attempt on a heavily loaded host; local Docker, loopback only) | demo/evaluation only, never production |
| [single-tenant](single-tenant/) (customer-managed) | DOCUMENTED-ONLY; BLOCKED for production by OPS-F1 (rollback anchor not wired; `control reconcile` refuses outside dev) | no |
| [enterprise-onprem](enterprise-onprem/) | BLOCKED: OPS-F1 + OPEN-008 (OpenTDF commercial distribution not cleared) + KAS/capability HA (spof.md S5/S6) | no |
| [pilot](pilot/) | IMPLEMENTED + INTEGRATION_TESTED locally against stand-ins (production mode, rollback anchor on); NOT yet run on the real Supabase/B2/VM | synthetic-data pilot only, not production-certified |
| [multi-tenant-hosted](multi-tenant-hosted/) | BLOCKED: OPS-F1 + no HA ledger/DB + no tenant export/offboarding CLI + no human security approval | no |

"Supported" requires HUMAN_REVIEWED and RELEASE_APPROVED, which no package has.
