# Release gates and readiness matrix

A gate is not a date. A failed gate blocks dependent work and release. No production-ready claim until G0–G4 pass.

| Gate | Requires | Packages | State |
|---|---|---|---|
| G0 | Repo inventory, scope, threat model, upstream qualification approved | FOUND, THREAT, OSS | IN_PROGRESS (FOUND) |
| G1 | Crypto, identity, tenancy, policy integration verified | DATA, IAM, DEVICE, CRYPTO, POLICY | NOT_STARTED |
| G2 | Managed viewer, Data Pool, guest room, admin end-to-end | STORAGE, INGEST, DESKTOP, VIEW, WATER, POOL, ROOM, API, ADMIN, AUDIT | NOT_STARTED |
| G3 | Security, reliability, deployment, recovery, upgrade evidence; numeric targets approved (OPEN-006) | INFRA, SUPPLY, QA, OPS | NOT_STARTED |
| G4 | Independent external assessment + human CTO/SEC/QA/OPS authorisation | RELEASE | NOT_STARTED |

## Readiness by product

| Capability | Enterprise | Data Pool | Evidence |
|---|---|---|---|
| Supported desktop platform | none yet (Windows target, unverified) | n/a | — |
| Browser guest tier | n/a | not built | — |
| Deployment profile SaaS | not built | not built | — |
| Deployment profile on-prem | not built | not built | — |
