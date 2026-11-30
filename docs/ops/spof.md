# Single points of failure (current code, dev topologies)

Fail-closed means: requests are refused (`DEPENDENCY_UNAVAILABLE`, KAS deny), nothing is released.
"Outage" consequences are availability; none of these SPOFs fails OPEN by design (each claim is tied to a test
where one exists).

| # | Component | Why it is a SPOF today | When it fails | Operational consequence | Mitigation (status) |
|---|---|---|---|---|---|
| S1 | Main PostgreSQL (`bb_pool`) | single instance in every stack; no replica / HA operator | all API requests fail; readyz 503 | full outage of Data Pool / rooms / decisions | HA operator + PITR (DESIGNED, docs/oss/postgresql-qualification.md); logical backups (TESTED) |
| S2 | Revocation ledger DB (`bb_ledger`) | single instance, separate DB; every tracked change and every decision consults it online | ledger unreachable → decisions deny, tracked changes fail (`TestRevocationAuthority` "authority unreachable → deny") | outage of key release and of all revocations/grants; no exposure | separate HA cluster (INFRA, not built) |
| S3 | Reconciler worker (`control reconcile`) | one process; no leader election (two would be safe but are not tested) | after `max_staleness` (60 s) every pool request fails closed | full Data Pool outage 60 s after it stops | run under a supervisor with restart; alert `BlackboxAuthzNotReconciled` |
| S4 | IdP (Keycloak) | single dev instance (`start-dev`, embedded DB) | no new tokens; existing tokens valid until expiry; JWKS refresh fails | logins stop within token lifetime | production Keycloak cluster (identity qualification doc) — not built |
| S5 | `bbkasdecide` (capability authority) | key generated per process; JWKS shows one instance's key → cannot run two instances behind one issuer | no capabilities → KAS denies every rewrap | no decryption for anyone (enterprise slice) | shared or multi-key JWKS (gap; key-rotation.md) |
| S6 | KAS gateway + OpenTDF platform | single instance each; KAS keyring on one host | no key release | no decryption | upstream HA not evaluated |
| S7 | Object store (RustFS single node) | single node, local disk | uploads/downloads fail; purge cannot complete | data unavailable; purges stall (resume later, idempotent) | erasure-coded cluster / cloud S3 (DESIGNED, ADR-0002) |
| S8 | Rollback anchor (WORM + KMS) | when wired: one bucket + one KMS key | decisions close after `MaxAge` (60 s) without a fresh checkpoint | full decision outage | multi-region WORM (DESIGNED); not wired today |
| S9 | Scope key / ledger keys | one key each, no key ids | loss = no tenant-scoped query possible / ledger unverifiable | total outage; ledger key loss is unrecoverable without re-founding | key escrow procedure (gap OPS-K1/K2) |
| S10 | Single operator / human approver | release environment approvals, anchor bootstrap, restores all assume a named human; none defined | blocked releases / recoveries | procedural | define owners (human action) |
| S12 | `bbidissuer` (Secrets Broker identity issuer) | single process, only holder of the agent JWT key; broker reaches it over one Unix socket | no new agent-op credentials | agents cannot obtain secrets (existing leases run out) | no HA design yet (VAULT track) |
| S11 | GitHub Actions (CI, release, attestations) | only build and signing path | no releases, no provenance | release delay only | none needed short-term |

Notes: S2/S3/S8 are fail-closed by design; that converts a security failure into an availability failure.
Capacity numbers (connections, memory) exist only for dev (`mem_limit` in the compose files); there is no load
test (gap OPS-G4).
