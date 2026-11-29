# Master architecture: target vs. implemented (2026-11-29)

Governing document: `docs/plan/MASTER_DIRECTIVE.md`. This file maps the target architecture (§4) onto what **actually exists**, branch by branch. Statuses follow §16. Nothing here is HUMAN_REVIEWED, SECURITY_APPROVED or PRODUCTION_READY.

## 1. Components
| Target component (§4) | Implemented today | Where | Status |
|---|---|---|---|
| Cloud control plane: tenants, memberships, devices, assets, grants, rooms | PostgreSQL schema with FORCE RLS + RESTRICTIVE guards, HMAC transaction-bound tenant scope, no DELETE for the runtime role | `services/control/internal/db` (#5, #7) | INTEGRATION_TESTED · AI_REVIEWED |
| Transactions, outbox | CAS policy edits via SECURITY DEFINER; append-only outbox; relay with lease, retry cap, dead letters (at-least-once, no exactly-once) | #5 | INTEGRATION_TESTED · AI_REVIEWED |
| Revocation, deletion, recovery | Ledger receipts (`bb.apply_entry`); separate hash-chained HMAC ledger; fail-closed reconciliation; **online revocation authority at every key release**; purge with S3 version deletion; multi-tenant purge scheduler | #7 | INTEGRATION_TESTED · AI_REVIEWED (r1; freshness and scheduler not yet AI-reviewed) |
| Identity (OIDC) | Keycloak dev realm; verified-membership tenant derivation in the pool API | #8 (POOL), #9 (TDF) | INTEGRATION_TESTED (dev) |
| Protected files / KAS | OpenTDF 0.x (Go SDK 0.36.0, platform service 0.31.0), `.blackbox` TDF3 profile validator, gateway-only KAS trust, revocation denies rewrap | #9 | INTEGRATION_TESTED (dev: HTTP, password grant, JSON grants; TLS, PKCE and DB wiring in progress) |
| Data Pool / investor rooms | 26 `/v1` endpoints: catalog, rooms with draft→published, invitations (SHA-256 token, identity-bound, single-use), private Q&A | #8 | INTEGRATION_TESTED · AI_REVIEWED (pre-DATA-04; rebase in progress) |
| Desktop viewer (Windows-first) | Tauri 2 shell, 3 allowlisted commands, isolation frame, strict argument checks, `.blackbox` association, session wipe; Windows and Linux CI | #6 | INTEGRATION_TESTED (CI); **decryption stubbed** |
| Desktop Security Supervisor (Rust) | — | — | NOT_STARTED (AGENT research in progress) |
| Agent runtime + brokers | — | — | NOT_STARTED (research: `agent/isolation-research`) |
| E2EE mobile↔desktop | — | — | NOT_STARTED (research: `e2ee/protocol`) |
| Secrets vault | — | — | NOT_STARTED (research: `vault/architecture`; OpenBao conditional GO in OSS docs) |
| Mobile apps (iOS/Android) | — | — | NOT_STARTED |
| Approval broker (capabilities, §8) | — | — | NOT_STARTED |
| Audit log with external anchors, kill switch | Outbox events with no secrets (contract-validated schema) | `packages/contracts`, #5 | IMPLEMENTED (events only; no tamper-evident audit store, no kill switch) |
| Supply chain | Pinned toolchains, govulncheck, staticcheck, gitleaks (full history), cargo audit (desktop), dependabot, CODEOWNERS, branch protection with required checks | `.github/` | IMPLEMENTED (no SBOM, signing, provenance or update channel) |

## 2. Gap analysis (ordered by release-gate impact, §20)
| # | Gap | Gate it blocks | Track | Next concrete step |
|---|---|---|---|---|
| G1 | No E2EE channel; nothing proves a compromised relay cannot decrypt | §20 relay | E2EE | protocol selection + prototype (research running) → SEC approval |
| G2 | No device identity beyond a DB row; no hardware-backed keys | §20 unauthorised device | E2EE, DESKTOP, MOBILE | key-attestation design per OS; DEVICE-01 |
| G3 | No agent isolation, no brokers | §20 agent bypass, secrets | SANDBOX, AGENT, VAULT | per-OS mechanism choice + macOS/Linux prototype (research running) |
| G4 | No capability-bound approvals | §20 approval reuse | POLICY | design after AGENT research; reuse the ledger-receipt pattern (HMAC, seq, nonce) |
| G5 | Joint rollback of main DB + ledger undetected | §20 revocation vs restore | DATA, INFRA | WORM + KMS checkpoint (designed in `revocation-recovery.md` §5); infra decision |
| G6 | KAS path still has dev shortcuts (HTTP, password grant, JSON grants) | §20 key release | TDF | in progress (TLS, PKCE, `bb.access_allowed` wiring) |
| G7 | No signed releases or secure update channel | §20 forged updates | SUPPLY, DESKTOP | TUF/Sigstore evaluation; code signing needs certificates (cost, human) |
| G8 | macOS desktop not in CI; no install/update/uninstall/crash tests | §20 every OS | DESKTOP | add macOS runner + lifecycle tests |
| G9 | No tamper-evident audit store, no kill switch | directive §11 | AUDIT | reuse the ledger's chain + HMAC design for audit; kill-switch spec |
| G10 | Zero human review; one human account (OPEN-002/003) | §20 human review | SEC | owner must appoint a reviewer |
| G11 | Mobile apps absent | product vision | MOBILE | starts after E2EE protocol selection |
| G12 | OpenTDF patent position (OPEN-008) | commercial release | legal | counsel |
