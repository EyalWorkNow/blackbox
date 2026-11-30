# Trust boundaries (2026-11-29: implemented + planned; TB3, TB4, TB6 updated 2026-11-30 against main 42c0448)

| # | Boundary | Who is on the untrusted side | What crosses it | Protection today | Planned |
|---|---|---|---|---|---|
| TB1 | Runtime role ↔ database | application code, SQL injection inside a scoped transaction | SQL | RLS, HMAC transaction-bound scope, column grants, receipts, triggers | — |
| TB2 | Main DB ↔ revocation ledger | an operator restoring or editing the main DB | ledger entries, receipts, target-state answers | separate DB, HMAC with an owner-only key, hash chain, nonce-bound answers | WORM + KMS checkpoint (G5) |
| TB3 | Client ↔ BLACKBOX gateway ↔ KAS | network, clients, the gateway itself, anyone who can reach KAS | OIDC tokens, capabilities, rewrap requests, wrapped keys | TLS on every hop (dev CA), PKCE, DPoP; KAS trusts only the control-plane capability authority, which verifies the end-user proof (ADR-0011) | HA, HSM/KMS keys, shared replay store |
| TB4 | Web content ↔ desktop native commands | anything rendered in the WebView | IPC calls | capability + isolation allowlists (4 commands), argument validation; real `bbhelper` sidecar; viewer accepts only `application/pdf` starting with `%PDF-` | real-WebView ACL tests (RR-9) |
| TB5 | Mobile ↔ relay ↔ desktop | the relay/cloud (assumed compromised) | commands, terminal, files, screenshots | none (not built) | E2EE (research) |
| TB6 | Agent process ↔ Security Supervisor and brokers | the agent, and any prompt-injected content it obeys | broker requests | Protected Workspace launcher + network broker (`services/sandbox`), Secrets Broker (`services/secretsbroker`), supervisor capabilities (`internal/supervisor`) — each tested, **not yet wired together** | supervisor as the broker `Authorizer`; Windows backend |
| TB7 | BLACKBOX ↔ external model providers (Claude, Codex, …) | the provider | prompts and context the agent sends | none: **content sent to a provider is visible to that provider** | minimise; never send raw secrets (VAULT) |
| TB8 | Build/CI ↔ shipped binaries | dependency and CI supply chain | source, dependencies, artefacts | pinning, vuln scans, gitleaks, branch protection | signing, provenance, TUF updates |
| TB9 | Tenant admin ↔ BLACKBOX operator | the operator (SaaS) | tenant data | encryption via TDF; the operator still runs KAS (trust) | customer-held keys (self-host) |
