# Trust boundaries (2026-11-29: implemented + planned)

| # | Boundary | Who is on the untrusted side | What crosses it | Protection today | Planned |
|---|---|---|---|---|---|
| TB1 | Runtime role ↔ database | application code, SQL injection inside a scoped transaction | SQL | RLS, HMAC transaction-bound scope, column grants, receipts, triggers | — |
| TB2 | Main DB ↔ revocation ledger | an operator restoring or editing the main DB | ledger entries, receipts, target-state answers | separate DB, HMAC with an owner-only key, hash chain, nonce-bound answers | WORM + KMS checkpoint (G5) |
| TB3 | Client ↔ BLACKBOX gateway ↔ KAS | network, clients, anyone who can reach KAS | OIDC tokens, rewrap requests, wrapped keys | gateway-only KAS trust (dev, HTTP) | TLS, PKCE, HA, HSM keys |
| TB4 | Web content ↔ desktop native commands | anything rendered in the WebView | IPC calls | capability + isolation allowlists, argument validation | real helper with a launch check |
| TB5 | Mobile ↔ relay ↔ desktop | the relay/cloud (assumed compromised) | commands, terminal, files, screenshots | none (not built) | E2EE (research) |
| TB6 | Agent process ↔ Security Supervisor and brokers | the agent, and any prompt-injected content it obeys | broker requests | none (not built) | OS sandbox + brokers (research) |
| TB7 | BLACKBOX ↔ external model providers (Claude, Codex, …) | the provider | prompts and context the agent sends | none: **content sent to a provider is visible to that provider** | minimise; never send raw secrets (VAULT) |
| TB8 | Build/CI ↔ shipped binaries | dependency and CI supply chain | source, dependencies, artefacts | pinning, vuln scans, gitleaks, branch protection | signing, provenance, TUF updates |
| TB9 | Tenant admin ↔ BLACKBOX operator | the operator (SaaS) | tenant data | encryption via TDF; the operator still runs KAS (trust) | customer-held keys (self-host) |
