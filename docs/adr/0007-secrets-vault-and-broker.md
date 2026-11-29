# ADR-0007: Secrets vault backend and Secrets Broker

- Status: **proposed. Requires human SEC approval** (OSS-04, OPEN-003). Selection is PROPOSED, not approved.
- Date: 2026-11-29
- Deciders: SEC (approver), ARCH, OPS. Drafted by a Claude agent (VAULT track).
- Related: ADR-0005 (key custody, also OpenBao), master directive §6/§8/§10/§11, `docs/security/secrets-architecture.md`, `docs/oss/secrets-vault-qualification.md`.
- Number note: 0006 is used by `ent/vertical-slice` (PR #9, open), so this takes 0007.

## Context
Agents and humans need API keys, OAuth tokens, DB/SSH credentials, certificates, service accounts and encryption keys. The directive requires separate storage and use, the order brokered action > ephemeral credential > raw secret (raw only under explicit policy), no secrets in model context/logs/terminal/crash reports/metadata, tenant isolation, and confused-deputy prevention. Local OS stores do not isolate against same-user processes.

## Decision (proposed)
1. **Storage backend: OpenBao 2.7.x** (pin v2.7.3, image digest `sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9`) for SaaS and on-prem, behind a backend-agnostic broker interface. Cloud KMS stays the preferred KEK store for SaaS (ADR-0005).
2. **Agents never talk to the vault.** All use goes through the **Secrets Broker** (and the Network broker for credential injection) with capabilities bound to tenant, agent, session, task, action, target, parameter hash, policy version, nonce, expiry and use count.
3. The broker acts with the **agent's own least-privilege vault identity** (AppRole now, JWT/workload identity later), `token_no_default_policy=true`, TTL ≤60 s; OpenBao ACL is an independent second check.
4. Tenancy: namespace per tenant **plus** per-tenant ACL/mounts **plus** broker binding; per-tenant cluster or namespace seal for the high tier.
5. Revocation = broker kill flag + secret-id destroy + accessor/lease revoke, recorded in the revocation ledger (new kinds proposed to DATA). Never role deletion alone (observed: it leaves tokens valid).
6. Local stores (Keychain, DPAPI/CNG, Secret Service/TPM2) hold only broker bootstrap material, hardware-bound where available; the agent runs as a different OS user/sandbox.

## Alternatives considered
- **HashiCorp Vault ≥1.15 (BSL 1.1):** the Additional Use Grant excludes hosted/embedded competitive offerings; ours overlaps. Namespaces/control groups are Enterprise-only. Rejected for bundling; a customer-run, customer-licensed Vault may be an external backend (counsel to confirm).
- **Infisical:** MIT core, but dynamic secrets, rotation, audit logs, approvals, KMS/HSM and its Agent Vault proxy are `ee/` (production needs a licence, distribution forbidden). Not selected; possible external adapter.
- **OS stores only:** no same-user isolation, no tenancy, no central revocation/audit. Rejected as primary.
- **Build our own vault:** rejected (directive §12: no rebuild without justification).

## Consequences
- Positive: a single open (MPL-2.0) backend with namespaces, control groups, dynamic secrets and HA; capability binding stops replay, parameter swap, cross-agent and cross-tenant use (tested); vault-level revocation survives a stale broker.
- Negative: we operate OpenBao (unseal, HA, backups, ≤7-day patching); repeated cross-namespace advisories; the broker becomes a high-value component; capability use counters need shared storage for replicas (O7).
- Reversibility: medium. Broker interface hides the backend; secret material migration needs re-issue/rotation.
- Revisit triggers: a cross-namespace OpenBao advisory touching Transit/AppRole; Infisical relicensing; SEC requirement for HSM-resident agent keys.

## Verification
- `make vault-it` (real OpenBao 2.7.3): brokered sign, replay, parameter swap, policy version, cross-agent, cross-tenant (header, path, traversal, tenant admin), over-scope (15 probes), revocation incl. stale replica, no secrets in logs/responses. 2026-11-29: PASS 11/11.
- Still required before APPROVED: O1–O7 in `secrets-architecture.md` §11, human SEC review, AI review by an independent agent.
