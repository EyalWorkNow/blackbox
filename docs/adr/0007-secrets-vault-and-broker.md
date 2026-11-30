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

## Addendum 2026-11-29: product integration (`services/secretsbroker`)
Status of this addendum: **proposed** (same SEC approval gate). Details, guarantees and limits: `docs/security/vault.md`. Evidence: `docs/work/evidence/VAULT.md`.

7. **Workload identity replaces AppRole secret-ids.** Per operation the Supervisor-side `IdentitySource` issues an EdDSA JWT (60 s) for one `(tenant, agent, scope)`. The broker exchanges it at `auth/jwt` (`bound_issuer`, `bound_audiences`, `bound_claims.bb_role`, leeway 1 s). The broker holds no static vault token or signing key. The root token is used for provisioning only.
8. **Scope by templated ACL.** (Revised: split into `agent-db` and `agent-kv` policies, item 23.) One `agent-op` policy is templated on entity-alias metadata mapped from signed claims (`tenant`, `agent`, `db` | `kv`). The subject is deterministic per scope, so concurrent logins cannot race on alias metadata. The scope is exactly one DB role `<tenant>.<agent>.<db>` or one KV secret `kv/data/<tenant>/<name>`. PostgreSQL per-tenant reader roles and `allowed_roles = <tenant>.*` are additional layers.
9. **Brokered operations first.** `db.query` uses dynamic credentials (TTL 60 s / max 120 s) to run allow-listed SQL. `http.call` injects a KV bearer into a fixed destination, does not follow redirects, and scrubs the reflected value. No operation returns a credential.
10. **Capability hook.** Every operation calls `Authorizer.Verify(capability, operation, resource)` before any identity or vault contact. The Security Supervisor (`supervisor/core`) implements this interface later. It is not imported now.
11. **Revocation.** Each operation's token is revoked after use, which revokes its leases. `Terminate` = kill flag + revoke-accessor (failed ones kept for retry) + `revoke-prefix` per agent DB role + disable, by id, the entity that `Provision` pre-created for every registry scope (so never-used scopes are covered too). It runs as `lease-admin`, which can only revoke and set `disabled=true`: it cannot re-enable or create entities. A result that finishes after termination is withheld. The DB revocation statements end live sessions before `DROP ROLE`. D1 still holds: never rely on role deletion.
12. **Rotation.** A `rotator` identity runs `database/rotate-root` and KV writes; it cannot read. Tested: old root password fails (28P01); old bearer rejected after rotation.
13. **Licence.** OpenBao MPL-2.0 is kept over Vault BSL 1.1 for bundling/hosting flexibility. This is not a legal conclusion (OSS-04).

14. **Shipped artifacts.** Policies `services/secretsbroker/bao/*.hcl`, PostgreSQL prerequisites `bao/postgres-tenant.sql`, `Provision.Run` and `Rotator` are product code; the integration test uses only them. `New`, `Provision` and `Rotator` require https for OpenBao, and `New` also requires https for upstreams. DB DSNs and connection URLs require `sslmode=verify-full`. A single `AllowInsecureTransport` flag relaxes these rules for dev/test. The broker, `Provision` and `Rotator` HTTP clients never follow redirects (caller-supplied clients are wrapped), and all registry names are validated. `Provision.Run` is idempotent and never trusts pre-existing state: it compares roles field by field, reads DB connections back, checks entities, and fails on unexpected mounts, policies or roles instead of repairing them. The rotator policy lists each registry secret instead of a wildcard. AI review findings and fixes: `vault.md` §6–§8 (rounds 1–3).

Open: F1 the issuer must bind each JWT to a capability it just verified (today a compromised broker can request any registered workload's JWT); O3, O4, O5, O7 from secrets-architecture.md §11 remain open.

## Addendum 2026-11-30: VAULT F1 — capability-bound workload identity
Status: **proposed** (same SEC approval gate). Details: `docs/security/vault.md` §9 and G15; `docs/security/supervisor.md` §6.1. Evidence: `docs/work/evidence/VAULT-F1.md`.

15. **The issuer verifies, the broker does not choose.** (See revision items 18–22 below.) Item 10 is superseded: the broker's `Authorizer` is the Supervisor `Verifier` (`brokerauth.Authorizer`, online consume), and the `IdentitySource` (`brokerauth.Issuer`, outside the broker, holding the JWT key) verifies the same capability again, derives the workload from the capability's resource (which now encodes the vault scope), refuses a broker-named workload that differs, and mints at most one JWT per consumed use (`sup.mint_identity`). JWT claims bind the capability (`jti`/`bb_cap`, `bb_tenant_id`, `bb_op`, `bb_resource`; `exp` ≤ capability expiry).
16. **OpenBao as an independent check.** The `agent-op` JWT role requires `bb_cap` and `bb_op` (glob bound claims) and maps them into token metadata; scope remains the templated ACL from `tenant/agent/db|kv`. A minted JWT replayed to OpenBao reaches only its capability's vault scope (tested with direct logins).
17. **Residuals accepted for now:** JWT replay within its ≤ 60 s life (OpenBao has no `jti` check), query-level binding enforced only by the broker, no revocation of an already-minted vault token by a capability revoke, and an unbound `lease-admin` identity for `Terminate` (DoS only). `JWTIssuer.Token` refuses agent-op identities, so it cannot be wired as an unbound agent-op issuer by mistake.

Open after this addendum: O3, O4, O5 from secrets-architecture.md §11; O7 is addressed for capability counters (PostgreSQL), not for the broker's in-memory kill flag.

### Addendum revision 2026-11-30 (after independent review round 1 of PR #31)
18. **Key separation enforced by OpenBao.** Agent-op roles (`agent-db`, `agent-kv`) live on `auth/jwt-agent`, whose only validation key belongs to the issuer process `cmd/bbidissuer`; operator roles stay on `auth/jwt` with a different key (`Provision` refuses equal keys). `secretsbroker.JWTIssuer` signs operator roles only. Tested: an agent-op JWT signed with the operator (rotator) key is refused by OpenBao; a lease-admin JWT signed with the agent key is refused.
19. **Separate issuer process.** `cmd/bbidissuer` serves the broker over a Unix socket that accepts only the broker's uid; key files must be 0600. The broker holds no JWT key. OS-user separation is a deployment requirement.
20. **Per-use pairing and binding kinds.** `sup.consume` records each use's exact resource and consumer; `sup.mint_identity` needs an unminted use of the same resource consumed by a role bound `secrets-broker`, and a caller bound `identity`.
21. **Shape-only claim checks stated.** OpenBao checks `bb_role`, `bb_op` per role, presence of `db`/`kv`, and `bb_cap` shape; it cannot check capability validity. `bb_device` was removed. JWT TTL is capped at 60 s in code.
22. **lease-admin** remains unbound (rate-limited, logged); its cross-tenant DoS power is documented; capability-bound `Terminate` is a human decision.
23. **Review round 2.** Issuer and broker run as different OS users (equal uid only with a dev-only flag; uid 0 refused); socket directory owned by the issuer, socket `0660` with a shared group; the broker authenticates the server's uid; stale sockets replaced only when ours and dead; `Provision` compares parsed keys; per-role policies `agent-db` / `agent-kv`. Two-uid behaviour tested in a Linux container (`make brokerauth-two-uid-it`).
