# Secrets vault qualification (VAULT track, OSS-03 subset)

- Status: **RESEARCHED** (desk) for every candidate. OpenBao additionally has one **real-container prototype run** (§7). Nothing here is SECURITY_APPROVED; the selection is **PROPOSED** and needs human SEC approval (ADR-0007, OPEN-003).
- Check date: **2026-11-29**. Sources: GitHub API (`gh api`: releases, LICENSE at tag, Advisory DB, repo trees), upstream CHANGELOG at tag, vendor docs pages as cited.
- Provenance: §1–§3 (OpenBao, Vault) and §7 were checked by the VAULT agent itself. §4 (Infisical), §5 (local stores) and the client rows for vaultrs / Infisical SDKs / tss-esapi / go-tpm come from **a research sub-agent's report** (same session, primary sources quoted, not re-verified line by line). Claims marked *(unverified)* were not confirmed at a primary source.
- Builds on `identity-and-keys-qualification.md` Part B (OpenBao conditional GO for key custody, ADR-0005). This document widens the scope from KEK custody to **all secret types used by humans and agents** (master directive §6).

## 0. Verdict (proposed)
| Role | Proposed | Why |
|---|---|---|
| Managed/enterprise vault (SaaS + on-prem) | **OpenBao 2.7.x** (pin v2.7.3, image digest below) | MPL-2.0, namespaces + namespace sealing + control groups in the open edition, Transit/PKI/SSH/DB dynamic secrets, Raft/PostgreSQL HA, Vault-API compatible clients in Go and Rust |
| Agent-facing access | **Our Secrets Broker** in front of OpenBao (`docs/security/secrets-architecture.md`) | no vault product enforces our capability binding (agent+session+task+action+target+policy version) |
| Desktop local storage of the broker's own bootstrap material | OS store **plus** hardware key where present: macOS data-protection keychain (signed, team-scoped access group) + Secure Enclave; Windows CNG Platform Crypto Provider (TPM) with DPAPI only for wrapping; Linux TPM2 via tpm2-tss ESAPI, Secret Service only as a convenience | none of them isolates against a process running as the same user (§5); the agent therefore runs as a **different OS user/sandbox** than the Supervisor (SANDBOX track) |
| Rejected | HashiCorp Vault ≥1.15 for bundling (BSL); Infisical as core (open-core: the parts we need are `ee/`) | §3, §4 |

## 1. Comparison matrix
| Criterion | OpenBao v2.7.3 | Infisical v0.167.17 (open edition) | HashiCorp Vault v2.2.2 (Community) |
|---|---|---|---|
| Licence at version | **MPL-2.0** (`LICENSE` at tag; GitHub SPDX MPL-2.0) | **MIT** outside `ee/`; `ee/` under the Infisical Enterprise licence: production use only "with a valid Infisical Enterprise License", copying/distribution forbidden *(sub-agent quote of `backend/src/ee/LICENSE.md`)* | **BSL 1.1** (licensor IBM; Licensed Work "Vault Version 1.15.0 or later"; change licence MPL 2.0 after 4 years). Additional Use Grant excludes "offering the Licensed Work to third parties on a hosted or embedded basis in order to compete with IBM Corp's paid version(s)"; "Embedded" includes packaging where Vault "must be accessed or downloaded for the competitive offering to operate" (`LICENSE` on `main`, read 2026-11-29) |
| Commercial / self-host fit | Bundle and redistribute unmodified; modified MPL files must be published | Free core self-hostable; dynamic secrets, rotation, audit logs, SSO/SCIM, gateway, KMIP, external KMS/HSM, PIT recovery are **licence-gated** (`default-features.ts`) | Internal use OK. **A product that secures agents' secrets significantly overlaps Vault Enterprise/HCP Vault Secrets ⇒ bundling or requiring it is a competitive "embedded" offering ⇒ not usable without a commercial licence** (counsel to confirm, SEC-Q). Customer-operated Vault can be an *external* backend through the same API |
| Latest / cadence | v2.7.3 2026-11-19 (+ v2.6.6 maintenance line); minor every 2–3 months | v0.167.17 2026-11-27; very frequent releases | v2.2.2 2026-11-12 (versioning jumped from 1.x to 2.x) |
| Advisories (GitHub Advisory DB) | 30 records 2025-06 → 2026-09 incl. 4 critical (CVE-2025-54997 operator RCE, CVE-2026-33757/33758 OIDC, CVE-2026-63132 recovery-mode token timing) and **repeated cross-namespace bugs** (CVE-2026-45808, -55774, -40264, -55775). v2.7.3 fixes GHSA-fgmw-h9wp-wc7g, GHSA-h8fh-pmch-cjww (CHANGELOG) | 0 repo advisories, 0 Advisory-DB records *(sub-agent)* — absence of records is not evidence of absence | 4 records in the last 12 months (3 high, 1 medium) |
| Third-party audit | none found published for OpenBao itself *(unverified; ask upstream)* | pentest reports only on request (SECURITY.md) | none public for CE |
| Multi-tenancy | **Namespaces** (since 2.3.1), **per-namespace seal** (2.6.0) — in the open edition | org → project → environment; sub-organisations paid | **Namespaces are Enterprise-only** |
| Machine identity | AppRole, JWT/OIDC (incl. CEL roles), Kubernetes, cert (mTLS), cloud auth plugins, userpass/LDAP | universal auth, token, k8s, AWS/GCP/Azure/OCI/Alicloud, OIDC, JWT, LDAP, SPIFFE, TLS cert *(sub-agent)* | same family as OpenBao |
| Dynamic / ephemeral creds | Database (PostgreSQL etc.), SSH CA, PKI, Transit (brokered crypto, no key release), cloud plugins; leases with TTL | **ee-only** (≈30 providers) | yes in CE |
| Rotation / versioning | KV-v2 versions, Transit key versions + `min_decryption_version` + rewrap, DB static-role rotation, root credential rotation | versioning free; rotation **ee-only** | yes |
| Revocation | token revoke / revoke-accessor, lease revoke(-prefix), secret-id destroy; **verified in §7** | revoke machine-identity tokens *(unverified detail)* | yes |
| Approval / break-glass primitives | **Control groups** (2.7.0, open edition), response wrapping | access requests / approvals **ee-only** | control groups Enterprise-only |
| Audit | audit devices (file/socket/syslog), HMAC of sensitive values; `unsafe_allow_api_audit_creation=false` default (**verified** §7) | audit logs + streaming **ee-only** (retention 0 on free) | audit devices in CE |
| HA | Raft integrated storage, PostgreSQL backend with horizontal read scaling (2.7.0), read-enabled standbys | stateless app + PostgreSQL + **required persistent Redis** | Raft HA in CE; performance/DR replication Enterprise |
| Go client | `github.com/openbao/openbao/api/v2` (tags up to api/v2.7.1) | `github.com/infisical/go-sdk` v0.9.1, MIT *(sub-agent)* | `github.com/hashicorp/vault/api` (MPL-2.0 module, *unverified per tag*) |
| Rust client | `vaultrs` 0.8.0, MIT, community; OpenBao-specific endpoints *(unverified)* | crate `infisical` 0.0.4, MIT (pre-1.0) | `vaultrs` |
| Container | `openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9` (multi-arch index, pulled 2026-11-29) | `infisical/infisical` | n/a |

## 2. OpenBao: fit to our threat model
- **Strong:** Transit sign/encrypt/HMAC lets an agent *use* a key that is non-exportable by default (`exportable=false`, export returns "private key material is not exportable" — observed). Dynamic DB/SSH/PKI credentials give the "ephemeral, scoped credential" tier. Control groups give a native second-party approval for raw-secret release (tier 3) as a *second* layer behind our Approval broker.
- **Weak:** cross-namespace isolation has had repeated advisories ⇒ namespaces are **never the only** tenant boundary (same rule as ADR-0005): per-tenant namespace **plus** per-tenant mount/key names **plus** broker-side tenant binding **plus** (high tier) per-tenant OpenBao cluster or namespace seal.
- **Operational:** we carry unseal (HSM/KMS auto-unseal), HA, backups, patching. Patch SLA ≤7 days for critical/high (same as Keycloak).
- MPL-2.0 obligation: if we patch OpenBao files we publish those files.

## 3. HashiCorp Vault: usable or not?
- **For our product: no** (bundling, requiring, or offering it hosted). The BSL grant forbids hosted/embedded use in a paid product that significantly overlaps IBM's paid Vault; a secrets platform for AI agents overlaps by design. Vault 1.14.x (last MPL) is unmaintained upstream — not acceptable either.
- **Allowed integration:** a customer that already runs and licenses Vault may point our broker at it (Vault-API compatible). The customer, not us, operates it. Counsel to confirm this reading (SEC-Q-VAULT-1).
- Also: namespaces, control groups and replication are Enterprise-only in Vault, so Vault CE would be *weaker* than OpenBao for our tenancy model even if licensing allowed it.

## 4. Infisical (open edition)
*(Sub-agent report, primary sources cited there.)*
- Open-core: MIT core gives KV secrets, versioning, machine identities, "secrets brokering" flag. Everything else we would rely on — dynamic secrets, rotation, audit logs (retention 0 on free), approvals, external KMS/HSM, KMIP, gateway, SSO/SCIM, PIT recovery — is `ee/` and licence-gated for production; distribution of `ee/` is forbidden.
- **Infisical "Agent Vault"** (2026-09/10 migrations, all `ee/`) is a proxy that attaches real credentials on the way out so the agent only holds a session token. It is the same pattern as our brokered-action tier and a direct competitor — useful as design confirmation, unusable as a dependency.
- Requires PostgreSQL + a *persistent* Redis; adds a second datastore to the on-prem bundle.
- Verdict: **not selected** as core. Possible future *external* backend adapter for customers already on it.

## 5. Local stores (desktop)
**None of these isolates a secret from another process running as the same OS user.** The only partial exceptions are listed per row. The design therefore never relies on them for agent isolation: the agent must run under a different user / sandbox from the Supervisor and brokers (master directive §7, SANDBOX track).

| Store | What it gives | Same-user isolation | Notes / sources *(sub-agent)* |
|---|---|---|---|
| macOS **data protection keychain** | items in keychain access groups derived from code-signing entitlements (provisioning-profile authorised); optional `SecAccessControl` (userPresence, biometryCurrentSet); `…ThisDeviceOnly` no migration | **Partial**: an unsigned or other-team process cannot claim the access group; a process signed by the same team can. Only in a user login context; daemons must use the file keychain | Apple TN3137; "Sharing access to keychain items among a collection of apps" |
| macOS **file-based keychain** | ACL / trusted-application list (SecAccess) | **No** in practice: ACL + prompt model; on the road to deprecation | TN3137 |
| macOS **Secure Enclave** | P-256 keys generated inside, non-exportable | Stops extraction, **not use**: any process passing the access check can sign; per-use userPresence makes each use require a human | Apple "Protecting keys with the Secure Enclave" |
| Windows **DPAPI** (`CryptProtectData`) | user-bound (or machine-bound with `CRYPTPROTECT_LOCAL_MACHINE`: "any user on the computer" can decrypt) | **No**: binding is the logon credential; any same-user process can `CryptUnprotectData`. Optional entropy is not a secret against same-user code that can read it | learn.microsoft.com `nf-dpapi-cryptprotectdata` |
| Windows **DPAPI-NG** | protect to principals (SID, SDDL, LOCAL=user/machine, certificate) | **No** for `LOCAL=user` | learn.microsoft.com `cng-dpapi`, `protection-descriptors` |
| Windows **CNG Platform Crypto Provider** (TPM) / Pluton KSP | non-exportable TPM keys | Stops extraction, **not same-user use** of the key handle | learn.microsoft.com `cng-key-storage-providers` |
| Linux **Secret Service** (gnome-keyring, KWallet) | session keyring over D-Bus | **No**: the spec "does not mandate any form of access control"; once unlocked, session clients share it (per-implementation detail *unverified*) | freedesktop Secret Service spec ch.10 (Draft) |
| Linux **kernel keyrings** | user/session/process keyrings | **No** across same-UID session processes (possessor via session keyring) | `keyrings(7)` |
| Linux **TPM2** via tpm2-tss | non-exportable keys, PCR/policy-bound auth | Stops extraction; isolation only if auth values/policies are out of the agent's reach | tpm2-tss **4.2.3** (2026-11-27, BSD-2-Clause); **12 advisories on 2026-10-26** (3 high in FAPI/unmarshal) + 1 on 2026-11-04 ⇒ pin ≥4.2.3, use ESAPI not FAPI. Rust `tss-esapi` 7.7.0 (Apache-2.0), Go `go-tpm` v0.9.8 (Apache-2.0) |

## 6. Go / Rust client choice (proposed)
- Go (control plane, broker service): `github.com/openbao/openbao/api/v2` once a broker leaves prototype; the prototype uses `net/http` only to avoid a dependency before review.
- Rust (Desktop Supervisor): `vaultrs` 0.8.0 (MIT) is the only maintained option; needs a code review proportional to risk (§12) and an OpenBao-namespace compatibility test before adoption. Fallback: a thin `reqwest` client for the ~6 endpoints we use.

## 7. Prototype evidence (real OpenBao, not a mock)
`make vault-it` — OpenBao 2.7.3 dev server in container `bb-vault-it`, `127.0.0.1:18300`, root token generated per run with `openssl rand`. Test: `prototypes/vault/broker_vault_test.go` (build tag `vault`). Run 2026-11-29 on darwin/arm64 (Colima, Docker 29.5.2): **PASS, 11/11 subtests** (output in the PR description and `secrets-architecture.md` §12). Status of the prototype: IMPLEMENTED + INTEGRATION_TESTED (prototype scope only); not ADVERSARIAL_TESTED beyond the probes listed, not reviewed.

### Divergences / surprises observed
| # | Observation | Consequence |
|---|---|---|
| D1 | **Deleting an AppRole role does not revoke tokens already issued from it** (sign with such a token → HTTP 200). | Revocation must destroy secret-ids **and** revoke token accessors (or lease prefix). The broker tracks every accessor it mints. Test asserts the current behaviour so a change is noticed |
| D2 | AppRole tokens carry the `default` policy unless `token_no_default_policy=true` (login without it returned `[agent, default]`). | Always set `token_no_default_policy`; `default` grants lookup-self/renew-self/cubbyhole etc. |
| D3 | Enabling an audit device via API as **root** → HTTP 400 (`unsafe_allow_api_audit_creation` default false). Consistent with the 2.3.x CHANGELOG. | Audit devices must be declared in server config; the dev-server prototype therefore has no audit device (open item) |
| D4 | `../<other-ns>/…` path traversal returns 404 (not 403). | Tests accept any ≥400; do not assert on exact codes for traversal |
| D5 | Namespaced service tokens are `s.<random>.<ns-id>` (33 chars observed). | Redaction pattern covers `s.`, `b.`, `hvs.`, `hvb.` prefixes |
