# ADR-0005: Key custody (KEK / KAS keys)

- Status: **proposed. Requires human SEC approval per OSS-04** (OPEN-003)
- Date: 2026-11-29
- Deciders: SEC (approver), ARCH, OPS. Drafted by a Claude agent.
- Tasks: OSS-03, CRYPTO-03, CRYPTO-04, OPS-02

## Context
CRYPTO-03 requires a tenant-scoped KEK, KMS wrapping, separate service identities, and no raw key logs. CRYPTO-04 requires that rewrap, revocation and deletion stay separate, plus dual-approved backups. The plan names OpenBao or a customer KMS/HSM.

Desk qualification (`docs/oss/identity-and-keys-qualification.md` Part B) found:
- OpenBao is MPL-2.0. Namespaces arrived in 2.3.1. Namespace sealing arrived in 2.6.0. Transit External Keys over PKCS#11 arrived in 2.7.0.
- Cross-namespace advisories keep recurring.
- **Transit RSA decrypt is fixed to OAEP-SHA-256**, which is incompatible with OpenTDF RSA KAOs (OAEP-SHA-1). Transit also has no ECDH.
- Upstream OpenTDF KAS only ships a "basic" key manager: a hex root key in config. Other managers plug in through `trust.KeyManager`.

## Decision (proposed)
1. **Envelope custody.** Each tenant has a **Transit KEK** (`aes256-gcm96`, `exportable=false`, versioned). The KEK wraps that tenant's KAS private key(s).
2. KAS loads keys through **our `trust.KeyManager` adapter**, registered with `server.WithTrustKeyManagerCtxFactories`. The adapter calls Transit `decrypt` under a KAS-only identity and never logs key material.
3. Backends:
   - **OpenBao 2.7.x** (pin v2.7.3, a security-patch exception to the 14-day rule) for on-prem and the portable SaaS profile.
   - **Cloud KMS** (AWS/GCP/Azure) for SaaS once a cloud is chosen. It uses the same adapter interface.
   - Customer KMS/HSM (BYOK) comes later through the same interface.
4. Production OpenBao has these properties:
   - auto-unseal via HSM or cloud KMS;
   - audit devices declared in config only (`unsafe_allow_api_audit_creation=false`);
   - per-tenant namespace **plus** per-tenant key path ACLs (namespaces are not the sole boundary);
   - identities split three ways: KAS can `decrypt`; the provisioner can `encrypt` and `rewrap`; nobody can `export`.
5. Lifecycle operations:
   - KEK rotation is a Transit version bump plus rewrap of stored blobs.
   - Tenant crypto-shred means destroying the tenant's KAS key and KEK versions, with dual approval.
   - Restore follows `crypto-architecture-proposal.md` §6, including a revocation journal replay (E13).

## Alternatives considered
- **HashiCorp Vault ≥1.15.** BSL 1.1. Its use grant excludes hosted/embedded offerings that compete with IBM. Rejected for bundling. Customer-operated Vault can still be integrated as an external KMS.
- **Infisical.** MIT core with a proprietary `ee/` part. It is a secrets manager first. Not preferred.
- **KAS private key held directly in Transit.** Fails: the OAEP hash mismatch and no ECDH.
- **Upstream "basic" manager with a root key in config.** Rejected. A raw root secret in config violates CRYPTO-03.
- **PKCS#11 HSM-resident KAS key.** Strongest option, but the upstream ML-KEM/HSM work targets one specific Thales Luna model. Deferred to SEC-Q5.

## Consequences
- Positive: a portable abstraction across on-prem and SaaS. Tenant-level crypto-shred is possible. Key material stays out of the database in clear form.
- Negative:
  - KAS process memory holds unwrapped KAS private keys (mitigations: hardened runtime, no core dumps, memory limits);
  - OpenBao adds an operations burden (unseal, HA, backups);
  - Transit External Keys are new (2.7.0).
- Reversibility: high. KEK backends can be migrated by rewrapping the stored KAS-key blobs.
- Revisit triggers:
  - SEC requires an HSM-resident KAS key;
  - an OpenBao namespace-isolation advisory affects Transit;
  - a cloud is chosen for SaaS.

## Verification
CRYPTO-03 tests:
- a cross-tenant unwrap fails;
- the KAS identity cannot `encrypt` or `export`;
- the control-plane identity cannot `decrypt`;
- no key bytes appear in logs or audit (grep-based test).

CRYPTO-04 tests:
- rotation keeps access working;
- restore does not revive revoked grants.

Evidence goes in `docs/work/evidence/OSS-03.md` and `CRYPTO-0x.md`. Human SEC sign-off is recorded in this file.
