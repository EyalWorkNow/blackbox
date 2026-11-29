# ADR-0004: Identity provider

- Status: **proposed. Requires human SEC approval per OSS-04** (OPEN-003).
- Date: 2026-11-29
- Deciders: SEC (approver), ARCH, BE. Drafted by a Claude agent.
- Tasks: OSS-03, IAM-01, IAM-02, IAM-03, IAM-04

## Context
- The plan needs:
  - OIDC code+PKCE;
  - WebAuthn for privileged actions;
  - standard 30 s TOTP with replay prevention and rate limits;
  - rotating refresh tokens with theft detection;
  - tenant-specific OIDC/SAML federation with explicit group mapping;
  - SaaS multi-tenant and isolated on-prem profiles.
- The KAS design (ADR-0003) needs DPoP-bound tokens and a token exchange.
- Desk qualification: `docs/oss/identity-and-keys-qualification.md` Part A.

## Decision (proposed)
1. Use **Keycloak 26.8.x** (pin 26.8.2, Apache-2.0) as the only IdP. The application never handles passwords.
2. Tenancy:
   - SaaS: one customer realm with **Organizations** (GA since 26.0), one organization per tenant, plus a separate staff/admin realm.
   - On-prem: one realm per installation.
   - Tenant membership is authoritative in our DB, and token claims are cross-checked against it (DATA-02).
3. Mandatory realm settings, each one asserted by IAM tests:
   - WebAuthn/passkeys required for admin roles (passkeys GA 26.4);
   - OTP policy TOTP/30 s/6 digits with `code reusable = false` (the upstream default);
   - **brute-force detection enabled**;
   - **Revoke Refresh Token = on, max reuse = 0**;
   - DPoP required for the desktop client (GA 26.4);
   - Standard Token Exchange v2 only for the control-plane client (GA 26.2).
4. Group-to-role mapping is explicit in our control plane, never via a wildcard IdP mapper (IAM-04).
5. Patch SLA: Keycloak critical/high advisories are applied within 7 days. The basis is the 12-month record: 67 GHSA records (some are duplicates), 1 critical and 21 high.

## Alternatives considered
- **Zitadel.** AGPL-3.0, so on-prem redistribution needs counsel. It has a good tenant model.
- **Authentik.** MIT core, but the enterprise directory is under a separate licence. DPoP and token-exchange maturity are unverified.
- **Ory Kratos + Hydra.** Apache-2.0 and headless, but would need more glue; SAML is unverified in OSS; OSS activity has slowed (last push 2026-07-29).
- **Authelia.** Not a brokering IdP.

## Consequences
- Positive: one mature, standards-complete IdP for both profiles; DPoP and token exchange line up with the KAS.
- Negative:
  - heavy JVM footprint plus its own DB and cache;
  - frequent security patching;
  - Organizations share realm-level configuration, so tenants who need their own signing keys need a dedicated realm.
- Reversibility: high at the protocol level (OIDC/SAML). User and credential migration (passkeys) is costly.
- Revisit triggers:
  - Organizations prove insufficient for per-tenant federation;
  - the number of realm tenants grows beyond what can be operated;
  - the licence changes.

## Verification
IAM-01..04 acceptance tests against a real Keycloak 26.8.2 container:
- wrong issuer/audience and callback replay;
- TOTP reuse and brute force;
- reuse of an old refresh token;
- untrusted domain or group cannot reach admin;
- DPoP-unbound token rejected.

Evidence goes in `docs/work/evidence/OSS-03.md` and `IAM-0x.md`. Human SEC sign-off is recorded in this file.
