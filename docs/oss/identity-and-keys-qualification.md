# Identity provider and key custody qualification (OSS-03 subset: Keycloak, OpenBao)

- Status: **desk research, not VERIFIED.** No container was run (OPEN-001). Check date for all claims is **2026-11-29** unless stated.
- Sources: GitHub API (repo metadata, releases, GitHub Advisory DB), upstream source read via `gh api …/contents?ref=<tag|sha>`, upstream docs pages as cited.

---

## Part A: Keycloak

### A.1 Pin and licence
| Item | Value |
|---|---|
| Repo | keycloak/keycloak, **Apache-2.0** (patent grant), pushed 2026-11-29 |
| Latest | **26.8.2** (2026-11-05, tag sha `e514445f9dcdabc5bdcf67cab56c1e49655de067`); 26.8.0 was 2026-10-01 |
| Proposed pin | 26.8.2 (>14 days old; contains the fixes listed in A.4) |

### A.2 Features vs plan (IAM-01..04)
Support-status headings come from the Keycloak release notes (https://www.keycloak.org/docs/latest/release_notes/, read 2026-11-29; only the first ~100k characters were read):

| Need | Keycloak | Source / confidence |
|---|---|---|
| OIDC code+PKCE, issuer/aud validation (IAM-01) | Core feature | well known; verify in IAM-01 tests |
| WebAuthn / **passkeys** (IAM-02) | WebAuthn since long; **Passkeys "supported" in 26.4.0** | release notes |
| TOTP standard 30s (IAM-02) | Default OTP policy `TOTP, HmacSHA1, 6 digits, look-ahead 1, period 30` | `OTPPolicy.java` @ 26.8.2 `DEFAULT_POLICY` |
| **TOTP replay prevention** | `DEFAULT_IS_REUSABLE = false`, so a code cannot be reused within its window by default | `OTPPolicy.java` @ 26.8.2 |
| TOTP rate limit | Realm **brute-force detection** (`isBruteForceProtected`, strategies) is a per-realm setting that **must be enabled explicitly**. Default off (unverified at source; verify in the IAM-02 test) | `RealmModel.java` @ 26.8.2 |
| Recovery codes | Present (18.0.0+); "enforce recovery-code setup after OTP" in 26.4.0 | release notes |
| Refresh-token rotation + reuse detection (IAM-03) | Rotation is standard. **Reuse detection needs `Revoke Refresh Token` = on** (`isRevokeRefreshToken`, `RefreshTokenMaxReuse`; set max reuse 0) | `RealmModel.java` @ 26.8.2 |
| Sender-constrained tokens | **DPoP "supported" in 26.4.0** (matches OpenTDF KAS DPoP) | release notes |
| Token exchange (control plane → lease/KAS token) | **Standard Token Exchange v2 supported in 26.2.0** | release notes |
| SAML / OIDC brokering, explicit group/role mappers (IAM-04) | Identity brokering + mappers | well known; mapper safety tested in IAM-04 |
| Multi-tenancy | **Organizations supported in 26.0.0** (in-realm tenants, org-scoped IdP linking/domains). Realms give hard separation (own keys, clients, flows) but scale is poor at hundreds of realms (community reports: ~100–500 realms degrade admin performance; no official limit found) | release notes; forum/vendor posts (anecdotal) |
| Federated client auth / zero-downtime patch | 26.6.0 supported | release notes |

### A.3 Tenancy recommendation
- **SaaS:** one realm for customers using **Organizations** (one org per tenant, org-bound IdP brokering and domains). Admin/staff go in a separate realm. Never trust an `organization` claim without verifying membership in our DB (DATA-02).
- **On-prem:** one realm per installation.
- A dedicated realm is reserved only for tenants who demand their own signing keys or auth flows. Open question for ARCH: how many such tenants we can support.

### A.4 Security history (GitHub Advisory DB, `org.keycloak:keycloak-services`, Maven)
- In the 12 months to 2026-11-29: **67 advisory records** (1 critical, 21 high, 33 medium, 12 low), *including several "Duplicate Advisory" records*. Notable:
  - GHSA-4gv3-mc9p-5wqc (critical, 2026-08-18): unauthenticated account takeover via reset-credentials flow; fixed in 26.4.15 / 26.6.6 / 26.7.2.
  - GHSA-j97h-3f8r-mrjr (high): JWT algorithm confusion auth bypass; fixed in 26.6.4.
  - GHSA-w4p5-rfh6-cwrv: **WebAuthn token replay → account takeover** (medium).
  - GHSA-83c4-ffjp-mxp9: revoked tokens can remain active with realm+client `notBefore` both configured.
- Reading: the project is large, heavily researched and patched quickly. That also means **frequent mandatory patching**, so SUPPLY-04 needs a ≤7-day patch SLA for Keycloak criticals.

### A.5 Footprint
Java/Quarkus service. It needs its own PostgreSQL database, plus an Infinispan cache cluster for HA. Memory/CPU must be measured. The official sizing guide was not read (unverified). This is the heaviest component in the on-prem bundle.

### A.6 Alternatives
| IdP | Licence (GitHub API 2026-11-29) | Latest | Assessment |
|---|---|---|---|
| **Keycloak** | Apache-2.0 | 26.8.2 | Most complete (SAML+OIDC brokering, WebAuthn, DPoP, token exchange, orgs). Heavy. High advisory volume |
| Zitadel | **AGPL-3.0** (v3+ relicensed) | v4.20.6 (2026-11-25) | Strong multi-tenant model (instances/orgs) and Go. **AGPL is a problem for on-prem redistribution**, same concern as MinIO. Rejected unless counsel clears it |
| Authentik | MIT core + `authentik/enterprise/` under a separate licence (LICENSE text) | 2026.8.7 | Good UX. Python. Enterprise features gated; DPoP/token-exchange support unverified |
| Ory Kratos + Hydra | Apache-2.0 | v26.2.0 (2026-03-20); repos last pushed 2026-07-29 | Headless, composable, needs more glue (no admin UI, SAML only in Ory commercial, unverified). **OSS repos show slower activity in 2026** |
| Authelia | Apache-2.0 | v4.39.28 (2026-09-17) | Forward-auth portal with OIDC provider. Not a full IdP for brokering/SAML. Rejected |

**Verdict: GO (conditional)** for Keycloak 26.8.x as the OIDC/SAML IdP.
Conditions:
- WebAuthn required for admins;
- brute-force detection on;
- `Revoke Refresh Token` on with max reuse 0;
- DPoP on for desktop clients;
- Organizations model;
- patch SLA.

---

## Part B: OpenBao (key custody)

### B.1 Pin and licence
| Item | Value |
|---|---|
| Repo | openbao/openbao, **MPL-2.0** (file-level copyleft; includes patent grant), 9.3k stars, pushed 2026-11-26 |
| Latest | **v2.7.3** (2026-11-19, contains security fixes GHSA-fgmw-h9wp-wc7g, GHSA-h8fh-pmch-cjww per CHANGELOG); v2.6.6 maintenance line (same day) |
| Source read at | `main` @ `cd3e10aac8b6ceb5bd0e2309b6149328f9aea22a` |
| Proposed pin | v2.7.3. This breaks the ">14 days old" rule on purpose, as a security-patch exception (ARCH note) |

MPL-2.0 is fine for unmodified use and distribution as a separate binary. If we modify OpenBao files, those modified files must be published.

### B.2 Maturity since the fork
Fork of Vault 1.14 (the last MPL release) under OpenSSF/LF Edge. Milestones from CHANGELOG at the pin:
- 2.0.0 GA 2024-07-16.
- **Namespaces (tenant isolation, Vault-API-compatible) in 2.3.1 (2025-06-25).**
- **Namespace sealing** (per-namespace key material, tenant can be sealed independently) in 2.6.0 (2026-07-14).
- PostgreSQL storage backend with horizontal read scaling in 2.7.0.
- **External Keys: Transit and PKI can use KMS plugins (incl. `kms-pkcs11`) so key material never enters OpenBao** in 2.7.0 (2026-09-23).
- HSM distribution discontinued. PKCS#11 and cloud-KMS seals moved to external plugins (2.7.0).

Cadence: minor about every 2–3 months, with a parallel patch line.

### B.3 Security history (GitHub Advisory DB, `github.com/openbao/openbao`)
About 35 advisories since 2025-06. They include:
- critical: CVE-2025-54997 (privileged operator RCE), CVE-2026-33757/33758 (OIDC callback/XSS), CVE-2026-63132 (recovery-mode token timing leak);
- high: several cross-namespace issues (CVE-2026-45808 cross-namespace lease revocation; CVE-2026-71543 templated-policy privilege escalation).

**Cross-namespace isolation has had repeated bugs.** Namespaces must not be our only tenant boundary for keys (see B.5).

### B.4 Capabilities vs CRYPTO-03/04
| Need | OpenBao | Note |
|---|---|---|
| Tenant KEK, non-exportable | Transit keys (`aes256-gcm96` etc.), `exportable=false` default, versioned keys, `min_decryption_version`, rewrap endpoint | Standard Transit API (Vault-compatible) |
| KEK in HSM | Transit **External Keys via `kms-pkcs11` plugin** (2.7.0). Tested seal HSMs per docs: Securosys Primus, Utimaco u.trust GP/CP5, DuoKey, Nitrokey NetHSM | https://openbao.org/docs/configuration/seal/pkcs11/ (read 2026-11-29); "External Keys" is new, so maturity is low |
| Auto-unseal | awskms, gcpckms, azurekeyvault, transit, kmip, pkcs11, ocikms … (plugins) | same doc |
| Audit | Audit devices (file/socket/syslog; HTTP unverified). Sensitive values HMAC'd. **`unsafe_allow_api_audit_creation` default false** (config-declared only) | CHANGELOG 2.3.x (HCSEC-2025-14 response) |
| Tenant isolation | Namespaces + per-namespace seal | see B.3 caveat |
| **Use directly as KAS private-key holder** | **No.** Transit RSA decrypt is hard-coded to **OAEP-SHA-256** (`sdk/helper/keysutil/policy.go` ~l.1214 at pin). OpenTDF wraps with **OAEP-SHA-1**. Transit has no ECDH decrypt | So OpenBao wraps the KAS private keys (envelope), and KAS holds unwrapped private keys in memory |

### B.5 Recommended custody shape (input to ADR-0005)
- One **Transit KEK per tenant**, named `tenant-<uuid>`. SaaS: in a per-tenant namespace **and** with a distinct key name, plus a policy that only the KAS key-manager identity can call `decrypt`, and only on its own tenant path. On-prem: one namespace.
- The KEK wraps the tenant's KAS private key(s). A KAS key manager (our Go adapter implementing OpenTDF `trust.KeyManager`) unwraps on load or on demand. **Separate service identities:** the KAS can only `decrypt` on Transit, the control plane can only `encrypt` and `rewrap` for provisioning, and no one has `export`.
- HSM-backed variant: Transit External Key via `kms-pkcs11` (2.7.0+). Needs a proving test first.

### B.6 Alternatives
| Option | Licence | Assessment |
|---|---|---|
| **Cloud KMS** (AWS KMS, GCP Cloud KMS, Azure Key Vault/Managed HSM) | proprietary service | **Best for SaaS:** HSM-backed, IAM conditions/encryption context per tenant, audited (CloudTrail etc.), no ops burden. Cannot serve on-prem/air-gap (E20) |
| **OpenBao** | MPL-2.0 | Best for on-prem and a portable SaaS profile. We carry the ops burden (unseal, HA, backups) |
| HashiCorp Vault ≥1.15 | **BSL 1.1** (LICENSE: "Additional Use Grant … provided Your use does not include offering the Licensed Work to third parties on a hosted or embedded basis in order to compete with IBM Corp's paid version(s)") | **Rejected for redistribution in our on-prem bundle** without a commercial licence (counsel to confirm). Customer-operated Vault could still be supported as an *external* KMS via the same Transit API |
| Infisical | MIT core + `ee/` proprietary | A secrets manager first; KMS feature exists but is not proven as a tenant KEK HSM path. Not preferred |
| Customer KMS/HSM (BYOK/HYOK) | n/a | Supported later through the same KeyManager adapter interface (KMIP/PKCS#11) |

**Verdict:**
- **GO (conditional)** for OpenBao 2.7.x in on-prem and as the default SaaS custody backend behind a KMS-agnostic adapter.
- Cloud KMS is preferred for the SaaS profile once a cloud is chosen.
- Conditions: no reliance on namespaces as the sole tenant boundary; audit devices declared in config; an HSM/KMS auto-unseal for production; a restore drill proves revocation (E13).
