# Open-source component registry

Every third-party component lives here before it is used. "Candidate" = named by the master plan or ADR but **not qualified**; it must pass OSS-01..04 against the criteria below before production work depends on it.

Criteria: functional fit · security architecture · commercial licence (incl. patents) · maintenance activity · known CVEs · upstream test coverage · docs · deployment maturity · upgrade path · supply-chain posture (signing, SBOM, reproducibility) · integration complexity · long-term cost.

## In use (foundation, build/test only)

| Component | Version | Licence | Upstream | Use | Modifications | Security notes | Justification |
|---|---|---|---|---|---|---|---|
| Go toolchain | 1.27.4 | BSD-3 | go.dev | control plane | none | govulncheck clean 2026-11-29 | plan baseline |
| kin-openapi | v0.153.0 | MIT | github.com/getkin/kin-openapi | contract validation in tests | none | test-only | mature, 3.0 complete |
| santhosh-tekuri/jsonschema | v6.0.3 | Apache-2.0 | github.com/santhosh-tekuri/jsonschema | audit schema tests | none | test-only | 2020-12 + format assertion |
| staticcheck | v0.8.2 | MIT | honnef.co/go/tools | lint | none | dev tool | de-facto standard |
| govulncheck | v1.10.0 | BSD-3 | golang.org/x/vuln | SCA | none | dev tool | official Go vuln DB |
| gitleaks | v8.30.1 | MIT | github.com/gitleaks/gitleaks | secret scanning (CI) | none | built from source via sum.golang.org | compensating for OPEN-005 |
| actions/checkout | v7.0.1 @3d3c42e | MIT | github.com/actions/checkout | CI | none | SHA-pinned | |
| actions/setup-go | v7.0.0 @b7ad1da | MIT | github.com/actions/setup-go | CI | none | SHA-pinned, >14 days old | |
| Colima | brew current | MIT | github.com/abiosoft/colima | local container VM | none | dev only | avoids Docker Desktop licence |

## Candidates (unqualified — OSS work package)

| Component | Role | Qualification task | Notes to verify |
|---|---|---|---|
| OpenTDF platform + spec | `.blackbox` container format, KAS | OSS-01, OSS-02 | Desk-qualified 2026-11-29 → **conditional GO, not VERIFIED** ([opentdf-qualification.md](opentdf-qualification.md), ADR-0003 proposed). Pins: platform `f353c9b` (service/v0.31.0, sdk/v0.36.0), spec 4.3.0 `0a30366`. BSD-3-Clause-Clear, **no patent grant**, Virtru patents (SEC-Q1). TDF3 only (NanoTDF removed 2026-01). Gaps: attribute-less policy auto-permit, dissem ignored, DPoP off by default, no lease/push revoke. 0 published GHSAs. Interop test pending (OPEN-001) |
| Keycloak | OIDC/SAML IdP | OSS-03 | Desk-qualified 2026-11-29 → **conditional GO** ([identity-and-keys-qualification.md](identity-and-keys-qualification.md), ADR-0004 proposed). Pin 26.8.2, Apache-2.0. Orgs (26.0), passkeys+DPoP (26.4), token exchange v2 (26.2); TOTP reuse off by default; must enable brute-force + refresh-token revoke. 67 GHSA records/12 mo → 7-day patch SLA. Container test pending |
| OpenBao | key custody / transit | OSS-03 | Desk-qualified 2026-11-29 → **conditional GO** (same doc, ADR-0005 proposed). Pin v2.7.3, MPL-2.0. Namespaces 2.3.1, namespace seal 2.6.0, PKCS#11 External Keys 2.7.0. Transit RSA = OAEP-SHA256 ≠ OpenTDF OAEP-SHA1 → envelope-wrap KAS keys. Repeated cross-namespace CVEs. Vault ≥1.15 is BSL (rejected for bundling); cloud KMS preferred for SaaS |
| Tauri | desktop shell | OSS-03 | Desk-qualified 2026-11-29 → **conditional GO** ([desktop-shell-qualification.md](desktop-shell-qualification.md)). MIT/Apache-2.0; pin 2.12.x (≥2.11.1 for CVE-2026-42184); updater minisign mandatory; `SetWindowDisplayAffinity` and NCrypt are in windows-rs; MS says affinity is not a security guarantee. TPM key path unverified on hardware (OPEN-004) |
| PostgreSQL | DB | OSS-03 (desk-qualified 2026-11-29, not yet tested) | PostgreSQL licence (permissive). Pin **18.x ≥ 18.7** (18.7 fixes several RLS CVEs; 19.0 released 2026-11-19, wait ≥2 minors). RLS = defence in depth only: app role non-owner + NOBYPASSRLS + FORCE RLS, `SET LOCAL` tenant, restrictive policy. On-prem HA: CloudNativePG ≥ 1.30.2 (Apache-2.0, signed + SBOM); Patroni (MIT) fallback for non-K8s. See `docs/oss/postgresql-qualification.md` |
| MinIO / S3-compatible | object store | OSS-03 (desk-qualified 2026-11-29, not yet tested); ADR-0002 proposed | **MinIO CE rejected, but not for AGPL**: repo archived/unmaintained, source-only, 2026 high CVEs fixed only in proprietary AIStor. Proposed: SaaS = managed cloud S3; on-prem = customer S3 passing our conformance suite, bundled default Ceph RGW via Rook (LGPL/Apache); fallback RustFS (Apache-2.0, young) then SeaweedFS (Apache-2.0, 57 advisories). Garage/Ozone lack versioning + Object Lock. See `docs/oss/object-storage-qualification.md` |
| PDF.js / pdfium | PDF rendering | OSS-03 / VIEW-01 | Apache-2.0 / BSD |
| ClamAV | malware scan | INGEST-03 | GPL-2.0 — run as separate process only |
| OpenBao (secrets vault scope) | managed secrets vault for agents and humans (VAULT) | OSS-03 / VAULT | 2026-11-29 → **PROPOSED, not approved** ([secrets-vault-qualification.md](secrets-vault-qualification.md), ADR-0007 proposed). Pin v2.7.3 image `sha256:ba4b133e…`, MPL-2.0. Prototype PASS vs real container (`make vault-it`). Namespaces + control groups in open edition. Observed: role delete does not revoke tokens; set `token_no_default_policy` |
| Infisical | (rejected as core) secrets manager | VAULT | v0.167.17, MIT core + proprietary `ee/` (dynamic secrets, rotation, audit logs, approvals, KMS, Agent Vault all gated). Not selected; possible external adapter |
| HashiCorp Vault | (rejected for bundling) | VAULT | v2.2.2, BSL 1.1 (IBM), competitive hosted/embedded use excluded; namespaces Enterprise-only. Customer-run Vault only as external backend (counsel) |
| vaultrs | Rust Vault-API client (Desktop Supervisor) | VAULT / OSS-03 | 0.8.0, MIT, community. Needs code review + OpenBao namespace compatibility test |
| tpm2-tss / tss-esapi / go-tpm | Linux TPM2 local key protection | VAULT / DESKTOP | tpm2-tss 4.2.3 BSD-2 (12 advisories 2026-10-26; pin ≥4.2.3, ESAPI not FAPI); tss-esapi 7.7.0 Apache-2.0; go-tpm v0.9.8 Apache-2.0 |
