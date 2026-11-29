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
| OpenTDF platform + spec | `.blackbox` container format, KAS | OSS-01, OSS-02 | BSD-3-Clear (no patent grant — check), Go SDK maturity, revocation semantics, ZTDF vs nano |
| Keycloak | OIDC/SAML IdP | OSS-03 | Apache-2.0; WebAuthn; tenant-per-realm vs orgs |
| OpenBao | key custody / transit | OSS-03 | MPL-2.0; KMS/HSM seal; alternative: cloud KMS |
| Tauri | desktop shell | OSS-03 | MIT/Apache; Windows capture-exclusion via native API |
| PostgreSQL | DB | OSS-03 | PostgreSQL licence; RLS |
| MinIO / S3-compatible | object store | OSS-03 | **AGPL-3.0 — likely disqualifying for on-prem distribution**; alternatives Garage (AGPL too), SeaweedFS (Apache-2.0), Ceph RGW (LGPL) |
| PDF.js / pdfium | PDF rendering | OSS-03 / VIEW-01 | Apache-2.0 / BSD |
| ClamAV | malware scan | INGEST-03 | GPL-2.0 — run as separate process only |
