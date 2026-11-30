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
| React + react-dom | 19.3.1 | MIT | github.com/facebook/react | `apps/datapool-web` UI (only runtime deps of the web app) | none | bundled, served same-origin under `script-src 'self'`; no CDN | de-facto standard, no extra router/state libs |
| Vite | 8.3.8 | MIT | github.com/vitejs/vite | web build (dev tool) | none | build-time only; no source maps shipped | |
| @vitejs/plugin-react | 6.3.0 | MIT | github.com/vitejs/vite-plugin-react | JSX transform (dev tool) | none | build-time only | |
| TypeScript | 7.0.2 | Apache-2.0 | github.com/microsoft/typescript | type checking (dev tool) | none | build-time only | |
| @types/react, @types/react-dom, @types/node | 19.3.0, 19.3.0, 24.19.2 | MIT | github.com/DefinitelyTyped | types (dev) | none | dev only | |
| Vitest | 5.1.0 | MIT | github.com/vitest-dev/vitest | component tests | none | test-only | |
| jsdom | 31.0.1 | MIT | github.com/jsdom/jsdom | DOM for component tests | none | test-only; declares node ≥ 24.15 (ran on 24.5) | |
| @testing-library/react, /dom, /user-event | 16.3.3, 10.4.2, 14.6.10 | MIT | github.com/testing-library | component tests | none | test-only | |
| axe-core, @axe-core/playwright | 4.14.0, 4.14.0 | MPL-2.0 | github.com/dequelabs/axe-core | accessibility checks in tests | none | test-only, unmodified (MPL file-level copyleft not triggered) | |
| @playwright/test | 1.65.1 | Apache-2.0 | github.com/microsoft/playwright | end-to-end journeys (Chromium downloaded by `npx playwright install chromium`) | none | test-only | |
| otpauth | 9.6.0 | MIT | github.com/hectorm/otpauth | TOTP codes for the dev Keycloak users in e2e tests | none | test-only (no hand-rolled TOTP) | |

npm pins (`apps/datapool-web`): exact versions in `package.json`; `.npmrc` sets `save-exact`, `ignore-scripts` (no install scripts run) and `before=2026-11-16`, so every direct AND transitive package in `package-lock.json` was published at least 14 days before 2026-11-30.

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
| aws-sdk-go-v2 service/kms v1.63.2 | AWS KMS asymmetric `Sign` adapter for ROLLBACK checkpoints: compile-tested only, UNTESTED against AWS | ROLLBACK | Apache-2.0; same release train as service/s3 1.116.2; govulncheck clean 2026-11-29 |
| OpenBao 2.7.3 (`openbao/openbao:2.7.3`) dev mode | transit signer for ROLLBACK checkpoint integration tests only (dev root token = local simulation, not operator separation) | ROLLBACK | MPL-2.0 (used as a separate process, unmodified) |
| RustFS 1.0.6 Object Lock | WORM (COMPLIANCE) for ROLLBACK integration tests: version delete, bypass-governance delete, retention shortening and versioning suspension all refused; If-None-Match honoured (verified 2026-11-29). MinIO not needed (AGPL + archived CE moot) | ROLLBACK | Apache-2.0 |
| Bubblewrap | Linux agent sandbox (Protected Workspace) | AGENT-SBX-01 (prototype ran 2026-11-29, bookworm 0.8.0) | LGPL-2.0-or-later, run as separate binary. Pin **≥ 0.13.1** (0.12.0 fixed GHSA-pxhw-h44j-8pfx; setuid mode dropped). Not a complete sandbox alone: add seccomp + Landlock; needs AppArmor `userns` profile on Ubuntu ≥ 24.04. See `docs/security/agent-isolation.md` §4.3 |
| gVisor | high-assurance Linux agent sandbox | AGENT (research only) | Apache-2.0, tags `release-YYYYMMDD.N` (latest seen `release-20261123.2`); systrap default; overhead on syscall/small-file workloads unmeasured for coding agents |
| anthropics/sandbox-runtime (`srt`) | reference design (Seatbelt/bwrap + proxies) | AGENT (research only) | Apache-2.0, v0.0.83 "Beta Research Preview"; same Unix-socket-proxy design as our prototype; reference, not a dependency |
| Happy (slopus/happy) | mobile remote control for Claude Code/Codex | AGENT (reviewed 2026-11-29 at 3685620) — **reviewed, not adopted** | MIT monorepo (archived happy-cli/happy-server repos have no licence). Open: unauthenticated content-key delivery (#1503, malicious-relay key substitution), no per-device identity, unsigned approvals not bound to params, non-expiring tokens/QR. UX reference only. See `docs/security/agent-runtime.md` §5 |
| Claude Code / Agent SDK | agent runtime driven by Supervisor | AGENT (research only) | Proprietary CLI (Anthropic terms); SDK packages `@anthropic-ai/claude-agent-sdk`, `claude-agent-sdk`; licence terms for embedding to be checked (legal decision) |
| OpenAI Codex CLI | agent runtime driven by Supervisor | AGENT (research only) | Apache-2.0, rust-v0.172.0; `codex app-server` JSON-RPC; hooks documented fail-open |
| Noise Protocol Framework + `snow` | E2EE live channels (pairing `IKpsk1`, sessions `KK`, 25519/ChaChaPoly/BLAKE2s) | E2EE track | Desk-qualified 2026-11-29 → **PROPOSED, not SEC-approved** ([e2ee-transport-qualification.md](e2ee-transport-qualification.md), ADR-0008 proposed). Pin `snow` =0.10.0 (tag `v0.10.0` `4bb43f5`, 2025-07-19), Apache-2.0 OR MIT. **No formal audit** (README); slow single-maintainer upkeep. RUSTSEC-2024-0011 fixed ≥0.9.5 (regression test). Deps: curve25519-dalek 4.1.3 (never enable AVX-512 backend, RUSTSEC-2026-0620). Prototype `crates/e2ee-proto`: 27 tests pass on macOS arm64 only |
| `hpke` (rust-hpke) | E2EE queued blobs for offline devices (RFC 9180 Auth mode) | E2EE-T8 | Desk-reviewed 2026-11-29, **not used yet**. 0.15.2, MIT OR Apache-2.0. No paid audit (Cloudflare internal review of 0.8). Alternative `hpke-rs` (libcrux) 0.8.1 MPL-2.0 |
| UniFFI | Rust core → Swift/Kotlin bindings for mobile E2EE | E2EE-T2 | Candidate. 0.33.0, MPL-2.0 (Mozilla). Not built or tested yet |
| OpenMLS | (rejected for v1 E2EE) | E2EE track | 0.9.2, MIT. Over-scoped for 1:1; 5 repo GHSAs incl. 1 high (decode recursion). Revisit for multi-party sessions |
| libsignal | (rejected) | E2EE track | v0.108.7, **AGPL-3.0**, CLA, "use outside of Signal is unsupported" |
| boringtun | (rejected as E2EE layer) | E2EE track | 0.7.1 crates.io, BSD-3-Clause; latest git tag v0.5.0 (0.7.x untagged), README warns of restructuring. L3 tunnel only |
| age / rage | (rejected for transport) | E2EE track | 0.12.1, MIT OR Apache-2.0. No sender auth / FS. RUSTSEC-2024-0433 (plugins) not in 0.12.x |
| OpenBao (secrets vault scope) | managed secrets vault for agents and humans (VAULT) | OSS-03 / VAULT | 2026-11-29 → **PROPOSED, not approved** ([secrets-vault-qualification.md](secrets-vault-qualification.md), ADR-0007 proposed). Pin v2.7.3 image `sha256:ba4b133e…`, MPL-2.0. Prototype PASS vs real container (`make vault-it`). Namespaces + control groups in open edition. Observed: role delete does not revoke tokens; set `token_no_default_policy` |
| Infisical | (rejected as core) secrets manager | VAULT | v0.167.17, MIT core + proprietary `ee/` (dynamic secrets, rotation, audit logs, approvals, KMS, Agent Vault all gated). Not selected; possible external adapter |
| HashiCorp Vault | (rejected for bundling) | VAULT | v2.2.2, BSL 1.1 (IBM), competitive hosted/embedded use excluded; namespaces Enterprise-only. Customer-run Vault only as external backend (counsel) |
| vaultrs | Rust Vault-API client (Desktop Supervisor) | VAULT / OSS-03 | 0.8.0, MIT, community. Needs code review + OpenBao namespace compatibility test |
| tpm2-tss / tss-esapi / go-tpm | Linux TPM2 local key protection | VAULT / DESKTOP | tpm2-tss 4.2.3 BSD-2 (12 advisories 2026-10-26; pin ≥4.2.3, ESAPI not FAPI); tss-esapi 7.7.0 Apache-2.0; go-tpm v0.9.8 Apache-2.0 |
| aws-sdk-go-v2 1.48.2 (service/s3 1.116.2, credentials 1.21.5, smithy-go 1.28.11) | S3 client: purge deletes every object version | DATA-04 | Apache-2.0 |
| RustFS 1.0.6 (`rustfs/rustfs:1.0.6`) | real S3 store for integration tests only, not shipped (ADR-0002 fallback candidate) | DATA-04 | Apache-2.0 |

## In use (Enterprise dev slice, workstream B — dev/integration only, not production; OPEN-008 open)

| Component | Version | Licence | Upstream | Use | Modifications | Security notes | Justification |
|---|---|---|---|---|---|---|---|
| OpenTDF platform (KAS, policy, authorization, ERS) | `registry.opentdf.io/platform:v0.31.0@sha256:02e5356aecad0dba6d76a243ea9f76d5fb671837b252cb5e4d3e1c6cc4e9f0d7` | BSD-3-Clause-Clear (**no patent grant**, OPEN-008) | github.com/opentdf/platform | KAS in `infra/dev/opentdf` | none (config only: issuer = BLACKBOX gateway, DPoP enforced) | see opentdf-qualification.md G-OTDF-1..3 | only open TDF3 KAS |
| OpenTDF Go SDK | `github.com/opentdf/platform/sdk` v0.36.0 | BSD-3-Clause-Clear | same | `bbhelper` protect/open, `bbent-admin` | none | allowlist + max-manifest set explicitly | official SDK |
| OpenTDF protocol | `github.com/opentdf/platform/protocol/go` v0.44.0 | BSD-3-Clause-Clear | same | gateway request decoding | none | | wire types |
| OpenTDF ocrypto (indirect) | `github.com/opentdf/platform/lib/ocrypto` v0.14.0 | BSD-3-Clause-Clear | same | via SDK | none | RSA-OAEP-SHA1 wrap (SEC-Q2) | |
| lestrrat-go/jwx | v2.1.7 | MIT | github.com/lestrrat-go/jwx | JWT/JWS/JWK, DPoP proofs in gateway | none | no custom crypto | used by OpenTDF itself |
| golang.org/x/oauth2 | v0.36.0 | BSD-3-Clause | go.googlesource.com/oauth2 | dev token grants | none | | standard |
| connectrpc/connect-go (indirect) | v1.20.0 | Apache-2.0 | github.com/connectrpc/connect-go | via SDK | none | | |
| google.golang.org/protobuf | v1.36.11 | BSD-3-Clause | github.com/protocolbuffers/protobuf-go | gateway re-encoding | none | | |
| Keycloak (OpenTDF build) | `ghcr.io/opentdf/keycloak-standard:26.4.0@sha256:5f3fb534cde6bf006d79f5912473e5d2c828c707cdfc52e16972803aca9d43dd` | Apache-2.0 | github.com/opentdf/platform (keycloak image) / keycloak.org | dev IdP | none | ≠ ADR-0004 pin 26.8.2; dev only | matches upstream quickstart |
| PostgreSQL | `postgres:15-alpine@sha256:71280c83ff4f237f613c69f706729310e1ab65f70f6c06824bc53ba6b7480875` | PostgreSQL | postgresql.org | OpenTDF policy DB (dev) | none | ≠ 18.7 pin; upstream compose default | dev only |
| distroless static | `gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab` | Apache-2.0 | github.com/GoogleContainerTools/distroless | gateway image base | none | nonroot | minimal |

## Desktop viewer (`apps/desktop`, workstream C, DESKTOP-01..04)

Direct dependencies only; versions are the exact resolved pins in `apps/desktop/src-tauri/Cargo.lock` and `apps/desktop/package-lock.json`. Transitive Rust crates are scanned by `cargo audit` in CI (`desktop-linux`). Licences read from each package's own manifest on 2026-11-29. Shipping status: **dev/CI only, not released** (no signed installer yet).

| Component | Version | Licence | Upstream | Use | Modifications | Security notes |
|---|---|---|---|---|---|---|
| tauri | =2.12.5 (features `isolation`; `test` in dev only) | MIT OR Apache-2.0 | github.com/tauri-apps/tauri | desktop shell, IPC ACL | none | ≥2.11.1 for CVE-2026-42184; no plugins enabled |
| tauri-build | =2.7.4 (feature `isolation`) | MIT OR Apache-2.0 | same | build script, ACL codegen | none | build-time |
| @tauri-apps/cli | 2.12.4 | MIT OR Apache-2.0 | same | bundler (NSIS/MSI) | none | dev tool |
| @tauri-apps/api | 2.12.4 | MIT OR Apache-2.0 | same | `invoke`/`listen` in the WebView | none | bundled locally |
| windows (windows-rs) | =0.62.2 | MIT OR Apache-2.0 | github.com/microsoft/windows-rs | `SetWindowDisplayAffinity`, WER exclusion | none | Windows only |
| webview2-com | =0.39.1 | MIT | github.com/wravery/webview2-rs | WebView2 settings hardening | none | Windows only |
| rfd | =0.16.1 | MIT | github.com/PolyMeilex/rfd | native open-file dialog | none | path never reaches the WebView |
| serde / serde_json | 1.0.229 / 1.0.154 | MIT OR Apache-2.0 | github.com/serde-rs | IPC + helper JSON | none | |
| base64 | 0.22.1 | MIT OR Apache-2.0 | github.com/marshallpierce/rust-base64 | helper `content_b64` | none | |
| getrandom | 0.4.3 | MIT OR Apache-2.0 | github.com/rust-random/getrandom | tokens, session ids | none | OS CSPRNG |
| keyring | =4.2.0 (default `v1`: apple-native keychain, windows-native, zbus secret-service) | MIT OR Apache-2.0 | github.com/open-source-cooperative/keyring-rs | login-session cache in the OS keystore (no file fallback) | none | macOS item ACL trusts the creating binary; Linux needs a running Secret Service |
| webbrowser | =1.2.8 | MIT OR Apache-2.0 | github.com/amodm/webbrowser-rs | open the OAuth authorization URL in the system browser | none | only URLs passing `session::valid_login_url` |
| zeroize | =1.9.2 | MIT OR Apache-2.0 | github.com/RustCrypto/utils | zero session strings / helper stdout buffers | none | best effort (see desktop-plaintext-leakage.md) |
| libc | 0.2.191 | MIT OR Apache-2.0 | github.com/rust-lang/libc | RLIMIT_CORE / PR_SET_DUMPABLE (unix) | none | |
| sha2 | 0.10.9 | MIT OR Apache-2.0 | github.com/RustCrypto/hashes | tests only (file hash) | none | dev-dependency |
| pdfjs-dist | 6.5.438 | Apache-2.0 | github.com/mozilla/pdf.js | PDF → canvas (VIEW-01 candidate) | none | no wasm, no XFA, no text/annotation layer; worker bundled |
| vite / vitest / jsdom / typescript | 8.3.8 / 5.1.0 / 31.0.1 / 6.0.3 | MIT / MIT / MIT / Apache-2.0 | vitejs, vitest-dev, jsdom, microsoft | build + frontend tests | none | dev tools |
| cargo-audit | 0.22.2 | MIT OR Apache-2.0 | github.com/rustsec/rustsec | Rust SCA in CI | none | dev tool; 3 informational warnings (unmaintained `chrono`, `proc-macro-error`; unsound `glib` 0.18, Linux GTK only), 0 vulnerabilities on 2026-11-29 |
| actions/setup-node | v7.1.0 @949feb2 | MIT | github.com/actions/setup-node | CI | none | SHA-pinned (tag verified via GitHub API 2026-11-29) |
