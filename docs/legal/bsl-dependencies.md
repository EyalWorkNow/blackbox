# Restrictive and source-available licences in dependencies (BSL, SSPL, AGPL and others)

> **NOT LEGAL ADVICE.** This is an automated, AI-run licence scan with a factual summary, prepared for counsel. Licence identification is heuristic (see §1). Counsel must confirm anything that matters.

- Status: **RESEARCHED**. Scan date: 2026-11-29.
- Related: `docs/oss/registry.md`, `docs/oss/secrets-vault-qualification.md` (#11), `docs/oss/object-storage-qualification.md`, ADR-0002 and ADR-0005 (main), OPEN-010.

## 1. Method (reproducible)
Each branch was exported with `git archive origin/<branch>` into a scratch directory.

- **Go:** `go mod download -json all` per module root (`GOFLAGS=-mod=mod`, Go 1.27.4).
  - Each module's licence file in the module cache was classified by text match: AGPL, LGPL, GPL, Business Source, SSPL, MPL, Apache, Clear BSD, ISC, MIT, BSD.
  - `all` is the full module graph, which over-approximates what is linked.
- **Rust:** `cargo metadata --format-version 1 --locked` (Rust 1.100.1). It reads each crate's declared `license` field, which is SPDX metadata, not a check of the licence files. All targets are included (Windows, macOS, Linux).
- **npm:** the `license` field of every entry in `apps/desktop/package-lock.json`.
- **Containers:** image references in Makefiles, compose files and scripts.
- **Text search** for `minio` and `hashicorp` in code and manifests on all branches: **no matches**.

## 2. Results

### 2.1 Go modules

| Module root (branch) | Modules | Licences found | Flags |
|---|---|---|---|
| `services/bbhelper` (#14) | 78 | 36 Apache-2.0 · 20 BSD · 16 MIT · 3 ISC · **3 BSD-3-Clause-Clear** | OpenTDF `sdk`, `protocol/go`, `lib/ocrypto`: **no patent grant** (`opentdf-patents.md`) |
| root module (#8 `pool/vertical-slice`) | 59 | 28 Apache-2.0 · 17 BSD · 13 MIT · 1 ISC | none |
| root module (#14) | 55 | 25 Apache-2.0 · 16 BSD · 13 MIT · 1 ISC | none |
| `prototypes/agent-sandbox` (#13) | 0 | stdlib only | none |
| `prototypes/vault` (#11) | uses the root module (same as main) | no OpenBao or HashiCorp Go client: the prototype talks HTTP to OpenBao | none |

**No BSL, SSPL, AGPL, GPL or LGPL Go module was found on any branch.**

### 2.2 Rust crates

| Crate (branch) | Crates | Notable licences | Flags |
|---|---|---|---|
| `crates/e2ee-proto` (#12) | 72 | MIT/Apache dual (most) · BSD-3-Clause (2) · ISC (1) · `Apache-2.0 AND ISC` (`ring` 0.17.14) · Unicode-3.0 (`unicode-ident`) | `r-efi` is `MIT OR Apache-2.0 OR LGPL-2.1-or-later`: choose MIT/Apache. `snow` is unaudited (not a licence issue). |
| `apps/desktop/src-tauri` (#6) | 458 | MIT/Apache (most) · Unicode-3.0 (18 ICU4X crates) · Zlib · Unlicense-or-MIT · CC0/MIT-0 options · **MPL-2.0: 7** | MPL-2.0: `cssparser` 0.37.0 and 0.38.0, `cssparser-macros` 0.7.1, `dtoa-short` 0.3.5, `selectors` 0.38.0 and 0.41.0, `option-ext` 0.2.0. These are file-level copyleft and **distributed in the binary** if linked (see `commercial-distribution.md` §2). |
| `apps/desktop/bbhelper-stub` (#6) | 1 | — | — |

The MPL crates appear to be pulled in through Tauri's HTML tooling (`selectors`/`cssparser`) and `dirs-sys` (`option-ext`). The exact path was not traced; `cargo tree -i <crate>` will show it. Whether each one ends up in the release binary, or only at build time, was **not verified**.

### 2.3 npm (desktop)
- **Runtime (non-dev, 3 packages):** `pdfjs-dist` 6.5.438 (Apache-2.0), `@tauri-apps/api` 2.12.4 (Apache-2.0 OR MIT), and `@napi-rs/canvas` (MIT), an optional dependency of pdf.js for Node, probably not in the WebView bundle (unverified).
- **Dev only:** 119 packages, including `lightningcss` 1.33.0 and its platform binaries (**MPL-2.0**, 12 packages).
  - `lightningcss` is a build tool. Its output (CSS) is not the MPL-covered work, and the tool is not shipped. Counsel should confirm (question L3).

### 2.4 Container images (dev and test only; none is distributed today)

| Image | Licence | Where | Note |
|---|---|---|---|
| `openbao/openbao:2.7.3@sha256:ba4b133e…` | MPL-2.0 (GitHub licence API) | #11 `make vault-it` | Shipping it in a self-hosted bundle triggers MPL source-availability duties |
| `quay.io/keycloak/keycloak:26.8.2@sha256:7e66a96e…`, `ghcr.io/opentdf/keycloak-standard:26.4.0@sha256:5f3fb534…` | Apache-2.0 | #8, #14 | — |
| `registry.opentdf.io/platform:v0.31.0@sha256:02e5356a…` | BSD-3-Clause-Clear | #14 | Patent question |
| `postgres:18.7-bookworm` (**digest-pinned in one place only**) | PostgreSQL Licence; the Debian base mixes licences, including GPL userland | DATA Makefiles | DOC-F-6: pin by digest |
| `rustfs/rustfs:1.0.6` (**no digest**) | Apache-2.0 (GitHub licence API) | #7/#14 integration tests | OPEN-010: RustFS CLA and governance question. DOC-F-6 |
| `gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872…` | Debian package licences | #14 gateway image | — |

## 3. HashiCorp Vault (BSL 1.1) vs OpenBao (MPL-2.0)
- **HashiCorp relicensing (from August 2023).** HashiCorp moved Vault (and other products) from MPL-2.0 to the **Business Source License 1.1**.
  - The **Additional Use Grant** reads: production use is allowed *"provided Your use does not include offering the Licensed Work to third parties on a hosted or embedded basis in order to compete with HashiCorp's paid version(s)"*.
  - **Change Date:** four years after publication of each version. **Change License:** MPL 2.0.
  - Source: https://www.hashicorp.com/en/bsl, read 2026-11-29. The FAQ is at https://www.hashicorp.com/en/license-faq.
  - The GitHub licence API reports `hashicorp/vault` as `NOASSERTION`, which is expected for BSL.
- **What this means for BLACKBOX (facts for counsel).** BLACKBOX is a commercial product with a secrets vault, offered hosted (SaaS) and embedded (self-hosted bundle). That is the use the grant excludes, *if* counsel considers BLACKBOX's vault feature to "compete with" HashiCorp's paid versions.
  - `registry.md` already records "Vault ≥1.15 is BSL (rejected for bundling)".
- **OpenBao.** OpenBao is the Linux Foundation fork of the last MPL-2.0 Vault code and is licensed **MPL-2.0** (https://github.com/openbao/openbao, licence API: MPL-2.0, 2026-11-29). It is the candidate in ADR-0005 and ADR-0007-vault (proposed).
  - MPL-2.0 obligations are file-level (§3 of https://www.mozilla.org/en-US/MPL/2.0/): modified MPL files stay MPL, and source must be available to recipients of the executable.
  - Running OpenBao unmodified as a separate service and shipping its unmodified official image has light obligations: notices plus a source pointer. Counsel should confirm.
- **Rule proposed for engineering:**
  - Never import `github.com/hashicorp/vault` or its BSL-licensed modules.
  - If any `github.com/hashicorp/*` Go module is considered (some, such as client libraries, may still be MPL-2.0), check that module's own `LICENSE` at the pinned version before use.
  - `vaultrs` (Rust client, planned in secrets-architecture O6) needs its licence checked before adoption.

## 4. MinIO (AGPL-3.0)
- **Not used on any scanned branch** (no references in code, manifests or scripts). ADR-0002 (proposed) rejects MinIO CE for maintenance and security reasons (archived repo; fixes only in proprietary AIStor), not only for its licence.
- **Status checked 2026-11-29:** `minio/minio` licence API `AGPL-3.0`, `archived: true`.
- **If it were used:** AGPL-3.0 §13 (https://www.gnu.org/licenses/agpl-3.0.html#section13) requires offering the Corresponding Source to users who interact with a *modified* version over a network.
  - Running an unmodified MinIO as a separate service is commonly read as lower risk. Bundling or modifying it is not. Counsel's view would be needed. Moot while it is not used.
- **The test stack uses RustFS 1.0.6 (Apache-2.0).** The licence is permissive. The CLA and governance question is OPEN-010.

## 5. Gaps in this scan
- Declared SPDX metadata (Rust, npm) was not compared with the actual licence files. Vendored C code inside crates (for example `ring`'s BoringSSL-derived parts under ISC/OpenSSL-style terms) can carry additional notice duties.
- The Go text-match heuristic can misclassify dual-licensed modules or ones with unusual licence files. 0 modules came back unclassified.
- System libraries linked at runtime were not scanned: WebKitGTK (LGPL) on Linux, WebView2 on Windows, platform frameworks.
- Container image contents (OS packages) were not scanned.
- Proposal: add `cargo deny check licenses` and a Go licence check in CI (SUPPLY track; E2EE-T6 already plans `cargo deny`).

## 6. Decisions required from a human
- **D-L1 (counsel):** confirm that the MPL-2.0 crates in the desktop binary and UniFFI (mobile, planned) are acceptable, and how source availability will be met (`commercial-distribution.md` §2).
- **D-L2 (counsel + product owner):** confirm that HashiCorp Vault (BSL) is excluded from all distributions and hosted offerings, and that OpenBao MPL-2.0 is acceptable for SaaS and self-hosted bundles.
- **D-L3 (counsel):** confirm the treatment of dev-only MPL tools (`lightningcss`) and of test-only images (RustFS, PostgreSQL) that are never distributed.
- **D-L4 (product owner):** approve adding licence checks as CI gates. This is a CI change, not a branch-protection change.
- **D-L5 (counsel):** answer OPEN-010 (RustFS CLA) before RustFS appears in any shipped bundle.
