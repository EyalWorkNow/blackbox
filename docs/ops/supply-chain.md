# Supply chain

Policy source: `docs/plan/MASTER_DIRECTIVE.md` (dependencies: pinning, SBOM, SCA; releases: provenance),
ADR-0001 §6 (new versions ≥ 14 days old unless a security-patch exception is recorded). Nothing here relaxes
that rule. Exceptions are listed explicitly: `golang.org/x/vuln` v1.10.0 (2026-11-17) is pinned in the root `go.mod` `tool` block on main (not changed here) and is 13 days old on 2026-11-30; the new CI step for `services/bbhelper` pins **v1.9.0** (2026-10-11) until v1.10.0 is eligible on 2026-12-01. Every other tool version added here was ≥ 14 days old on 2026-11-30.

## Pinning — current state (audited 2026-11-30)
| Ecosystem | Pin | Verified by |
|---|---|---|
| Go modules | `go.mod` + `go.sum` (root, `services/bbhelper`); Go toolchain `go 1.27.4` | `go mod verify` in CI |
| Rust crates | `Cargo.lock` (`crates/e2ee-proto`, `apps/desktop/src-tauri`); toolchain `rust-toolchain.toml` 1.100.1 | `cargo … --locked` in CI |
| npm | `apps/desktop/package-lock.json`, `.npmrc save-exact=true ignore-scripts=true` | `npm ci` |
| GitHub Actions | every `uses:` pinned to a 40-hex commit SHA (43 entries) | `infra/ops/workflow-audit.rb` (CI job `supply-chain`) |
| Container images (CI, Makefile, dev compose) | tag + multi-arch index digest. **Fixed in this change:** `postgres:18.7-bookworm` and `rustfs/rustfs:1.0.6` in `Makefile` (`PG_IMAGE`, `S3_IMAGE`, `secrets-broker-it`) and `ci.yml` (service + `docker run`) were tag-only | `workflow-audit.rb` (CI); Makefile by review |
| Go tools run in CI | `go run module@vX.Y.Z` (gitleaks v8.30.1, cyclonedx-gomod v1.12.0), verified against the Go checksum database; `go tool staticcheck/govulncheck` pinned in `go.mod` | Go module system |
| Cargo tools run in CI | `cargo install --locked --version` (cargo-audit 0.22.2, cargo-cyclonedx 0.5.10) | cargo |

Digests: `postgres:18.7-bookworm@sha256:e742a2668255221388004f3a42b6150a2103f5054ab3a4a93ae9e4f01e551c35`,
`rustfs/rustfs:1.0.6@sha256:ee717072290bec9b11abfc0365f8310b00df1cd9b3639943edae47bdef05044a`
(index digests resolved with `docker buildx imagetools inspect`, 2026-11-30).
The CI step that exposes `pg_dump` now finds the service container by its published port
(`docker ps --filter publish=5432`), because an image pulled by digest has no tag for `ancestor=` to match.

## SBOM (CycloneDX JSON, one per artifact, CI artifact `sbom-cyclonedx`, never committed)
| Artifact | Generator |
|---|---|
| `control`, `bbkasdecide`, `bbauditverify`, `bbhelper`, `bbkasgw` | `cyclonedx-gomod bin -json -licenses` on the built binary (module list from the binary's build info) |
| desktop frontend | `npm sbom --sbom-format cyclonedx --package-lock-only` (npm 10+) |
| `e2ee-proto`, desktop Tauri app | `cargo cyclonedx --format json` |
`docs/release/sbom-go-modules.txt` (committed, FOUND track) remains a human-readable module list.
Local run (2026-11-30): control SBOM 21 components, desktop npm SBOM 122 components (evidence OPS.md).
Not run locally: the cargo SBOMs (no Rust toolchain on the workstation; CI only).

## License compliance
`python3 -I infra/ops/license-check.py <sbom>...` — DENY (exit 1): GPL/AGPL/SSPL/BUSL/Elastic/Commons-Clause
(LGPL and anything unknown → REVIEW, printed, needs a human; the script never waives). Expressions: `A OR B`
passes if any alternative passes. Local result: 143 components, 0 denied, 0 review (Go + npm). CI result (all artifacts incl. cargo): 633 components, 0 denied, 4 REVIEW — OpenTDF `lib/ocrypto`, `protocol/go`, `sdk` under `BSD-3-Clause-Clear` (no patent grant; OPEN-008). Mutation:
injecting `AGPL-3.0-only` into one npm component → `DENY … license check: 122 components, 1 denied` exit 1.
OpenTDF patents and BSL notes: `docs/legal/`. This is an aid, not legal clearance (OPEN-008 unchanged).

## Vulnerability scanning
| Scope | Tool | Where |
|---|---|---|
| Go (root module) | `govulncheck` (`make vuln`) | CI `go` job (existing) |
| Desktop Rust | `cargo audit` 0.22.2 | CI `desktop-linux` (existing) |
| `crates/e2ee-proto` (non-shipped prototype) | `cargo audit` 0.22.2 via `infra/ops/cargo-audit-scoped.sh` | RUSTSEC-2026-0387 fixed (p256 0.14.0). RUSTSEC-2026-0620 (curve25519-dalek 4.1.3): unreachable, **time-boxed exception** in `infra/ops/audit-exceptions.txt`, expires 2026-12-13, CI fails from 2026-12-14; expiry must be a valid `YYYY-MM-DD` at most 30 days ahead (no "never", no far future); isolation re-checked every run and refused if a shipped `Cargo.lock`/`Cargo.toml` is missing. Triage: `docs/security/e2ee-proto-advisories.md` |
| Desktop app (shipped) | `cargo audit` 0.22.2, **no exceptions** (desktop-linux job + `cargo-audit-scoped.sh apps/desktop/src-tauri`) | exception entries for it are refused |
| Desktop npm | `npm audit --package-lock-only --audit-level=high` | **added**: CI `supply-chain` (local: 0 vulnerabilities) |
| `services/bbhelper` Go module (desktop helper + KAS gateway) | `govulncheck` v1.9.0 (v1.10.0 eligible 2026-12-01) | **added**: CI `supply-chain`. It found 5 reachable `golang.org/x/net` v0.58.0 HTTP/2 advisories (GO-2026-6617, -6612, -6611, -6610, -6603; fixed in v0.60.0, released 2026-10-08). **Fixed here** by bumping `golang.org/x/net` to v0.60.0 (+ `x/crypto` v0.57.0, `x/sys` v0.48.0, `x/text` v0.42.0, all ≥ 14 days old); rescan: "Your code is affected by 0 vulnerabilities" |
| Container images | no image scanner (Trivy/Grype) | gap OPS-S2 |

## Provenance
`release-desktop.yml` gains job `attest` (needs both signing jobs): downloads the SIGNED artifacts and runs
`actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8` (v4.2.2, 2026-08-06). Only that job
has `id-token: write` + `attestations: write`; no environment, no secrets, no build code (release invariants
checker still passes). Verify: `gh attestation verify BLACKBOX-Viewer-macos.zip --repo EyalWorkNow/blackbox`.
Status: IMPLEMENTED, **not executed** (runs only on a `desktop-v*` tag, which needs the human release setup).
Server binaries have no release workflow yet, so no provenance (gap OPS-S3).

## Reproducible builds
`infra/ops/repro-build.sh`: two `git archive HEAD` trees at different paths, empty `GOCACHE`s,
`-trimpath -buildvcs=false`, `CGO_ENABLED=0` → identical SHA-256 for `control`, `bbkasdecide`,
`bbauditverify`, `bbhelper`, `bbkasgw` (local + CI job `supply-chain`). Mutation: without `-trimpath` the two
builds differ (embedded paths). Go embeds no timestamps; `SOURCE_DATE_EPOCH` is irrelevant for these binaries.
Desktop (Tauri/MSI/.app) reproducibility: not evaluated (gap OPS-S4).

## Workflow permissions (least privilege) — audit result
| Workflow | Top level | Job-level additions |
|---|---|---|
| `ci.yml` | `contents: read` | none |
| `release-desktop.yml` | `contents: read` | `attest`: `id-token: write`, `attestations: write` (allow-listed in `workflow-audit.rb`) |
Every checkout uses `persist-credentials: false`. `pull_request` CI references no secrets
(`apps/desktop/scripts/check-release-workflow.rb`).

## Required HUMAN settings (not changed by this workstream; to be configured by a repository admin)
Step-by-step click-paths and `gh api` commands: `docs/ops/github-owner-setup.md`.
1. **Branch protection on `main`** (or a ruleset): require PR, ≥ 1 approving review from someone other than
   the author, dismiss stale approvals, require status check `ci-ok`, require branches up to date, block force
   pushes and deletions, include administrators. Decide whether `supply-chain` becomes required (it is not in
   `ci-ok` on purpose).
2. **Tag ruleset for `desktop-v*`**: only release managers may create; block update and deletion; require
   signed tags if adopted.
3. **Environment `desktop-release`**: required reviewers (≥ 1, not the person who pushed the tag), prevent
   self-review, deployment branches/tags limited to `desktop-v*`, environment-scoped secrets only
   (code-signing.md §Release environment).
4. **Actions settings**: default `GITHUB_TOKEN` permission = read; disallow Actions from creating/approving PRs;
   allow only actions pinned by SHA from an allow list if the plan supports it.
5. **Dependabot / security**: enable Dependabot alerts and security updates (version updates already gated by
   the 14-day rule), secret scanning push protection.
6. **Artifact attestations**: no setting needed for a public repository; verify after the first release.
