# DOCS-01 evidence: crypto inventory and agility (H), mobile plan (I), legal research, review package

- Date: 2026-11-29. Author: Claude agent (documentation/research track). Review: **none** (needs AI review, then human).
- Status: **RESEARCHED** (inventory, legal) · **DESIGNED** (ADR-0013, ADR-0014, mobile plan). Documents only: no code, tests, CI or security configuration changed.

## Delivered
| Artefact | Path |
|---|---|
| Crypto inventory (C-01..C-64, DOC-F-2..F-8) | `docs/security/crypto-inventory.md` |
| Crypto agility ADR (proposed) | `docs/adr/0013-crypto-agility.md` |
| Noise/snow note (IKpsk1 vs IKpsk2) | `docs/security/noise-snow-assessment.md` |
| Mobile ADR (proposed) and plan | `docs/adr/0014-mobile-architecture.md`, `docs/architecture/mobile.md` |
| Legal research (not legal advice) | `docs/legal/opentdf-patents.md`, `docs/legal/bsl-dependencies.md`, `docs/legal/commercial-distribution.md` |
| Human review index | `docs/security/review-package/README.md` |

## Commands actually run (2026-11-29, macOS arm64)
```sh
git fetch origin
# each open branch exported for reading
git archive origin/<branch> | tar -x -C <scratch>/<branch>
# Go licence scan, per module root (Go 1.27.4, GOFLAGS=-mod=mod)
go mod download -json all   # then the licence file of each module classified by text match
#   services/bbhelper (#14): 78 modules: 36 Apache-2.0, 20 BSD, 16 MIT, 3 ISC, 3 BSD-3-Clause-Clear
#   root (#8): 59 modules: 28 Apache-2.0, 17 BSD, 13 MIT, 1 ISC;  root (#14): 55 modules
# Rust licence scan (Rust 1.100.1)
cargo metadata --format-version 1 --locked
#   crates/e2ee-proto (#12): 72 packages, no copyleft-only licence
#   apps/desktop/src-tauri (#6): 458 packages, 7 MPL-2.0 (cssparser x2, cssparser-macros, dtoa-short, selectors x2, option-ext)
cargo tree --locked -i ring -e features      # crates/e2ee-proto: ring 0.17.14 <- snow 0.10.0 (non-optional)
# npm: license field of apps/desktop/package-lock.json: 3 runtime packages (Apache-2.0, Apache-2.0 OR MIT, MIT); lightningcss MPL-2.0 dev-only
# OpenTDF org facts
gh api -X GET search/repositories -f q='org:opentdf'           # 11 repos; code repos BSD-3-Clause-Clear, docs CC-BY-4.0; no iOS/Kotlin SDK repo
gh api repos/opentdf/<repo>/contents                            # no PATENTS file in any repo root
gh api -X GET search/code -f q='patent org:opentdf'             # 11 hits, all LICENSE files
gh api repos/{mozilla/uniffi-rs,openid/AppAuth-iOS,openid/AppAuth-Android,openbao/openbao,rustfs/rustfs,minio/minio,hashicorp/vault}
#   MPL-2.0, Apache-2.0, Apache-2.0, MPL-2.0, Apache-2.0, AGPL-3.0 (archived), NOASSERTION
grep -rliE 'minio|hashicorp' (code and manifests, all branches)  # no matches
```
Web pages read: snow README, Virtru IP page, HashiCorp BSL page and BIS mass-market page. The URLs are cited in the documents.

## Pre-commit check
The personal-data grep from the agent brief was run on the staged diff. Its only match was the line quoting the grep pattern itself; that line was removed in a follow-up commit (see the PR body).

## Not done / limitations
- No test was re-run for the review-package evidence index. Its results are quoted from each PR's own evidence files.
- Licence identification is heuristic (declared SPDX for Rust/npm, text match for Go). Container image contents and system libraries were not scanned.
- `docs/security/opentdf-sha1.md` is owned by another agent; it is referenced, not written here.
- Apple's export-compliance page could not be machine-read. A human must read it.
- Export-control rules in non-US jurisdictions were not researched in detail.
- There are no mutation tests: this PR makes no security claim that code enforces.
