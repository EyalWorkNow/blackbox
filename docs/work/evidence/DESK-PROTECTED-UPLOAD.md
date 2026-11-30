# DESK-PROTECTED-UPLOAD evidence: upload from the desktop app + real macOS build

- Date: 2026-11-30 · Author: Claude (workstream C) · Branch `desk/protected-upload` from main `ca0e6c9`
- Evidence level: **UNIT_TESTED** (Go client against a mock control API that verifies every DPoP proof; Rust
  helper plumbing with the fake helper; vitest views; IPC ACL). **Not** INTEGRATION_TESTED: the upload/download
  endpoints (`pool/protected-upload`) were not available, and no Keycloak stack was run (orchestrator rule).
  Personal-data pre-commit check: clean.

## What was built

| Item | Status |
|---|---|
| `bbhelper catalog` — `GET /v1/me`, then `GET /v1/assets` per owner/admin tenant (X-BB-Tenant), active assets only | UNIT_TESTED |
| `bbhelper upload --tenant --asset --file` — asset record from the server (classification), PDF check, **streamed file → TDF encryption → memory** (no temp file), `POST /v1/assets/{id}/uploads` {size_bytes, sha256, format:"tdf3-zip"}, `upload_url` must be `{control}/v1/uploads/{upload_id}`, `max_bytes` enforced, `PUT` (`application/vnd.blackbox+tdf`); on `401 insufficient_user_authentication` a step-up login (`prompt=login`, `max_age=0`, `acr_values` from the challenge, same device key) and ONE retry | UNIT_TESTED (mock API) |
| `bbhelper open --tenant --asset` — `GET /v1/assets/{id}/versions/latest/content` into memory (≤ 80 MiB), validated with the same profile checks as a local file, container tenant/asset must equal the requested ones, then the unchanged key-release path | UNIT_TESTED (download); decrypt path unchanged |
| Every control API call: `Authorization: DPoP <token>` + DPoP proof over method + URL (no query), signed by the device key | UNIT_TESTED (mock verifies each proof) |
| Viewer: *Upload protected document* / *Open from Data Pool* (catalog view), native PDF picker (path never reaches the WebView), upload result view; commands `load_catalog`, `upload_document`, `open_remote` accept only (tenant, asset) pairs from the catalog the native side loaded | UNIT_TESTED (ipc_acl, isolation, vitest) |
| Login-URL policy: step-up parameters allowed only with pinned values (`prompt=login`, `max_age=0`, `acr_values` charset) | UNIT_TESTED |
| First-run settings screen + `settings.json` (public config only, 0600, unknown fields refused, CA path only via native picker), helper environment from settings; `BB_*` environment still wins (dev) | UNIT_TESTED |
| Real macOS app (`tauri build`, aarch64, `.app` + `.dmg`, ad-hoc signed, real bbhelper sidecar, `.blackbox` association) + `apps/desktop/scripts/build-macos-dev.sh` + `docs/product/desktop-macos-dev-build.md` | BUILT locally (see below) |

## Commands and results (macOS arm64, load ~5)

```
make lint -> rc 0 · make test -> rc 0 · make ent-build -> ok (incl. services/bbhelper 10.3 s with the new tests)
cd services/bbhelper && go test -race -run 'TestCatalog|TestUpload|TestDownload' . -> ok
cd apps/desktop && npx vitest run -> Tests 49 passed (49)
cd apps/desktop/src-tauri && cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings -> 0 findings
cargo test (lib 47, capabilities 7, device_product 8, ipc_acl 8, login_session 7, denied_open 6) -> all ok
bash apps/desktop/scripts/build-macos-dev.sh <BLACKBOX-DELIVERY/DESKTOP-BUILD>
  Finished 2 bundles: BLACKBOX Viewer.app (46.33 MiB), BLACKBOX Viewer_0.1.0_aarch64.dmg (17.24 MiB)
  Identifier=dev.blackbox.viewer · Format=app bundle with Mach-O thin (arm64)
  CodeDirectory flags=0x10002(adhoc,runtime) · Signature=adhoc
  .blackbox is registered (CFBundleDocumentTypes)
  Gatekeeper: REJECTED (expected: ad-hoc, not notarized)
SHA256SUMS:
  aff9bf55efc193f749642556914fb80d9970b91b09d838bc9f9eb489ab0c7c86  BLACKBOX Viewer_0.1.0_aarch64.dmg
  94031ec105e6066d53c12a6be940137e0cd63fd333945850b0eca27348e029a9  BLACKBOX Viewer.app/Contents/MacOS/blackbox-viewer
  2faddb2f2675c21953cbce98b7dd6f32cb1aacb974b4245fcf85b0a1eac131de  BLACKBOX Viewer.app/Contents/MacOS/bbhelper
Smoke launch of the release binary (8 s, no settings yet): "bbviewer: capture active", no crash.
```

## Mutations (each applied, test run, restored, re-run PASS)

| ID | Mutation | Result |
|---|---|---|
| MUP1 | control API calls with `Bearer` and no DPoP proof | KILLED (mock rejects; catalog/upload/step-up tests fail) |
| MUP2 | plaintext copied to a temp file before encryption | KILLED `datapool_test.go:191: files written to TMPDIR: [- bbupload-…]` |
| MUP3 | any `upload_url` accepted | KILLED (the PUT went to `evil.example`, test expects refusal before any request) |
| MUP4 | encryption bypassed (plaintext uploaded) | KILLED (`plaintext reached the server`) |

## Limits / open

1. The Data Pool endpoints are tested against a mock of the shapes given by the orchestrator (B, C, E); the real
   implementation (`pool/protected-upload`) may differ (error bodies, step-up challenge, `upload_url` form). The
   control service on main is Bearer-only today; the upload path sends `Authorization: DPoP` as required.
2. Control-API tokens: the desktop's IdP token must carry the control API audience (bb-control) in addition to the
   gateway; that is IdP/client configuration, not changed here.
3. The encrypted container (≤ 64 MiB plaintext) is held in memory; the SDK reads the PDF from the user's file.
4. The macOS app is ad-hoc signed only (Gatekeeper workaround in `docs/product/desktop-macos-dev-build.md`);
   no Windows/Linux installer was built in this round.
5. The catalog shows tenants where the user is owner/admin (from `/v1/me`); upload authorization is the server's.

## Review round (orchestrator review of the upload feature)

| # | Finding | Fix | Test (mutation) |
|---|---|---|---|
| 4 MED | `save_settings` could repoint endpoints / CA without the user noticing | every save shows a **native** yes/no dialog (rfd/NSAlert) with all endpoints (changed ones old → new) and the CA subject + SHA-256; declined → nothing saved. The CA is vetted by `bbhelper ca-check` at pick time and again at save: exactly one PEM block, a self-signed CA (basic constraints), and NOT verifiable against the OS trust store (public roots refused); the fingerprint is shown in the settings screen | `settings_need_a_vetted_ca_and_native_confirmation` (MCONF dialog bypassed → KILLED), `settings_confirmation_shows_old_to_new_and_the_ca_fingerprint`, `TestCACheck` (MCA bundle accepted → KILLED; MCA2 system-trusted accepted → KILLED) |
| 7 LOW | download digest | `X-BB-SHA256` required (64 hex) and compared with the downloaded bytes before validation/opening; absent → DEPENDENCY_UNAVAILABLE, mismatch → INVALID_REQUEST | `TestDownloadVerifiesTheStatedDigest` (MD7 comparison removed → KILLED) |
| 8 LOW | redirects | every helper HTTP client (control API, upload, download, capability, enrollment) uses `CheckRedirect → ErrUseLastResponse`; a 3xx is refused | `TestClientDoesNotFollowRedirects` (MD8 → KILLED) |
| guests | Open from Data Pool for members/guests | catalog lists every membership (owner, admin, member, auditor, guest) with `GET /v1/assets` (the server's view predicate); Upload offered and accepted natively only for owner/admin entries; Open for all | `TestCatalogListsViewableActiveAssetsPerRole`, `upload_is_refused_for_view_only_catalog_entries` (MROLE native role check removed → first SURVIVED (no test), test added, MROLE2 → KILLED), vitest role test |

Not done: KAS public-key TOFU pinning (optional in the review).
