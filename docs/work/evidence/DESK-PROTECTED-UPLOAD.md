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

## Re-review round (orchestrator re-review @bb82f01)

| # | Finding | Fix | Test (mutation) |
|---|---|---|---|
| 1 | one company's error aborted the whole catalog | a failed `GET /v1/assets` for one company keeps that company in the catalog with a `notice` (contract code, shown as "Documents of this company could not be listed: …"); the others are listed; only AUTH_REQUIRED is global (sign in again) | `TestCatalogIsolatesOneCompanysFailure` (MISO old abort → KILLED); vitest notice test; **real control API**: `TestPoolDesktopCatalogAgainstControl` (services/control, integration: TLS, DPoP required, PostgreSQL + ledger) runs the helper's real `catalog()` as owner, auditor and guest (the guest also a member of a second company) and compares every company and document with the server's own `/v1/me` + `GET /v1/assets` answers → PASS. Observed on main today: the owner sees both documents; the auditor and the guest in acme get `ACCESS_DENIED` from `/v1/assets` and are shown a per-company notice; the guest's second company (member) is listed — the Data Pool agent is changing guest listing |
| 2 | CA could change after confirmation | `settings.json` stores the confirmed CA SHA-256 (`ca_sha256`); on every start `Settings::load_vetted` runs `bbhelper ca-check` again and requires the same fingerprint; otherwise the app starts on the settings screen | `load_revets_the_ca_fingerprint` (MFP fingerprint ignored → KILLED) |
| 3 | dialog flooding | `SaveGate`: one confirmation at a time ("busy"), and after each refusal a pause of 2^n s (max 64 s) ("rate_limited"); reset on acceptance | `settings_dialogs_are_one_at_a_time_and_back_off` (MGATE → KILLED) |
| 4 | redirects in SDK / OAuth | OAuth token exchange (PKCE code exchange and client credentials): `CheckRedirect → ErrUseLastResponse` on the DPoP client. OpenTDF SDK: its HTTP client is `httputil.SafeHTTPClient()` (selected by `sdk.WithInsecurePlaintextConn`, which in v0.36.0 sets `CheckRedirect: preventRedirectCheck`) — it already never follows redirects; no change | `TestTokenRequestsDoNotFollowRedirects` (MTOK → KILLED); SDK: source-verified (sdk@v0.36.0/httputil/http.go), not tested here |
| 5 | step-up answered during a streaming PUT | the reserve (`POST …/uploads`) handles a step-up challenge (re-login with the same device key, then reserve again); a PUT that fails with a transport error (server closed the connection, e.g. a 401 mid-body) is retried ONCE with a fresh proof, so a step-up answer then arrives as a response | `TestStepUpAtReserveAndPutHangUp` (MRS reserve step-up ignored → KILLED; MPUT no retry → KILLED; persistent hang-up still fails) |

Also: `transportCode` reports OFFLINE only for real network failures (`*url.Error`); a local failure (e.g. a DPoP proof that cannot be made) is INTERNAL (found by the real-control test: a key without `alg` showed up as OFFLINE).

## Round 3 (orchestrator re-review: Lows)

| # | Finding | Fix | Test (mutation) |
|---|---|---|---|
| 1 | PUT retry after a hang-up could hit 409 though the first PUT was stored | a 409 on the retried PUT (`CONFLICT`) triggers `GET /v1/assets/{id}/versions`; success only if the reserved `seq` is listed `available` with exactly our ciphertext SHA-256; otherwise the new code `UPLOAD_UNCONFIRMED` ("check the versions before uploading again"). The helper never re-reserves or re-uploads by itself | `TestPutRetryConflictConfirmsFromTheVersionList` (one reserve only; foreign digest → UPLOAD_UNCONFIRMED). MCONF409 digest check removed → KILLED; MCONFOK unconfirmed reported as success → KILLED |
| 2 | 60 s total timeout on PUT/download | PUT and download run without the client-wide timeout, bounded by the server's transfer window (15 min overall) and an idle timeout (60 s without a byte moving, tracked on the request body and the response body) | `TestTransferAbortsWhenIdle`: a stalled download fails, a slow but steadily progressing one (longer than the idle span) completes. MIDLE idle abort disabled → KILLED; MIDLEDL2 download progress not tracked → KILLED. Upload-side progress tracking is not covered by a mutation-killing test (small test bodies are buffered by the transport) |
| 3 | helper used whatever file BB_CA_FILE named | the viewer passes the confirmed fingerprint as `BB_CA_SHA256`; on every run the helper re-checks the file (one self-signed CA, same SHA-256) and installs **that parsed certificate** as the only root (no second read of the file); mismatch → configuration error (viewer: DEPENDENCY_UNAVAILABLE) | `TestConfigRechecksTheConfirmedCA` (MCASHA fingerprint ignored → KILLED); `helper_env_pins_the_ca_and_names_every_endpoint` (MCASHAENV env not passed → KILLED) |
| 4 | `can_open` on catalog items | passed through helper → viewer when the server sends it (absent stays absent); `can_open: false` disables "Open latest" (with a tooltip). The server still decides at download/KAS | Go catalog test (MCANOPEN → KILLED), `data_pool_catalog_upload_and_remote_open` (MCANOPENRS → KILLED), vitest (MCANOPENTS → KILLED) |

New viewer reason codes (fixed copy in `reasons.ts`): `UPLOAD_UNCONFIRMED`, `CONFLICT`.

## Round 4 (orchestrator review: idle timer while the server works)

| # | Finding | Fix | Test (mutation) |
|---|---|---|---|
| Low | the 60 s idle timer could fire while the server legitimately works (upload: after the last byte the server validates, stores and publishes; download: the server hashes the object before the first byte) | the idle timer runs only while bytes are flowing: from the first request-body byte until its last byte (counted against Content-Length, not EOF), and from the response headers on while the body is read. Before the request body, after its last byte and until the response headers arrive, only the 15-min transfer window applies | `TestUploadWaitsForTheServerAfterTheLastByte` (server works 0.9 s after the full body, idle 0.3 s → upload succeeds), `TestTransferAbortsWhenIdle` (download prepared 0.7 s before headers → succeeds; stall mid-body → aborted; headers then no body byte → aborted; slow steady body → completes). MHEAD1 timer runs regardless of flow → KILLED; MHEAD2 request body never marks "done" → KILLED; MHEAD3 first SURVIVED (the stall mock lacked `X-BB-SHA256`, so the download failed on the missing digest before reading the body), mock fixed and headers-only stall test added → MHEAD3c KILLED; MIDLE, MIDLEDL2 still KILLED |

## CI fix: DESKTOP-03 forensic run on Windows (helper never invoked)

Cause: since this branch, the real app runs the helper only when it is configured (a complete `BB_*` environment or vetted saved settings); unconfigured, it shows the settings screen and every open fails closed without invoking the helper. The DESKTOP-03 script launched the viewer with no configuration, so the test-double helper never ran and wrote no receipt (main still ran the helper unconditionally). Fix: the script gives the viewer a complete development `BB_*` environment (placeholders; the test double ignores them) and prints the viewer events before checking the receipt. The forensic checks are unchanged. The selection is now `select_helper_config` with `helper_runs_only_when_configured` (MUNCONF unconfigured app runs the helper → KILLED).

## Review thread: catalog paging (datapool.go `catalog()`)

| Finding | Fix | Test (mutation) |
|---|---|---|
| `catalog()` read only the first page (`limit=100`) and ignored `next_cursor`; documents past 100 were missing, and the native `in_catalog` check then refused opening/uploading them | owners/admins/members follow `next_cursor` (opaque, URL-escaped, ≤ 1024 chars, a repeated cursor stops) for at most 50 pages (5000 documents per company); more → the company keeps what was listed plus the notice `CATALOG_TRUNCATED` ("Only the first N documents of this company are shown."). Guests/auditors never send a cursor (the server refuses it with INVALID_REQUEST and returns one capped list); a `next_cursor` in their answer only sets the notice. The guest listing on pool/protected-upload sends no "more" signal (`total` = items returned, cap 200 candidates), so a guest truncation there is not detectable by the client. The viewer kept only 200 documents per company: now 5000 (`MAX_CATALOG_ASSETS`), more → `CATALOG_TRUNCATED` | `TestCatalogFollowsCursorsBounded` (3 pages → 300; 51 pages → 5000 + notice; guest with next_cursor → 1 + notice, no cursor sent). MCUR1 no cursor follow → KILLED; MCUR2 guest paged → KILLED; MCUR3 page bound removed → KILLED. `catalog_keeps_up_to_the_helper_cap_and_flags_more` (MCAP200 old 200 cap → KILLED; MCUTNOTE → KILLED); vitest truncation notice (MTRUNCUI → KILLED). **Real control API**: `TestPoolDesktopCatalogAgainstControl` now creates 103 documents in one company; the owner's catalog through the helper must contain all 103 (two pages) and equal the server's own paged listing → PASS; MCUR1-REAL (no cursor follow) → KILLED ("got 100") |
