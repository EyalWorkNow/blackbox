# DESKTOP evidence: real decrypt path, OS-keystore session, macOS CI, signing prep

- Date: 2026-11-30 · Author: Claude (workstream D, desktop & platforms) · Branch `desk/real-decrypt` (on `main`
  after PR #6 and #14) · PR #19 (draft)
- Evidence level: **INTEGRATION_TESTED on macOS arm64 against the local OpenTDF dev stack** (decrypt path,
  keystore, revocation, leakage scans); **UNIT_TESTED in CI on macOS 15, Windows 2025, Ubuntu 24.04**.
  Not E2E-tested on a real Windows or Linux desktop. Not HUMAN_REVIEWED. Personal-data pre-commit check: clean.

## Status per item

| # | Item | Status |
|---|---|---|
| 1 | macOS CI (`desktop-macos`, macos-15) + real helper in all desktop jobs | UNIT_TESTED (CI run 46314957057: all 8 jobs success) |
| 2 | Stub replaced: viewer → real `bbhelper` → PKCE login (system browser, loopback) → KAS via gateway | INTEGRATION_TESTED (macOS) |
| 3 | Session (DPoP-bound token + DPoP key) only in OS keystore (`keyring` 4.2.0) | INTEGRATION_TESTED macOS Keychain; Windows/Linux stores not exercised |
| 4 | Plaintext leakage investigation + tests | INTEGRATION_TESTED (macOS) / analysed (Win/Linux) — `docs/security/desktop-plaintext-leakage.md` |
| 5 | Real E2E upload → login → decrypt → revoke → denied | INTEGRATION_TESTED (macOS, this machine) |
| 6 | Code-signing prep (codesign/notarytool, Authenticode/Trusted Signing), NE doc | IMPLEMENTED (gated; skip path + ad-hoc dry run tested) — `docs/ops/code-signing.md`, `docs/ops/apple-network-extension.md` |

## Design (what changed)

- `apps/desktop/bbhelper-stub` removed; `scripts/stage-helper.sh` builds `services/bbhelper` (Go, OpenTDF SDK
  0.36) as the Tauri sidecar on every platform.
- Viewer (`src-tauri/src/helper.rs`, `session.rs`): runs `bbhelper open --file <p> --session-stdin`; writes the
  cached session (or nothing) to stdin; reads stderr **only** to find one `BB_LOGIN_URL` line, opened in the
  system browser (`webbrowser` crate) iff `valid_login_url` holds (https, exactly `BB_AUTH_ENDPOINT`,
  `response_type=code`, `code_challenge_method=S256`, ≥43-char challenge, state, redirect
  `http://127.0.0.1:<port>/callback`); everything else on stderr is discarded. A session returned in the
  result is validated (exactly `dpop_jwk` with private `d`, `access_token`, `expires_at`) and stored in the OS
  keystore; `AUTH_REQUIRED` clears it. No file fallback.
- Helper (`services/bbhelper/session.go`, `main.go`): with `--session-stdin` reuses a session that is not within
  30 s of expiry and carries an EC private key; otherwise logs in (unchanged PKCE code) and returns the new
  session. If the server answers `AUTH_REQUIRED` to a reused session it logs in once and retries.
- **Authorization is never client-side**: possession of a session only authenticates; each open is a KAS rewrap
  decided by the gateway + control plane (E2E-5).
- IPC allowlist unchanged: `get_state`, `take_document`, `pick_file` (+ event listen/unlisten). No new
  commands, plugins or capabilities; the WebView never sees the login URL, token or path.
- Core dumps off in viewer and helper (`RLIMIT_CORE` 0/0; Linux `PR_SET_DUMPABLE` 0).

## Commands

```
# local real E2E (macOS; Docker/Colima; ports 56500-56599, containers bb-d-*)
cd apps/desktop && bash scripts/e2e-real.sh
# unit/contract
cd services/bbhelper && go vet ./... && go test -count=1 ./...
cd apps/desktop && npm test && bash scripts/stage-helper.sh && (cd src-tauri && cargo test --locked && cargo clippy --locked --all-targets -- -D warnings)
```

## Observed output — real E2E, macOS arm64 (verbatim excerpt, paths redacted to $TMPDIR/$HOME, 2026-11-30)

```
[e2e] upload: protect a synthetic PDF with a unique plaintext marker (alice logs in via PKCE)
{"asset_id":"405682c4-0f44-42da-903a-45448e54b9e2","result":"protected","version_id":"c9d8293e-c81e-4c67-8db6-157cddc8a6a7"}
  plaintext sha256=fd374d3a7b1ddf7fdbe41333ed0a2308f513699a08513ce3e78e6c208eb5c36b; container 3000 bytes
  marker not present in the container bytes (encrypted)
=== E2E-1: alice opens (no cached session -> browser login, PKCE)
    outcome: allow mime=application/pdf bytes=224 sha256=fd374d3a7b1ddf7fdbe41333ed0a2308f513699a08513ce3e78e6c208eb5c36b
    PASS [1] allow, plaintext sha256 equals the original
    PASS [1] system-browser opener called 1 time(s) with a policy-checked URL
    PASS [1] session stored in the OS keystore (service dev.blackbox.viewer.session.e2e-59789)
=== E2E-2: alice opens again (cached session from the keystore, no browser)
    PASS [2] allow
    PASS [2] no second browser login
=== E2E-3: bob (authenticated, no grant) opens -> KAS decision denies
    outcome: deny reason=ACCESS_DENIED
    PASS [3] bob logged in (authn ok); denial came from the server
=== E2E-4: revoke alice's grant (control plane, revocation ledger)
    bbent-admin: revoke tenant=a1a1a1a1-0000-4000-8000-00000000000a grant=ccda0f14-… -> {"result":"change"}
=== E2E-5: alice opens after revocation, still holding a valid cached session
    outcome: deny reason=ACCESS_DENIED
    PASS [5] client-side session was reused; the denial is the server's KAS decision
=== E2E-6: leakage checks
    PASS [6a] plaintext marker never appeared under $TMPDIR/…/tmp during any open (91960 full scans while helper ran); hits=[]
    PASS [6b] no plaintext, access token or DPoP private key in any file of the run dir incl. audit logs (5 files); hits=[]
=== E2E-7: cleanup (keystore entries removed)
    PASS [7] keystore entries deleted
E2E PASSED (alice, bob)
scan $HOME/Library/{Application Support,Caches,WebKit,HTTPStorages,Saved Application State}/dev.blackbox.viewer [absent]
scan $HOME/Library/Logs/DiagnosticReports [present] · scan $TMPDIR/ [present]
files read: 26815, bytes: 1065792234, unreadable (locked): 0, skipped >256MiB: 0
result: CLEAN
  unified-log lines containing marker: 0
  Spotlight hits (fixture already deleted): 0
e2e-real: PASS
```

What is real: Keycloak, gateway, control-plane decision + revocation ledger, OpenTDF KAS v0.31.0 (all TLS),
the Go helper, the viewer's open pipeline (`open_pipeline`), the login-URL policy, macOS Keychain.
What stands in: the "system browser" is `bbent-browser` (test tool, build tag `ent`), which submits the
user's password to the **real** Keycloak login form at the URL the viewer's policy accepted. The WebView render
step is not part of this run (it is covered with the test-double helper by the Windows CI forensic run).

Earlier attempts in this session (honest record): run 1-2 script bugs (port pattern, unshifted comment);
run 3 Keycloak exceeded the 240 s wait on the shared Docker VM (Quarkus augmentation 185 s) → wait extended
to 1200 s; run 4 Colima still held a host port → wait-for-free-port added; run 5 all E2E checks passed but the
post-run scan flagged the **plaintext fixture the script itself had written** → the script now deletes it right
after protect; run 6 Spotlight step failed on `grep -v` exit status (script bug) → fixed; run 7 above: PASS.

## CI (run 46314957057, PR #19, head cff2086 + merge)

```
secrets success · go (ubuntu-24.04) success · go (windows-2025) success · integration success
desktop-macos success · desktop-windows success · desktop-linux success · ci-ok success
desktop-macos: staged bbhelper-aarch64-apple-darwin (real bbhelper, go1.27.4); bbhelper ok ×4;
  cargo test 36+5+6+6+4+1 passed; tauri build --bundles app OK;
  SIGNING SKIPPED: APPLE_SIGNING_IDENTITY not set -> artifact is UNSIGNED …
  ADHOC: codesign invocation verified … flags=0x10002(adhoc,runtime) · valid on disk · satisfies its Designated Requirement
desktop-windows: staged bbhelper-x86_64-pc-windows-msvc.exe (real bbhelper); cargo test 37+5+6+6+4+1 passed;
  SIGNING SKIPPED: no signing secrets (Trusted Signing or PFX) configured -> artifacts are UNSIGNED
  forensic session (test-double helper): bbviewer: session wipe ok · result: CLEAN
desktop-linux: gofmt/vet/race tests ok; fmt + clippy -D warnings ok; cargo test ok;
  cargo audit: found 0 vulnerabilities, 6 allowed warnings (chrono, proc-macro-error, zbus_names, zvariant,
  zvariant_derive unmaintained; glib unsound) — see docs/security/desktop-dependency-advisories.md
```

**ci-ok semantics unchanged**: it still needs only `go`, `integration`, `secrets`. None of the desktop jobs
(including the new macOS one) gate merges, exactly as before this PR. Making them required is a branch
protection decision for a human. The "matrix" is three separate jobs (windows/ubuntu/macos), not a
`strategy.matrix`, because the jobs differ (Windows: installers + forensics; Linux: fmt/clippy/audit).

## Mutations (each applied, `diff` shown, test failed, restored, test passed)

| ID | Mutation | Killed by |
|---|---|---|
| M-R1 | `try_open_login` opens any `BB_LOGIN_URL` (policy check removed) | `only_the_valid_login_url_is_opened_once` FAILED (login_session.rs:94) |
| M-R2 | `AUTH_REQUIRED` no longer clears the stored session | `session_is_stored_reused_and_cleared_on_auth_required` FAILED (:128) |
| M-R3 | `sanitize_session` accepts any shape | `session::tests::session_shape_is_strict` FAILED |
| M-R4 | viewer `disable_core_dumps` no-op | `persistence::tests::core_dumps_are_disabled` FAILED |
| M-G1 | helper `readSession` expiry check removed | `TestSessionRejected`: "expired: accepted", "near expiry: accepted" |
| M-G2 | helper accepts a public-only DPoP key | `TestSessionRejected`: "public key: accepted" |
| M-G3 | helper `Setrlimit` replaced by `Getrlimit` | `TestHardenProcessDisablesCoreDumps`: RLIMIT_CORE = 9223372036854775807/…, want 0/0 |

Note: a first M-R1/M-R2 attempt ran `cargo test --test login_session` without building examples and failed
for the wrong reason (fake helper missing); it was discarded and redone with examples built (table above).
Server-side KAS authorization is not mutated here (owned by PR #14's `make ent-mutation`).

## Open findings / limitations

1. Windows/Linux: no real-desktop E2E; Credential Manager / Secret Service never exercised; `bbhelper.exe`
   not WER-excluded.
2. macOS GUI not driven end-to-end with the real helper (system browser + rendered PDF); the run drives the
   native pipeline.
3. Helper configuration comes from the inherited environment (`BB_*`); a Finder-launched app has none and
   fails closed (`DEPENDENCY_UNAVAILABLE`). A signed config source is not designed yet.
4. While waiting for a browser login the UI shows the generic "Opening" state for up to 330 s.
5. GHSA-wrw7-89jp-8q8g (glib 0.18, Linux): fix needs tauri 2.13.0, which is younger than the 14-day pin rule;
   tested locally on macOS, not committed — human decision (docs/security/desktop-dependency-advisories.md).
6. Release signing: inner exe signing before MSI/NSIS packing (`signCommand`) not wired; no credentials exist.

## Review round 1 (independent review of PR #19) — fixes, 2026-11-30

Status after fixes: same levels as above (macOS INTEGRATION_TESTED, CI UNIT_TESTED); the release
workflow is IMPLEMENTED but has never run (no secrets, environment protection not configured by a human).

| # | Finding | Fix | Killing test (mutation result) |
|---|---|---|---|
| 1 | `valid_login_url` used a HashMap (last value wins; IdP reads first): duplicate `redirect_uri`/`response_type`, `request`, `request_uri`, `response_mode`, foreign `client_id`, redirect with userinfo/query accepted | every key at most once; only `response_type, client_id, redirect_uri, scope, state, code_challenge, code_challenge_method` (+ optional `nonce`); `client_id == BB_CLIENT_ID`; `redirect_uri` string-equal to `http://127.0.0.1:<port>/callback` | `session::tests::only_pkce_requests_…` with all reviewer cases (MR5 duplicate check removed → KILLED; MR6 client_id check removed → KILLED) |
| 2 | Windows reported SIGNED while installer payload exes were unsigned | release overlay `bundle.windows.signCommand` signs app + sidecar during bundling; `verify-windows-payload.sh` extracts MSI (`msiexec /a`) and NSIS (7-Zip) and verifies the inner exes; `SIGNED` only after that | CI step "payload verifier detects unsigned inner executables (must fail on this build)": `UNSIGNED payload: blackbox-viewer.exe / bbhelper.exe in … .msi / -setup.exe`, `verifier exit 1` (a verifier that passed would fail the step). Real signing path not run |
| 3 | signing secrets injected into pull_request jobs | removed from `ci.yml` entirely; new `release-desktop.yml` (tag `desktop-v*`, `environment: desktop-release`, `BB_RELEASE=1`) | `grep 'secrets\.' ci.yml` → only the `ci-ok` result check. Environment protection: **human action required** (docs/ops/code-signing.md) |
| 4 | Credential Manager 2560-byte blob limit; save failures silent | binary `set_secret` chunks ≤ 2000 bytes (`ChunkedStore`), stale tail chunks deleted, save returns bool, viewer prints one fixed warning | `large_sessions_survive_a_credential_manager_sized_store` (mock rejects > 2560 B; sessions up to 20 kB) (MR8 no chunking → KILLED); `store_failure_is_reported_and_leaves_nothing` |
| 5 | no user dimension / no logout | single active session per (endpoint, client) + `sign_out` IPC command and button | `ipc_acl::sign_out_deletes_the_cached_session` (MR12 → KILLED); isolation + view tests |
| 6 | no client cap; DEPENDENCY_UNAVAILABLE kept a rejected session | 10-min reuse cap from storage time; helper emits `session_rejected`, viewer clears on it or on AUTH_REQUIRED | `reuse_is_capped_client_side` (MR9 → KILLED); `rejected_session_is_cleared_even_when_the_open_fails_otherwise` (MR10 → KILLED) |
| 7 | first matching stderr line opened | `BB_LOGIN_URL <nonce> <url>` with per-run `BB_LOGIN_NONCE`; Go `loginLine` echoes only a 32-hex nonce | `only_the_nonce_framed_valid_login_url_is_opened_once` with valid-URL decoys (MR7 → first run SURVIVED because decoys were also invalid URLs; decoys made valid, rerun → KILLED); `TestLoginLineCarriesOnlyAValidNonce` (MG5 → KILLED) |
| 8 | mismatched-state callback aborted login | ignored with HTTP 400; keep listening | `TestMismatchedStateCallbackIsIgnored` (MG4 old behaviour → KILLED: "login aborted: … state mismatch") |
| 9 | 330 s total could kill a helper after a successful login | 60 s base; +360 s counted from the moment the login URL is opened | `login_extends_the_deadline_beyond_the_base_timeout` (MR11 → KILLED) |
| 10 | `sleep(200ms)` in test | `run_helper` waits (bounded) for the stderr watcher before returning | same test, no sleep |
| docs | Credential Manager "CI tested", zeroize wording, Trusted Signing dlib comment, PFX | corrected in leakage doc / code-signing.md / script headers; PFX imported via SecureString, signed by thumbprint | — |

Re-run after the fixes (macOS, `bash scripts/e2e-real.sh`, run 8): all of E2E-1…7 PASS (Keychain now holds
chunked binary entries; login URL opened via the nonce-framed line), 85351 full scans of the helper TMPDIR with 0 hits, forensic
`result: CLEAN`, unified-log 0, Spotlight 0, `e2e-real: PASS`.
CI run 46319759865 (head 2c33392): all 8 jobs success; Windows payload verifier lines above are from it.

## Review round 2 (re-review at 20f3e6b: 8/10 fixed) — remaining items

| # | Finding | Fix | Killing test |
|---|---|---|---|
| N1 MED | release workflow exposed signing secrets to project build code (Windows `tauri build` with `signCommand`; macOS sign step after `npm ci` in one job) | release split into `build-*` (no environment, no secrets) → `sign-*` (environment `desktop-release`, scripts from a default-branch sparse checkout, artifacts only, no npm/cargo) → `package-windows` (no secrets; `tauri bundle --bundles msi` around the signed exes, no rebuild) → `sign-windows-installer`. `signCommand` removed | `scripts/check-release-workflow.rb` in desktop-linux: fails on any `${{ secrets.* }}` in ci.yml, on secrets + build code in one job, on secrets without `desktop-release`, on scripts not from `trusted/` (mutations run locally: secret added to `build-windows` → 4 VIOLATIONs, rc 1; secret line in ci.yml → VIOLATION). CI repack step proves the package job's mechanism: target dir emptied except two modified stand-in exes → `tauri bundle` → verifier finds exactly those stand-ins in the MSI |
| N3 LOW | verifier accepted any trusted publisher; NSIS uninstaller unchecked | `BB_WINDOWS_SIGNER_SHA1` / `APPLE_TEAM_ID` pins (missing pin = failure under `BB_RELEASE=1`); payloads matched by SHA-256 after 7-Zip extraction (no `msiexec`); NSIS refused for release (uninstaller not signable without secrets in packaging) | CI: `SIGNER PIN NOT SET: …` and `NSIS NOT RELEASABLE …` under `BB_RELEASE=1`; `UNSIGNED installer:` / `UNSIGNED payload:` lines. Real pinned-signer match not testable without a certificate |
| N2 LOW | `sign_out` during an in-flight open → session re-saved | `session_epoch` counter: `helper::sign_out` bumps it and clears; an open whose epoch changed never stores its session | `session_returned_after_sign_out_is_not_stored` (MR13 epoch ignored → KILLED) |
| N4 info | scope not pinned | `scope` must be exactly `openid` (the only value bbhelper requests) | `only_pkce_requests_…` (+`openid offline_access`, `email`) (MR14 → KILLED) |
| 3b | environment + tag ruleset are human prerequisites | kept and expanded in docs/ops/code-signing.md and the workflow header | — |

### Round 2 CI iterations and final result (honest record)

- b434550: desktop-windows FAILED in the payload step: `PAYLOAD NOT FOUND` for every payload.
- 4cffce1 (diagnostics only): two causes visible: (a) `sha256sum <path>` escapes Windows paths with a leading
  `\`, so expected hashes never matched; (b) Tauri **patches the main exe per bundle type**
  (`__TAURI_BUNDLE_TYPE_VAR_*`), so the NSIS copy of `blackbox-viewer.exe` differed from the built exe — the
  same patching would have invalidated a signature applied before packaging in the release split.
- 19093ce: hashes via stdin; `--no-binary-patching` on every Windows `tauri build`/`tauri bundle` (PR CI and
  release; the updater plugin is not used, so the bundle-type marker is not needed).
- CI run 46325901074 (head 19093ce): **all 8 jobs success**. Windows raw lines:
```
UNSIGNED installer: BLACKBOX Viewer_0.1.0_x64_en-US.msi
extracted 2 files from BLACKBOX Viewer_0.1.0_x64_en-US.msi
  Bin_bbhelper.exe (43554304 bytes)
  Path (6132736 bytes)
UNSIGNED payload: bbhelper.exe in BLACKBOX Viewer_0.1.0_x64_en-US.msi
UNSIGNED payload: blackbox-viewer.exe in BLACKBOX Viewer_0.1.0_x64_en-US.msi
UNSIGNED installer: BLACKBOX Viewer_0.1.0_x64-setup.exe
extracted 9 files from BLACKBOX Viewer_0.1.0_x64-setup.exe   (… bbhelper.exe, blackbox-viewer.exe, uninstall.exe)
UNSIGNED payload: bbhelper.exe in BLACKBOX Viewer_0.1.0_x64-setup.exe
UNSIGNED payload: blackbox-viewer.exe in BLACKBOX Viewer_0.1.0_x64-setup.exe
verifier exit 1
SIGNER PIN NOT SET: BB_WINDOWS_SIGNER_SHA1 is required for a release
NSIS NOT RELEASABLE (unsigned uninstaller): BLACKBOX Viewer_0.1.0_x64-setup.exe
repacked: src-tauri/target/release/bundle/msi/BLACKBOX Viewer_0.1.0_x64_en-US.msi
UNSIGNED payload: bbhelper.exe in BLACKBOX Viewer_0.1.0_x64_en-US.msi     (stand-in found by hash after `tauri bundle`)
UNSIGNED payload: blackbox-viewer.exe in BLACKBOX Viewer_0.1.0_x64_en-US.msi
```
  The MSI's files are named by WiX file id (`Path`, `Bin_bbhelper.exe`), which is why payloads are matched by
  content hash, not by name. desktop-linux: `release pipeline invariants: OK` (3 signing jobs: secrets=yes,
  build=no, env=desktop-release, scripts=trusted).
- Local real E2E on the round-2 code (run 10; run 9 hit a Colima port still bound from a previous stack and
  was retried): all E2E-1…7 PASS, `result: CLEAN`, unified log 0, Spotlight 0, `e2e-real: PASS`.

## Merge with main after #24 (TDF-GW key-release capability), 2026-11-30

- `services/bbhelper/main.go` conflict resolved keeping both: session reuse (`--session-stdin`), nonce login
  line, `session_rejected`, core-dump hardening, and #24's capability flow. The capability request moved into
  `decrypt()`, so every key release (including the retry after a re-login) first obtains a fresh
  capability for exactly this tenant/asset with the user's own token + DPoP proof; there is no path to KAS
  without one.
- `scripts/e2e-real.sh` now uses the stack's own parameterisation from #24 (`BB_ENT_NAME=bb-d`,
  `BB_ENT_PORT_BASE=565`, `BB_ENT_STATE` under `apps/desktop/.e2e-stack/`) instead of a sed-shifted copy.
- Local results on merge `f153dea`: bbhelper `go test -race ./...` ok (6 packages); `make lint` rc 0;
  `make test` rc 0; cargo test all suites ok; vitest 24 passed.
- `make ent-demo` (default bb-ent / 181xx, `BB_ENT_WAIT_ITER=600`): `ALL STEPS PASSED (0, T, P, 1-10, E1-E6,
  I1-I6, G0-G8, U)` · `--- PASS: TestEnterpriseDemo (42.96s)` · `ent-demo: exit 0`.
- Desktop E2E through the capability path (`bash apps/desktop/scripts/e2e-real.sh`, run 11): E2E-1…7 all
  PASS (allow with matching sha256, keystore reuse without a 2nd login, bob ACCESS_DENIED, revoke
  `{"result":"change"}`, alice ACCESS_DENIED with a reused session, 58550 temp scans 0 hits, no
  token/key/plaintext in run files, keystore cleared), forensic `result: CLEAN`, unified log 0, Spotlight 0,
  `e2e-real: PASS`.
