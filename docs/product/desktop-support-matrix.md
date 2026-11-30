# BLACKBOX desktop viewer — platform support matrix

Scope: the Tauri viewer (`apps/desktop`) plus the `bbhelper` sidecar (`services/bbhelper`) as of branch
`desk/product-completion`. Evidence: `docs/work/evidence/DESKTOP-PRODUCT.md` (this change) and
`docs/work/evidence/DESKTOP.md` (decrypt path, keystore, signing prep).

Legend:

- **CI** — exercised by an automated test that runs in GitHub Actions on that OS (`desktop-windows`
  windows-2025, `desktop-macos` macos-15, `desktop-linux` ubuntu-24.04). CI tests the code path and the
  configuration, not what a person sees on a real desktop.
- **Local E2E** — exercised by `apps/desktop/scripts/e2e-real.sh` against the real dev stack (Keycloak,
  gateway, control plane, OpenTDF KAS) on a developer Mac (macOS arm64). Not run in CI.
- **Manual** — implemented, but only a person on a real machine can confirm it (checklist:
  `docs/product/desktop-windows-manual-verification.md` for Windows). **Not yet performed** unless stated.
- **Unsupported** — not implemented on that platform; the UI never claims it.
- **Not claimed** — nothing in CI or in this repository validates it.

What is **never** validated by CI here: TPM / hardware-backed keys, MDM / managed deployment, interactive
screen-capture protection (that a capture tool really gets a black window), printing on a real printer
driver, a real Windows Credential Manager or Linux Secret Service store, code signing with a real
certificate, and any behaviour on a physical end-user device.

| Feature | Windows 10/11 | macOS 13+ | Linux (WebKitGTK) |
|---|---|---|---|
| `.blackbox` file association (open-with / double-click) | Implemented (MSI/NSIS ProgId from `bundle.fileAssociations`). Config: CI. Shell double-click: Manual | Implemented (`CFBundleDocumentTypes`; `RunEvent::Opened` → open). Config + URL→path: CI. Finder double-click: Manual | Implemented for `.deb`/`.rpm` bundles (MIME + `.desktop`); not built in CI. Manual |
| Single instance (second open goes to the running viewer) | Implemented (`tauri-plugin-single-instance` 2.5.5). Manual | Native (LaunchServices). Manual | Implemented (plugin, D-Bus). Manual |
| Protected file opening end to end (PKCE login → capability → KAS → decrypt → canvas) | Test-double helper: CI (forensic session). Real stack: **not run** | Local E2E (real stack) | Unit/contract: CI. Real stack: not run |
| Authentication (system browser, PKCE S256, loopback, login-URL policy) | CI (policy + fake helper) | CI + Local E2E | CI |
| Session in OS keystore, 10-min client reuse cap across restarts | Credential Manager: logic CI (mock with 2560-byte limit); **real store Manual** | Keychain: Local E2E | Secret Service: **not exercised**; without a keyring daemon nothing is cached |
| Device key + enrollment (register DPoP public key → pending → admin approves via ledger) | Logic CI (fake helper); real stack not run | Local E2E | Logic CI |
| Key release requires an approved, non-revoked device (server side) | Server: CI (unit) + local integration (Postgres + ledger) + Local E2E | same | same |
| Denial screen (cat, distinct messages: no access / revoked / expired session / offline / device not enrolled / not approved / revoked) | Rendering: CI (vitest/jsdom). Real WebView2: Manual | vitest CI; codes from the real stack: Local E2E | vitest CI |
| Revocation (grant) → next open denied, cached session irrelevant | Logic CI; real stack not run | Local E2E (`ACCESS_REVOKED`) | Logic CI |
| Device revocation → next open denied; within capability lifetime the gateway re-check denies | Server unit CI | Local E2E (`DEVICE_REVOKED`) | — |
| Session expiration (`SESSION_EXPIRED`, `AUTH_REQUIRED`) | CI (fake helper) | CI | CI |
| Application restart (session reuse cap 10 min from storage; device key kept) | CI (store tests) | CI + Local E2E (keystore) | CI |
| Network disconnection: fail closed, `OFFLINE`, nothing cached for offline use | Logic CI | Local E2E (gateway stopped) | Logic CI |
| No plaintext temp files / logs / index entries | CI forensic run (test-double helper; WebView2 folder wiped) | Local E2E (temp scans, unified log, Spotlight) | Analysed only |
| Clipboard restrictions (copy/cut/select/drag/shortcuts blocked; canvas-only rendering, no text layer) | vitest CI; WebView2 accelerator keys off: Manual | vitest CI; WKWebView menu Edit→Copy: Manual | vitest CI; Manual |
| Printing restrictions (`window.print` no-op and non-writable; Ctrl/Cmd+P blocked; `@media print` blanks the page) | vitest CI; WebView2 accelerator keys off. Real print dialog: Manual | vitest CI. File→Print / system print: Manual | vitest CI; Manual |
| Screen-capture exclusion | Implemented: `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` + read-back; API result CI (real window on the runner). **Whether capture tools see a black window: Manual only** | Implemented: `NSWindow.sharingType = None` + read-back; **not verified by any tool; reported ineffective against ScreenCaptureKit on recent macOS** — treat as best effort | **Unsupported** (UI says so) |
| Visible watermark (user, device id, session id, time; moving + tiled) | vitest CI; on-screen: Manual | vitest CI; labels from the real stack: Local E2E | vitest CI |
| Crash behaviour (no core dumps; panic prints a fixed line, no payload) | WER exclusion for the viewer (bbhelper **not** excluded); panic text CI | `RLIMIT_CORE` 0: CI; panic text CI; `.ips` report still written by ReportCrash (no heap) | `RLIMIT_CORE` 0 + `PR_SET_DUMPABLE` 0: CI |
| Secure updates | **Not implemented** (no updater linked; CI test fails if one is added without review) | same | same |
| Code signing | Prepared, never run with a certificate (`docs/ops/code-signing.md`); all builds UNSIGNED | Ad-hoc dry run in CI; Developer ID never run | Not planned |
| Install / uninstall | MSI + NSIS built in CI; install/uninstall: Manual. Uninstall does **not** remove keystore entries (see below) | `.app` built in CI; drag-to-Trash removes the app only; Keychain items stay | not built |
| TPM / hardware-backed device key, attestation | **Not implemented**: device key is a software P-256 key in the OS keystore (`key_assurance = software`) | Not implemented (no Secure Enclave key) | Not implemented |
| MDM / managed configuration | **Not implemented**: configuration comes from the environment (`BB_*`); a Finder/Explorer launch without it fails closed (`DEPENDENCY_UNAVAILABLE`) | same | same |

## Uninstall and leftover state

The installers remove the program files only. They do **not** remove:

- the cached session: keystore service `dev.blackbox.viewer.session` (Windows: Credential Manager →
  Windows Credentials, entries `<client> <endpoint>#N`; macOS: login keychain);
- the device key: service `dev.blackbox.viewer.device` (one entry `device <client> <endpoint>`).

"Sign out" in the viewer deletes the session but deliberately keeps the device key (a new key would be a
new, unapproved device). A leftover device key is useless once an administrator revokes the device
(`bbent-admin device-state --state revoked`): key release then answers `DEVICE_REVOKED` for every file.
Removing the entries by hand: Windows `cmdkey /list` / Credential Manager UI; macOS Keychain Access, search
`dev.blackbox.viewer`. An uninstall hook that deletes them is not implemented (MSI custom actions run as a
different user context than the per-user credentials; needs design).
