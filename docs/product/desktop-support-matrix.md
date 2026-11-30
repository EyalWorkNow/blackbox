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

Category (owner directive) — every claim below is exactly one of:

- **PREVENTION** — enforced by a check that fails closed (server side or in the trusted native process);
  a test fails when the check is removed.
- **BEST-EFFORT RESTRICTION** — makes an action harder for a normal user in the viewer UI; a user with
  OS-level tools, another process, or a modified client can bypass it.
- **DETECTION** — records/flags the action after the fact (audit), does not stop it.
- **DETERRENCE** — attribution only (watermark): identifies who leaked, stops nothing.
- **UNSUPPORTED** — not provided on that platform.

Never claimed: protection against photographing the screen with a camera or a second device; that
revocation destroys plaintext already extracted (it only stops future key releases — anything shown,
photographed, or captured before stays out of reach of revocation); protection against malware or a
debugger running as the same user or as admin/root.

What is **never** validated by CI here: TPM / hardware-backed keys, MDM / managed deployment, interactive
screen-capture protection (that a capture tool really gets a black window), printing on a real printer
driver, a real Windows Credential Manager or Linux Secret Service store, code signing with a real
certificate, and any behaviour on a physical end-user device.

| Feature | Category | Windows 10/11 | macOS 13+ | Linux (WebKitGTK) |
|---|---|---|---|---|
| `.blackbox` file association (open-with / double-click) | (usability) | Implemented (MSI/NSIS ProgId from `bundle.fileAssociations`). Config: CI. Shell double-click: Manual | Implemented (`CFBundleDocumentTypes`; `RunEvent::Opened` → open). Config + URL→path: CI. Finder double-click: Manual | Implemented for `.deb`/`.rpm` bundles (MIME + `.desktop`); not built in CI. Manual |
| Single instance (second open goes to the running viewer) | (usability; not a security boundary: any same-user process can register the instance name first — "squatting" — and receive the paths of opened files; same-user malware is out of scope) | Implemented (`tauri-plugin-single-instance` 2.5.5). Manual | Native (LaunchServices). Manual | Implemented (plugin, D-Bus). Manual |
| Protected file opening end to end (PKCE login → capability → KAS → decrypt → canvas) | PREVENTION (no key without server decision) | Test-double helper: CI (forensic session). Real stack: **not run** | Local E2E (real stack) | Unit/contract: CI. Real stack: not run |
| Authentication (system browser, PKCE S256, loopback, login-URL policy) | PREVENTION | CI (policy + fake helper) | CI + Local E2E | CI |
| Session in OS keystore, 10-min client reuse cap across restarts | BEST-EFFORT RESTRICTION (client cap; server token expiry is the bound) | Credential Manager: logic CI (mock with 2560-byte limit); **real store Manual** | Keychain: Local E2E | Secret Service: **not exercised**; without a keyring daemon nothing is cached |
| Device key + enrollment (register DPoP public key → pending → a tenant administrator, logged in themselves and not the device owner, approves; approval ledgered as a digest of tenant/device/membership/owner/key; admin listing shows the key thumbprint the user sees on the enrollment screen) | PREVENTION (server) | Logic CI (fake helper); real stack not run | Local E2E + ent-demo step D | Logic CI |
| Key release requires an approved device KEY (server side; the capability binds that key) | PREVENTION of key release to an unapproved KEY — qualified: the device key is a software P-256 key in the OS keystore; on Windows (Credential Manager) and Linux (Secret Service) any process of the same user can read and copy it, on macOS the Keychain item ACL trusts the creating binary (an unsigned rebuild prompts). A copied key is the device; no TPM/Secure Enclave, no attestation | Server: CI (unit) + local integration (Postgres + ledger) | same + Local E2E + ent-demo | same |
| Denial screen (cat, distinct messages: no access / revoked / expired session / offline / device not enrolled / not approved / revoked) | (usability) | Rendering: CI (vitest/jsdom). Real WebView2: Manual | vitest CI; codes from the real stack: Local E2E | vitest CI |
| Revocation (grant) → next open denied, cached session irrelevant | PREVENTION for future opens; plaintext already shown/extracted is NOT recalled | Logic CI; real stack not run | Local E2E (`ACCESS_REVOKED`) | Logic CI |
| Device revocation → next key release denied; within the 60 s capability lifetime only the gateway's execution-time re-check denies (assumes an honest gateway: a compromised gateway can use an already-issued capability until it expires, ADR-0011) | PREVENTION for future key releases (≤ 60 s window via an honest gateway) | Server unit CI | Local E2E (`DEVICE_REVOKED`) | — |
| Session expiration (`SESSION_EXPIRED`, `AUTH_REQUIRED`) | PREVENTION (server token expiry) + client cleanup | CI (fake helper) | CI | CI |
| Application restart (session reuse cap 10 min from storage; device key kept) | BEST-EFFORT RESTRICTION | CI (store tests) | CI + Local E2E (keystore) | CI |
| Network disconnection: fail closed, `OFFLINE`, nothing cached for offline use | PREVENTION (fail closed; no offline cache) | Logic CI | Local E2E (gateway frozen with `docker pause`) | Logic CI |
| No plaintext temp files / logs / index entries | BEST-EFFORT RESTRICTION (design + scans; see plaintext table) | CI forensic run (test-double helper; WebView2 folder wiped) | Local E2E (temp scans, unified log, Spotlight) | Analysed only |
| Clipboard restrictions (copy/cut/select/drag/shortcuts blocked; canvas-only rendering, no text layer) | BEST-EFFORT RESTRICTION | vitest CI; WebView2 accelerator keys off: Manual | vitest CI; WKWebView menu Edit→Copy: Manual | vitest CI; Manual |
| Printing restrictions (`window.print` no-op and non-writable; Ctrl/Cmd+P blocked; `@media print` blanks the page) | BEST-EFFORT RESTRICTION | vitest CI; WebView2 accelerator keys off. Real print dialog: Manual | vitest CI. File→Print / system print: Manual | vitest CI; Manual |
| Screen-capture exclusion | BEST-EFFORT RESTRICTION (Win/macOS); UNSUPPORTED (Linux) | Implemented: `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` + read-back; API result CI (real window on the runner). **Whether capture tools see a black window: Manual only** | Implemented: `NSWindow.sharingType = None` + read-back; **not verified by any tool; reported ineffective against ScreenCaptureKit on recent macOS** — treat as best effort | **Unsupported** (UI says so) |
| Visible watermark (user, device id, session id, time; moving + tiled) | DETERRENCE | vitest CI; on-screen: Manual | vitest CI; labels from the real stack: Local E2E | vitest CI |
| Crash behaviour (no core dumps; panic prints a fixed line, no payload) | BEST-EFFORT RESTRICTION | WER exclusion for the viewer (bbhelper **not** excluded); panic text CI | `RLIMIT_CORE` 0: CI; panic text CI; `.ips` report still written by ReportCrash (no heap) | `RLIMIT_CORE` 0 + `PR_SET_DUMPABLE` 0: CI |
| Secure updates | UNSUPPORTED (no updater) | **Not implemented** (no updater linked; CI test fails if one is added without review) | same | same |
| Code signing | (release integrity; not active) | Prepared, never run with a certificate (`docs/ops/code-signing.md`); all builds UNSIGNED | Ad-hoc dry run in CI; Developer ID never run | Not planned |
| Install / uninstall | (usability) | MSI + NSIS built in CI; install/uninstall: Manual. Uninstall does **not** remove keystore entries (see below) | `.app` built in CI; drag-to-Trash removes the app only; Keychain items stay | not built |
| TPM / hardware-backed device key, attestation | UNSUPPORTED | **Not implemented**: device key is a software P-256 key in the OS keystore (`key_assurance = software`) | Not implemented (no Secure Enclave key) | Not implemented |
| MDM / managed configuration | UNSUPPORTED | **Not implemented**: configuration comes from the environment (`BB_*`); a Finder/Explorer launch without it fails closed (`DEPENDENCY_UNAVAILABLE`) | same | same |
| Audit of opens/denials/enrollments (helper JSONL, gateway `key.capability`/`key.release`/`device.enroll`) | DETECTION | same code path; CI unit | Local E2E (audit files scanned) | same |

## Plaintext handling per OS

Path of the plaintext: bbhelper (Go, memory) → stdout pipe → viewer native process (memory, one-shot slot) →
IPC response → WebView renderer (pdf.js, canvas only). Nothing is written to disk by BLACKBOX code.

| Where plaintext could persist | Category | Windows | macOS | Linux |
|---|---|---|---|---|
| Temp files (helper / viewer) | BEST-EFFORT RESTRICTION (no code writes them) | Analysed; CI forensic run with test-double helper: CLEAN | Local E2E: helper TMPDIR scanned continuously during every open, 0 hits; post-run scan CLEAN | Analysed |
| Rendering process (WebView) caches/profile | BEST-EFFORT RESTRICTION | WebView2 per-run user-data folder, incognito, tiny disk cache, wiped on exit (retry 15 s); CI forensic CLEAN. Crash leaves the folder until next start (> 24 h) | WKWebView non-persistent data store (incognito); `~/Library/{Caches,WebKit,HTTPStorages}/dev.blackbox.viewer` absent after the run (Local E2E) | WebKitGTK incognito; not scanned |
| Renderer memory (GPU/canvas, pdf.js worker) | UNSUPPORTED (cannot be controlled) | not wiped | not wiped | not wiped |
| Crash dumps | BEST-EFFORT RESTRICTION | viewer WER-excluded; **bbhelper.exe not excluded**; WebView2 renderer crashes are reported by Edge's own crashpad (may contain renderer memory) — analysed, not tested | `RLIMIT_CORE` 0 (no core file); ReportCrash `.ips` has no heap; WebKit renderer (`com.apple.WebKit.WebContent`) is a system process with its own policy — analysed | `RLIMIT_CORE` 0 + not dumpable; systemd-coredump honours the limit for our processes — analysed |
| Panic / log output | PREVENTION for our code (fixed text; CI test) | helper stderr discarded except the login line | unified log 0 hits (Local E2E) | — |
| Clipboard | BEST-EFFORT RESTRICTION | copy/cut/select blocked in the page; canvas only (no text layer); OS screenshot → clipboard is not blocked by this | same | same |
| Printing | BEST-EFFORT RESTRICTION | `window.print` disabled, accelerators off, `@media print` blank | same (no WebView2 settings; menu Print not present in our menu-less window — manual) | same |
| Thumbnails / Quick Look / preview handlers | BEST-EFFORT RESTRICTION (by design: the file on disk is ciphertext) | Explorer thumbnail/preview of `.blackbox` shows nothing (no handler registered); analysed | Quick Look / Finder thumbnail render the ciphertext container only (no QL generator); analysed | file managers: ciphertext only; analysed |
| Recent files / jump lists | not plaintext (path + name of the `.blackbox` file are recorded by the OS) | Recent Items / jump list may list the `.blackbox` path — the file name is visible metadata | Recent Documents (`NSDocumentController` is not used by Tauri; LaunchServices may record the open) — analysed | `recently-used.xbel` via GTK file chooser — analysed |
| OS search index | BEST-EFFORT RESTRICTION | nothing plaintext written → nothing indexed; analysed | Spotlight `mdfind <marker>` 0 hits (Local E2E) | analysed |
| Swap / pagefile / hibernation | UNSUPPORTED (not prevented; no `mlock`) | pagefile / hiberfil may hold plaintext pages; BitLocker is the only mitigation | swap is encrypted by the OS by default | swap may be unencrypted unless the distribution encrypts it |
| Screen capture by other apps | BEST-EFFORT RESTRICTION (Win/macOS), UNSUPPORTED (Linux) | `WDA_EXCLUDEFROMCAPTURE` + read-back (CI checks the API result on a runner window only; capture tools: manual) | `sharingType = None` + read-back (no automated check of any capture tool; reported ineffective vs ScreenCaptureKit) | none |
| Camera / second device | UNSUPPORTED — never claimed | watermark only (DETERRENCE) | same | same |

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
