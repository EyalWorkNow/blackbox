# BLACKBOX viewer — manual verification on a real Windows endpoint

Purpose: the checks that CI cannot perform (see `docs/product/desktop-support-matrix.md`). Run on a real
Windows 10 22H2 or Windows 11 machine (not a CI runner, not RDP-only where noted), signed in as a normal
(non-admin) user. Record for every step: date, Windows build (`winver`), WebView2 runtime version
(`edge://version` or the registry), PASS/FAIL, and a screenshot or photo where the expected result is
visual. A FAIL on any step marked **[security]** blocks a release.

Status of this checklist: **not yet performed by anyone.** Nothing below has been observed on a real
Windows desktop.

## 0. Prerequisites

1. A dev stack reachable from the machine (`make ent-up` with `BBKD_DEVICE_BINDING=required`, or the
   e2e stack left up with `BB_E2E_KEEP=1`), its CA file, and the `BB_*` environment from
   `infra/dev/opentdf/.state/env` set for the user (System → Environment Variables), including
   `BB_AUDIT_LOG` pointing to a writable file. Without this environment the viewer must fail closed with
   "Cannot check access right now" — check that first (step 3.4).
2. The MSI from the `desktop-windows` CI artifact (UNSIGNED — SmartScreen will warn; that is expected
   until signing exists).
3. One `.blackbox` file protected for user alice (`bbhelper protect`), the alice and bob passwords, and
   the admin tool `bbent-admin` with the admin mTLS certificate.
4. Capture tools to test with: Snipping Tool (Win+Shift+S), PrintScreen key, Xbox Game Bar (Win+G),
   OBS Studio (Display Capture and Window Capture), Microsoft Teams or Zoom screen share, and an RDP
   session from a second machine.

## 1. Install

| # | Step | Expected |
|---|---|---|
| 1.1 | Run the MSI as the normal user (accept UAC if asked). | Installs under `C:\Program Files\BLACKBOX Viewer\` with `blackbox-viewer.exe` and `bbhelper.exe`; Start menu entry exists. |
| 1.2 | `assoc .blackbox` and `ftype` for the returned ProgId in `cmd`. | `.blackbox` is associated with BLACKBOX Viewer. |
| 1.3 | Explorer: right-click a `.blackbox` file → Properties. | "Opens with: BLACKBOX Viewer"; type "BLACKBOX protected file". |
| 1.4 | Install the MSI a second time / an older version. | No downgrade (`allowDowngrades: false`). |

## 2. File association and single instance

| # | Step | Expected |
|---|---|---|
| 2.1 | Double-click the `.blackbox` file with the viewer closed. | Viewer starts and immediately shows "Checking access…", then the result of step 4. |
| 2.2 | With the viewer open, double-click a second `.blackbox` file. | No second viewer window/process (Task Manager shows one `blackbox-viewer.exe`); the open window comes to the front and opens the second file. |
| 2.3 | Drag a `.blackbox` file onto the window. | Same as an open. |
| 2.4 | Double-click a renamed non-BLACKBOX file (`x.pdf` renamed to `x.blackbox`). | Denial screen "Unsupported file" / "File cannot be opened"; nothing else happens. |

## 3. Authentication, device enrollment and denial screens

| # | Step | Expected |
|---|---|---|
| 3.1 | Open the file as alice (first run). | The system browser (not the viewer) shows the Keycloak login page at the configured URL. After login: denial screen with the cat, title **"This device is not enrolled"** and an **Enroll this device** button. **[security]** |
| 3.2 | Click **Enroll this device**. | Screen "Device enrollment requested" with a Device ID (UUID), the full key thumbprint and `State: pending`. No second browser login. |
| 3.3 | Open the file again. | Cat + **"This device is not approved"**. **[security]** |
| 3.4 | Start the viewer from Explorer without the `BB_*` environment. | Cat + "Cannot check access right now". **[security]** |
| 3.5 | A tenant administrator (not alice) runs `bbent-admin device-list --tenant <t>` and compares the key thumbprint with the one on alice's screen (by phone/in person), then `bbent-admin device-state --tenant <t> --device <Device ID> --state approved` (each logs the administrator in through the browser). Alice opens again. | The listing shows alice, the same thumbprint and `pending`; approval prints `{"result":"change"}`; the PDF renders. A non-administrator's or alice's own approval attempt is refused. **[security]** |
| 3.6 | Credential Manager → Windows Credentials. | Entries for `dev.blackbox.viewer.session` (one or more `#N` chunks) and one `dev.blackbox.viewer.device` entry. No file under `%APPDATA%`/`%LOCALAPPDATA%` contains the token (search for `eyJ`). **[security]** |
| 3.7 | Close and restart the viewer within 10 minutes; open. | Opens without a browser login (session reused). |
| 3.8 | Wait > 10 minutes (or change the clock forward 11 min), restart, open. | Browser login again (client-side reuse cap); same device (no enrollment prompt). |
| 3.9 | Click **Sign out**, open again. | Browser login; after it the file opens (device key kept). |
| 3.10 | As bob (sign out, log in as bob): open, enroll, admin approves, open. | **"No access"** (bob has no grant). **[security]** |

## 4. Revocation, expiry and network

| # | Step | Expected |
|---|---|---|
| 4.1 | Alice viewing; admin revokes alice's grant (`bbent-admin revoke`). Open the file again. | **"Access revoked"**. The document that was already on screen stays until the window shows another state (documented limitation: revocation applies at the next key release). **[security]** |
| 4.2 | Admin revokes the device (`--state revoked`). Open any file. | **"This device key was revoked"** with **Generate a new device key and enroll**. Clicking it creates a NEW key (new thumbprint, pending) that needs a new approval; the old key stays revoked. **[security]** |
| 4.3 | Disconnect the network (Wi-Fi off / unplug), open the file. | **"You are offline"**. No plaintext appears anywhere (step 8). **[security]** |
| 4.4 | Reconnect, open. | Opens normally (if still authorized). |
| 4.5 | Cancel the browser login (close the tab) during a login. | After the timeout: "Sign-in required" or, if a cached session had been rejected, **"Your session has expired"**. |

## 5. Clipboard and printing

| # | Step | Expected |
|---|---|---|
| 5.1 | With a document open: Ctrl+A, Ctrl+C, then paste into Notepad. | Nothing is pasted from the document (clipboard unchanged). **[security]** |
| 5.2 | Mouse drag-select over the page; right-click. | No selection highlight; no context menu. |
| 5.3 | Ctrl+P, Ctrl+S, F12, Ctrl+Shift+I. | Nothing happens (no print dialog, no save dialog, no DevTools in the release build). **[security]** |
| 5.4 | Win+Shift+S is not a print path, skip. Print via any remaining route (e.g. a third-party "print window" tool). | If a print happens, the printed page is blank (`@media print`). Record which route. |

## 6. Watermark

| # | Step | Expected |
|---|---|---|
| 6.1 | Look at an open document. | Faint tiled text and one moving, more visible line: `BLACKBOX · alice · device <16 chars> · session <id> · <UTC time>`. Moves and updates time every ~5 s. **[security]** |
| 6.2 | Compare the device id with the enrollment screen's key id. | Same 16 characters. |

## 7. Screen capture

CI cannot verify any of these. Microsoft documents `WDA_EXCLUDEFROMCAPTURE` as **not** a security feature.
Record the result of every tool, including failures — do not stop at the first pass.

| # | Tool | Expected |
|---|---|---|
| 7.1 | The viewer's status line. | "Screen-capture exclusion is on for this window…". If it says "could not be applied", record the Windows build. |
| 7.2 | PrintScreen (full screen) → paste into Paint. | Viewer window area is black/empty. **[security]** |
| 7.3 | Snipping Tool, rectangle over the viewer. | Black/empty. **[security]** |
| 7.4 | Xbox Game Bar screenshot and recording. | Black/empty. |
| 7.5 | OBS Display Capture and Window Capture. | Black/empty (OBS may show the window frame). |
| 7.6 | Teams/Zoom screen share (full screen and window). | Remote side sees black/empty. |
| 7.7 | RDP into the machine from a second computer; view the document in the RDP session. | **Record the result** — the RDP client display path may or may not honour the affinity. |
| 7.8 | Phone camera. | Not prevented (expected); the watermark is what identifies the leak. |

## 8. Plaintext exposure after use

| # | Step | Expected |
|---|---|---|
| 8.1 | After a session, close the viewer; search `%TEMP%` and `%LOCALAPPDATA%` for a unique marker string known to be in the test PDF (`findstr /s /m <marker> *` in each). | No hits. No `bbviewer-session-*` folder left in `%TEMP%`. **[security]** |
| 8.2 | Windows Search for the marker. | No results. |
| 8.3 | `C:\ProgramData\Microsoft\Windows\WER\ReportArchive` and `%LOCALAPPDATA%\CrashDumps` after forcing a crash of `blackbox-viewer.exe` (Task Manager → End task is not a crash; use a debugger or `procdump -e` only if allowed). | No dump of `blackbox-viewer.exe` (WER exclusion). **Known gap: `bbhelper.exe` is not WER-excluded.** |

## 9. Uninstall

| # | Step | Expected |
|---|---|---|
| 9.1 | Settings → Apps → BLACKBOX Viewer → Uninstall. | Program files and Start menu entry removed; `.blackbox` association removed. |
| 9.2 | Credential Manager after uninstall. | **Entries remain** (documented: uninstall does not remove per-user credentials). Delete them manually; then reinstall → first open asks to log in and to enroll again. |
| 9.3 | Admin revokes the old device; reinstall and use the old device key (do not delete it). | `"This device was revoked"`. |

## Reporting

Attach the filled table to the release ticket with the Windows build, WebView2 version, MSI SHA-256 and
the viewer version. Any **[security]** FAIL: stop and file an issue with steps to reproduce.
