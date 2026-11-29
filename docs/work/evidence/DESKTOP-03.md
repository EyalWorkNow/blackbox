# DESKTOP-03 evidence — session lifecycle (viewer side)

- Date: 2026-11-29 · Author: Claude (workstream C agent) · Review: none yet
- State: **partial**. The "no persistent plaintext or key cache by default" part is LOCALLY_TESTED + exercised on the Windows CI runner. Authenticate / enroll / lease / revoke / lock: **not implemented** (depends on workstream B, IAM-01/03, DEVICE-01, POLICY-02..04).
- Acceptance: *no persistent plaintext or key cache by default; forensic checks documented.*

## What the viewer does
- Holds no keys: decryption and key handling are entirely in the helper (stubbed, see C-desktop.md §4).
- Plaintext lives in one in-memory slot, handed to the WebView once for a random 128-bit token, dropped on hand-out and on the next open (`state.rs`). Not zeroized (limitation).
- WebView: incognito; on Windows a per-run WebView2 user-data folder `%TEMP%\bbviewer-session-<random>` that is deleted on normal exit; leftovers older than 24 h are removed at next start. WebView2 HTTP/media cache size 1, GPU shader disk cache off. WER exclusion for the viewer exe (per-user).
- No temp files written by the viewer itself.

## Forensic check (tool: `src-tauri/examples/forensic_scan.rs`)
The test document's plaintext carries a unique marker (`BBPLAINTEXTMARKER-…` in `examples/fake_bbhelper.rs`). The scanner reads every regular file (no symlinks, ≤256 MiB) under:
- Windows: `%TEMP%`, `%APPDATA%\dev.blackbox.viewer`, `%LOCALAPPDATA%\dev.blackbox.viewer`, `%LOCALAPPDATA%\CrashDumps`, `%LOCALAPPDATA%\Microsoft\Windows\WER`
- macOS: `$TMPDIR`, `~/Library/{Application Support,Caches,WebKit,HTTPStorages,Saved Application State}/dev.blackbox.viewer`, `~/Library/Logs/DiagnosticReports`
- Linux: `/tmp` (temp dir), `~/.local/share|.cache|.config/dev.blackbox.viewer`

and searches for the marker as UTF-8 and UTF-16LE. `--after-exit` also fails if a per-run session folder survived.

**Positive control** (`tests/session_forensics.rs`): planted UTF-8 and UTF-16LE copies in nested folders are found (exit 1, both files listed). Without the control a clean scan would mean nothing.

## Runs
1. **In-process native session** (`cargo test`, macOS): allow → one-shot hand-out → drop → scan → `result: CLEAN` (22 925 files, ~599 MB read); positive control → `MARKER FOUND` ×2, `result: FAIL` as expected.
2. **Real release app, macOS local (WKWebView, isolation on)**: one allowed session; stderr events `open allow`, `get_state`, `take_document served`. Scan during the session: `CLEAN`. No `~/Library/WebKit|Caches|HTTPStorages` folder was created for the app (incognito). Process ended with SIGTERM: the empty per-run folder was left (wipe runs only on a normal exit) — expected, removed by hand; container SHA-256 unchanged.
3. **Real release app, Windows CI** (`scripts/forensic-session.sh`): launch with an allowed container and the test-double helper, 25 s session, scan during (informational), graceful `taskkill` (WM_CLOSE), require: helper receipt `invoked MODE:allow`, events `open allow` + `get_state` + exactly one `take_document served`, container hash unchanged, after-exit scan `CLEAN` with no session folder left. Run history:
   - 46286356071 (explicit `frame-src` bug): app + 8 `msedgewebview2.exe` ran, WebView2 used the per-run folder (`EBWebView\Default\Cache`, `Code Cache`, `blob_storage` …), during-session scan `CLEAN`, but the WebView never reached IPC → step failed (correctly).
   - 46287532003: full chain worked and the marker was not found, **but the per-run folder survived the graceful close** (`FAIL: per-run session folder(s) left after exit`): the wipe ran inside `RunEvent::Exit` while WebView2 processes still held files. Fixed in b9d673c: wipe after `run_return` with retries ≤15 s and an outcome event.
   - **46288810107 (b9d673c): pass.** `bbviewer: open allow` / `get_state` / `take_document served` / `session wipe ok`; container sha256 before = after = `01934336…9882`; after-exit scan of 702 files (~335 MB) `result: CLEAN`, no session folder left.

## What these checks do NOT cover (documented forensic gaps)
Freed disk blocks / SSD remapping; pagefile, swapfile, hibernation file; Volume Shadow Copies; process memory and GPU memory; kernel or admin-configured crash dumps (`LocalDumps`, third-party handlers); OS indexer or thumbnail caches outside the scanned dirs; screen capture; antivirus quarantine copies. Deletion is not secure erasure. These need VIEW-03 on managed hardware (OPEN-004).
