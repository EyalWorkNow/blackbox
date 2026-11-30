# Desktop plaintext and credential leakage (viewer + bbhelper)

Status: **INTEGRATION_TESTED on macOS (arm64, local dev stack)** for the items marked *tested*;
everything else is *analysed only*. Windows and Linux: unit/contract tests in CI only, **no end-to-end
decrypt on a real Windows or Linux desktop**. Nothing here is a guarantee against an attacker who already
runs code as the same user with debugging rights, or as root/admin.

## Data path (what holds plaintext, and where)

```
.blackbox (ciphertext, read-only) -> bbhelper (Go): KAS rewrap via gateway -> AES-GCM decrypt into a
bytes.Buffer -> base64 -> stdout pipe -> viewer (Rust) buffer -> base64-decode -> one-shot slot (AppState)
-> IPC Response (take_document, token-bound, once) -> WebView (pdf.js, canvas only)
```

Credentials: the helper performs OAuth authorization code + PKCE S256 with a 127.0.0.1 loopback redirect;
the viewer opens the authorization URL in the system browser only if it passes `session::valid_login_url`
(exact configured endpoint, https, `response_type=code`, `code_challenge_method=S256`, loopback
`/callback` redirect). The DPoP-bound access token and its private DPoP key ("session") travel helper ->
viewer on stdout and viewer -> helper on stdin; at rest they exist **only in the OS keystore**.

## Per-vector findings

| Vector | macOS | Windows | Linux | Evidence |
|---|---|---|---|---|
| Temp / any file written by the helper | No plaintext file. *Tested*: 91 960 full scans of the helper's `TMPDIR` while it decrypted (4 opens), 0 hits; post-run scan of system temp, `~/Library/{Application Support,Caches,WebKit,HTTPStorages,Saved Application State}/dev.blackbox.viewer`, `~/Library/Logs/DiagnosticReports` | Analysed: same Go code path; WebView2 per-run folder wiped on exit (DESKTOP-03, CI forensic run with the test-double helper) | Analysed | `scripts/e2e-real.sh` E2E-6a + forensic_scan; `tests/session_forensics.rs` |
| Logs | Helper stderr is never logged by the viewer: it is read only to find one `BB_LOGIN_URL` line, everything else is discarded. Viewer event lines are a fixed vocabulary (no paths/tokens/content). Helper audit JSONL carries actor `sub`, ids and decision, never content or token. *Tested*: run dir incl. audit logs scanned for marker, access token, DPoP `d` → 0 hits; macOS unified log (last 10 min) grep for the marker → 0 | Analysed | Analysed | E2E-6b, unified-log step |
| Clipboard | WebView blocks copy/cut/selectstart/contextmenu and Ctrl/Cmd+C/X/A/S/P (`hardening.ts`); pdf.js renders to canvas only (no text layer). OS screenshot then OCR is not reliably prevented on macOS (`NSWindow.sharingType = None` is applied and read back since DESKTOP-PRODUCT, but is reported not to stop ScreenCaptureKit capture; unverified) | same + `SetWindowDisplayAffinity` | same | `src/isolation.test.ts`, `views.test.ts` (existing) |
| Crash reports / core dumps | Viewer and helper set `RLIMIT_CORE` 0/0 at start. macOS ReportCrash still writes a `.ips` text report (stack, registers, image list — no heap) to DiagnosticReports | Viewer excluded from WER (per user). **Open: bbhelper.exe is not WER-excluded** | `RLIMIT_CORE` 0 + `PR_SET_DUMPABLE` 0 (also blocks same-user ptrace under Yama 1) | `harden_unix_test.go`, `persistence::tests::core_dumps_are_disabled` (mutation-killed) |
| OS indexing (Spotlight / Windows Search / tracker) | Nothing hits disk, so nothing to index. *Tested*: `mdfind <marker>` after the run → 0 hits | Analysed (nothing written) | Analysed | E2E Spotlight step |
| Session/token at rest | macOS Keychain (login keychain; item ACL trusts the creating binary — an unsigned, rebuilt viewer is a different binary and will prompt). *Tested*: stored after login, reused (no 2nd browser login), deleted at the end | Credential Manager (DPAPI-protected, per user): **real store never exercised**. CI tests use an in-memory mock that enforces Credential Manager's 2560-byte blob limit; sessions are split into ≤2000-byte binary entries (`set_secret`) for that reason | Secret Service (needs a running keyring daemon; without one nothing is cached — no file fallback): not exercised | E2E-1/2/7; `tests/login_session.rs` |
| Device key at rest (DESKTOP-PRODUCT) | Private P-256 DPoP key = the enrolled device key, in its own keystore entry (`dev.blackbox.viewer.device`), kept across sign-out and re-login, passed to the helper on stdin only. *Tested*: stored after the first login, equal to the session's DPoP key, never in run files (E2E-1, E2E-9b), deleted at the end | Credential Manager, one entry (< 300 bytes): not exercised | Secret Service: not exercised | `tests/device_product.rs`, `session::tests::device_key_is_strict_and_survives_alone` |
| Offline (DESKTOP-PRODUCT) | No offline mode: a transport failure on the capability request is `OFFLINE`; no document, key or decision is cached for later. *Tested*: gateway stopped → `OFFLINE`, temp scans 0 hits (E2E-5) | Analysed (same code) | Analysed | E2E-5; `enroll_test.go` |
| Crash output (DESKTOP-PRODUCT) | Panic hook prints one fixed line (`PANIC_TEXT`), never the payload or location; release builds abort | same | same | `tests/device_product.rs::panic_output_carries_no_payload` |
| Process memory | Best effort only, see below | same | same | — |
| Swap / hibernation / pagefile | Not prevented (no `mlock`; macOS swap is encrypted by default) | Not prevented (pagefile, hiberfil) | Not prevented | analysed |

## Memory: what is zeroed and what cannot be

Zeroing is applied to the **final** buffer of a few values only: the helper's decrypt buffer (`wipe`, after
base64 encoding); in the viewer the completed stdout buffer, the extracted base64 `content_b64` string,
session strings and keystore chunks (`zeroize::Zeroizing`, which zeroes on drop the allocation it owns at that
moment); rejected non-PDF plaintext. This is a reduction, not erasure. **Not** covered:

- Go is garbage-collected and moves/copies (bytes.Buffer growth, base64 output string, JSON encoder buffers,
  SDK-internal buffers, TLS records). Copies may stay in freed heap until reused.
- Every intermediate copy: the viewer's stdout reader grows a `Vec` (each reallocation leaves the old block
  unzeroed in freed heap), `serde_json` parses into its own allocations (the `Value` tree, including session
  fields, is dropped without zeroing), and the decoded `Vec<u8>` plaintext lives in `AppState` until handed to the WebView, then is
  dropped without zeroing. The WebView (WebKit / WebView2 / WebKitGTK, JS heap, pdf.js worker, canvas
  backing stores, GPU) holds plaintext and rendered pixels under engine control.
- Any same-user process with debugging rights, root/admin, or a kernel/DMA attacker can read all of this.

## Honest limits / open findings

1. Windows: `bbhelper.exe` not excluded from WER; real Credential Manager, real login and decrypt not E2E
   tested on a Windows desktop.
2. Linux: no E2E; Secret Service availability varies by desktop; Wayland/X11 screenshots not prevented.
3. The WebView rendering step was not part of the macOS E2E (the harness drives the native open
   pipeline; WebView fetch/render is covered by the Windows CI forensic run with the test-double helper).
4. A user who can read the screen can photograph it; revocation stops future key releases, not data already
   shown (see demo note in `docs/work/evidence/DESKTOP.md`).
5. Session reuse and revocation latency. A stored session is reused at most until the earlier of the
   token's `exp` (minus 30 s) and **10 minutes after it was stored** (client-side cap). It is deleted when the
   server rejects it (`session_rejected` from the helper, or an `AUTH_REQUIRED` result), on `sign_out`, when
   it is past the cap, and when it fails to parse. It is never authorization: every open is a fresh KAS rewrap
   decided server-side, so a **grant revocation applies to the next open immediately** (E2E-5 shows a valid
   cached session denied after revocation). **IdP-side revocation latency:** disabling a user or ending
   their IdP session does not invalidate an access token already issued; the gateway accepts it until `exp`
   (300 s in the dev realm). The client cap does not shorten that window below the token lifetime.
6. One active session per (IdP authorization endpoint, client). A new login replaces it; `sign_out` (button
   in the viewer, IPC command `sign_out`) deletes it from the keystore. It does not end the IdP's browser SSO
   session, so the next login may complete without a password prompt.
7. Login URL handling: the helper prints `BB_LOGIN_URL <nonce> <url>` with a per-run random nonce the viewer
   passes in `BB_LOGIN_NONCE`; only the first line carrying that nonce whose URL passes the policy is opened
   (exact endpoint, configured `client_id`, each parameter at most once, only the code+PKCE parameter set,
   `redirect_uri` exactly `http://127.0.0.1:<port>/callback`). The nonce is visible to same-user processes
   (environment); it separates framing from stray output, it is not a secret.
