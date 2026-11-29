# Workstream C — desktop viewer and endpoint security

- Owner role: DESK (+ SEC review). Branch `desk/windows-viewer`. Code: `apps/desktop/`.
- Date: 2026-11-29. Author: Claude (workstream C agent). Review: none yet.
- Evidence levels used: IMPLEMENTED → LOCALLY_TESTED → INTEGRATION_TESTED → AI_REVIEWED → HUMAN_REVIEWED → VERIFIED. Nothing here is above INTEGRATION_TESTED; nothing is AI_REVIEWED or HUMAN_REVIEWED.

## 1. Dependency graph

```mermaid
flowchart LR
  FOUND02[FOUND-02 toolchain pins] --> D01
  OSS03[OSS-03 Tauri desk qualification] --> D01
  D01[DESKTOP-01 shell + IPC] --> D02[DESKTOP-02 file association]
  D01 --> D04[DESKTOP-04 denial UX]
  D01 --> D03[DESKTOP-03 session lifecycle]
  B[Workstream B: bbhelper with OpenTDF SDK + gateway] --> D03
  DEVICE01[DEVICE-01 TPM device key, OPEN-004] --> D03
  IAM[IAM-01/03 desktop OIDC + vault] --> D03
  POLICY[POLICY-02..04 lease + revoke] --> D03
  D03 --> VIEW01[VIEW-01 PDF viewer]
  D03 --> VIEW03[VIEW-03 plaintext lifecycle]
  D01 --> VIEW04[VIEW-04 capture matrix]
  SUPPLY02[SUPPLY-02 code signing, cost decision] --> D02
```

The helper boundary is the integration point with workstream B: `packages/contracts/SHARED-CONTRACTS.md` §8. The viewer side is `apps/desktop/src-tauri/src/helper.rs`.

## 2. Backlog and state

| Task | Scope in this workstream | State | Evidence |
|---|---|---|---|
| DESKTOP-01 | Tauri shell, 3-command allowlist, local-only capability, isolation pattern, strict CSP, strict argument validation, IPC ACL tests, mutation checks | LOCALLY_TESTED (macOS) + CI (Windows/Linux) — see evidence for the exact run | [DESKTOP-01.md](../evidence/DESKTOP-01.md) |
| DESKTOP-02 | `.blackbox` association in NSIS + MSI, open handler path validation, concurrent-open generation guard | Path handling LOCALLY_TESTED + CI; association verified only in generated installer sources; **signed installer NOT done** | [DESKTOP-02.md](../evidence/DESKTOP-02.md) |
| DESKTOP-03 | No persistent plaintext/key cache by default; per-run WebView2 profile wiped; forensic scanner + real-app session check on Windows CI | Partial: viewer side only. Authenticate / enroll / lease / revoke / lock are **not implemented** (need B, IAM, DEVICE, POLICY) | [DESKTOP-03.md](../evidence/DESKTOP-03.md) |
| DESKTOP-04 | Local cat asset, fixed reason copy, file unchanged after deny / failure / offline | LOCALLY_TESTED + CI | [DESKTOP-04.md](../evidence/DESKTOP-04.md) |
| VIEW-04 (part) | `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` with read-back; honest `active/failed/unsupported` status | IMPLEMENTED; the CI runner prints the observed status. No capture tool was run against it; **no protection claim** | DESKTOP-01.md §capture |
| VIEW-01 / VIEW-03 / WATER-01 | pdf.js canvas-only renderer, watermark, UI-level copy/print blocks | IMPLEMENTED (earlier session), unit-tested in jsdom only; not qualified | — |

## 3. What is demonstrated (and how)

- The compiled ACL refuses every command from remote, `file:`, `data:`, `blob:` and foreign-port origins, from any window other than `main`, every unknown or plugin command, and every request without the per-launch invoke key (which Tauri injects into the main frame only). Driven through `Webview::on_message`, Tauri's real IPC entry point, on the mock runtime (`tests/ipc_acl.rs`).
- A second, independent allowlist runs in the isolation frame (`apps/desktop/isolation/index.js`), unit-tested in jsdom.
- Every command validates its raw body: exact keys, types, formats, ≤256 bytes, one fixed `INVALID_REQUEST` error (`src/ipc.rs`).
- Widening the capability (remote URL or extra permission) or removing argument validation makes tests fail (mutation runs in DESKTOP-01.md).
- Malformed `.blackbox` paths are refused before any I/O: traversal, UNC/WebDAV, Win32 device and verbatim namespaces, DOS device names, ADS, overlong, NUL, non-UTF-8/unpaired surrogates, wrong extension, symlink to non-container, directories (`src/path.rs`).
- Denied, failed, timed-out, malformed-output, oversized-output and offline opens leave SHA-256, size, mtime and read-only flag unchanged (`tests/denied_open.rs`).
- After a native session no plaintext marker is on disk in temp/app/WebView/crash-report locations; the scanner finds planted UTF-8 and UTF-16LE copies (`tests/session_forensics.rs`). On the Windows runner the real release app is run for one allowed session and the same scan runs after a graceful exit (`scripts/forensic-session.sh`).

## 4. What is stubbed

- **Decryption and authorization**: none in this workstream. `bbhelper-stub` (shipped placeholder) always answers `deny DEPENDENCY_UNAVAILABLE` and never reads the file. `examples/fake_bbhelper.rs` is a test double selected by the container's first line; it is never bundled.
- Sign-in, device enrollment, lease renewal, revoke push and lock handling: not implemented.
- Code signing (Authenticode) and updater signing: not done (cost/credential decision, SUPPLY-02).

## 5. Limitations

- No real Windows hardware with TPM/MDM (OPEN-004). Windows evidence comes from GitHub-hosted `windows-2025` runners only: no TPM-backed key, no MDM, no physical display capture tests, no RDP/multi-monitor tests.
- The mock-runtime tests prove Tauri's ACL decision for a given (origin, window, key, command). They do not prove that WebView2/WKWebView report a truthful origin per frame or enforce the CSP; that is the engine's job (Tauri CVE history: CVE-2024-35222, CVE-2026-42184) and is covered only by pinning Tauri ≥ 2.11.1 and config tests.
- Debug builds treat the dev server origin `http://127.0.0.1:5173` as local (Tauri dev mode). Release builds (`custom-protocol`) do not.
- The forensic scan reads files only. It does not inspect freed blocks, pagefile/swap, hibernation, shadow copies, or process memory; deletion is not secure erasure.
- Capture exclusion is not a security boundary (Microsoft's own wording). No claim of screenshot prevention is made anywhere.
- UNC paths are refused by default; opening from network shares needs a product decision.
- Plaintext buffers are dropped but not zeroized in Rust; the WebView holds rendered pixels and its own copies until the page is reset.

## 6. Remaining security requirements (open)

1. Real `bbhelper` from workstream B per SHARED-CONTRACTS §8, signed, with a per-launch secret (desktop-shell-qualification §6) and integration tests against the dev OpenTDF stack.
2. Helper authenticity check before launch (signature / hash pin), and an explicit environment for the child process.
3. Signed MSI/NSIS + signed binaries (SUPPLY-02); updater with rollback protection.
4. Session lifecycle: OIDC (bb-desktop client, PKCE, loopback), refresh token in OS vault, lease TTL, revoke push → discard and close, OS lock → close (DESKTOP-03 proper).
5. TPM device key + attestation and honest `desktop_unattested` labelling (DEVICE-01, OPEN-004).
6. VIEW-04 capture matrix on real hardware (screenshot tools, recording, RDP, multi-monitor, VMs).
7. Crash-dump policy beyond the per-user WER exclusion (LocalDumps, third-party handlers); pagefile/hibernation guidance for managed endpoints (VIEW-03).
8. Fuzzing of the helper output parser and path validator (QA-02).
9. Independent AI review and human SEC review of this workstream.

## 7. CI run log (PR #6, GitHub-hosted runners)

| Run | Commit | desktop-linux | desktop-windows | Notes |
|---|---|---|---|---|
| 46285742810 | 09e3fe4 | pass | **fail** | `ipc_acl` test exe `0xc0000139 STATUS_ENTRYPOINT_NOT_FOUND` (missing Common-Controls manifest in test binaries) → fixed in d253eee |
| 46286356071 | d253eee | pass | **fail** | tests, Tauri build, association check pass; forensic step failed because explicit `frame-src` broke the isolation frame (no `get_state` from the real WebView) → fixed in 1ea2a3f. `secrets` fails from here on: gitleaks `generic-api-key` on a fake token literal added in d253eee (history not rewritten, product owner to decide) |
| 46287532003 | 1ea2a3f | pass | **fail** | real WebView now reaches IPC (`get_state`, `take_document served`), marker scan CLEAN, but the per-run WebView2 folder survived a graceful close → fixed in b9d673c (wipe after `run_return`, bounded retries) |
| 46288810107 | b9d673c | **pass** | **pass** | cargo test 35+5+6+6+1 passed on Windows; capture read-back `Active (0x11)`; unsigned NSIS + MSI built; association present; real app: `open allow`, `get_state`, `take_document served`, `session wipe ok`, container hash unchanged, after-exit scan `CLEAN` |

`ci-ok` does not depend on the desktop jobs (the existing gate was left unchanged; whether to add them is a branch-protection decision for the owner). `ci-ok` currently fails only because of `secrets` (above).
