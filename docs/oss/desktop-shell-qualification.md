# Desktop shell qualification (OSS-03 subset: Tauri v2 for the Windows viewer)

- Status: **desk research only. Not VERIFIED.** No Windows build or test was run. Windows hardware with TPM is blocked by OPEN-004.
- Check date: **2026-11-29** for every claim unless another date is given.
- Labels used below: "(dev knowledge)" means the claim comes from engineering knowledge and was not re-checked at a source today. Each such item must be proven in DESKTOP-01, DEVICE-01 or VIEW-04.

## 1. Pins and licence

| Item | Value | Source |
|---|---|---|
| `tauri` crate | latest is **2.13.0** (2026-11-28). **Proposed pin: 2.12.5** (2026-10-21) or a later 2.12.x that is ≥14 days old. 2.12.6 lands on 2026-11-30. | crates.io API; GitHub releases |
| Licence | Dual **MIT / Apache-2.0** (`LICENSE-MIT`, `LICENSE-APACHE-2.0` in repo root) | repo contents API |
| `tauri-plugin-updater` | 2.14.1 (2026-10-28). Verifies with `minisign-verify = "0.3"`. Uses rustls TLS. | plugins-workspace `plugins/updater/Cargo.toml` |
| `windows` crate (windows-rs) | 0.62.2 (crates.io, updated 2025-10-06). Repo is still active (push 2026-11-28, release tag `74` on 2026-09-03). Licence MIT/Apache-2.0. | crates.io; GitHub |
| WebView on Windows | WebView2 via `webview2-com 0.39` / `wry` | `crates/tauri/Cargo.toml` @ 2.13.0 |
| Rust toolchain | 1.100.1 (ADR-0001) | repo |

## 2. Security model (DESKTOP-01)

- **Trust boundary.** Rust core code is trusted. WebView code reaches the system only through IPC. Tauri security docs (https://v2.tauri.app/security/, read 2026-11-29) say: *"Any code executed in the WebView has only access to exposed system resources via the well-defined IPC layer."*
- **Capabilities, permissions and scopes.** A capability is a JSON/TOML file. It grants a set of permissions to specific windows or webviews. Remote URLs must be listed explicitly before they get any IPC access (dev knowledge, verify).
- **Our rule:** zero remote origins, a single local origin, and only our own commands.
- **Isolation pattern.** Tauri offers an optional sandboxed iframe that intercepts IPC messages and validates them (dev knowledge). This is recommended because our UI renders metadata derived from untrusted documents.
- **CSP.** Tauri injects nonces and hashes into the configured CSP at build time (dev knowledge). Our policy is `default-src 'self'`, no `unsafe-eval`, no remote `script-src`, and `connect-src` limited to IPC only.
- **Network calls happen in Rust, not in the WebView.** The control plane and KAS are called from the native side. The WebView never receives tokens, DEKs or plaintext file bytes beyond what the renderer needs.
- **Advisory history** (GitHub Advisory DB, rust ecosystem):
  - `tauri` CVE-2026-42184 (2026-05-06, medium): *"Origin Confusion Issue that Allows Remote Pages to Invoke Local-Only IPC Commands"*. Affected `>=2.0.0, <=2.11.0`, fixed in **2.11.1**.
  - `tauri` CVE-2024-35222: iframe origin bypass.
  - `tauri-plugin-shell` CVE-2025-31477 (critical): `open` scope.
  - Earlier fs-scope bypasses (2022–2023).
  - **Consequence:** pin ≥2.11.1, ship **no** `shell`, `fs` or `http` plugins to the WebView, and keep CI SCA (cargo-audit or cargo-deny) running.

## 3. Capture exclusion (VIEW-04, E15)

- API: `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)` (value `0x11`).
- The `windows` crate exposes it under `Win32::UI::WindowsAndMessaging`; it is present in the windows-rs `winuser.rdl` metadata and the generated `sys` bindings (GitHub code search, 2026-11-29). The Tauri `WebviewWindow` exposes `hwnd()` on Windows (dev knowledge).
- Microsoft documentation (https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwindowdisplayaffinity, page updated 2025-07-01) states these limits:
  - The window must be **top-level** and **owned by the calling process**.
  - It works only while **DWM is composing**.
  - `WDA_EXCLUDEFROMCAPTURE` requires **Windows 10 version 2004+**. Older builds fall back to `WDA_MONITOR` (the window shows as black).
  - Quote: *"unlike a security feature or an implementation of Digital Rights Management (DRM), there is no guarantee … will strictly protect windowed content."*
- **Product claim must stay limited.** We can claim the content is excluded from public OS capture APIs on supported builds. We cannot claim prevention against kernel or driver capture, VMs or RDP (to test), hardware capture, or cameras. This matches the product contract ("Do not promise universal screenshot prevention").
- Child windows: the viewer must stay a single top-level window, and every popup must get its own affinity call. The plan should include a test for every native dialog.

## 4. TPM-backed, non-exportable device key (DEVICE-01)

- **Path (dev knowledge, to verify on hardware):**
  - CNG `NCryptOpenStorageProvider(MS_PLATFORM_CRYPTO_PROVIDER)` (the "Microsoft Platform Crypto Provider", backed by TPM 2.0).
  - `NCryptCreatePersistedKey` with ECDSA P-256 (or RSA-2048), then `NCryptFinalizeKey`, then `NCryptSignHash`.
  - TPM keys cannot be exported by construction. On the software KSP, `NCRYPT_EXPORT_POLICY_PROPERTY` = 0 is only a policy flag, not hardware isolation.
- `ncrypt` bindings exist in windows-rs (`metadata/win32/ncrypt.rdl`; GitHub code search shows `NCryptCreatePersistedKey`).
- Microsoft CNG docs confirm CNG KSP architecture and ECDSA P-256/384/521 support (https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-and-retrieval). That page does **not** describe the Platform Crypto Provider; the TPM specifics are unverified there.
- **Assurance labelling (DEVICE-01: "attest or label assurance accurately"):**
  - Only claim "hardware-bound" when the key was created on the PCP and its attestation was verified.
  - TPM key attestation needs an AIK and an EK certificate chain (for example via AD CS, or our own verification of the TPM's EK certificate, which needs a manufacturer CA list).
  - Otherwise label the device `software-key` and apply a lower policy tier.
  - **SEC-Q6.**
- Algorithm choice: ES256 (P-256) matches DPoP/JWS and the OpenTDF SRT allow-list (`srtSignatureAlgorithms`: asymmetric only).

## 5. Code signing and updater signing (SUPPLY-02, E14)

- **Updater.** Signature checking *"cannot be disabled"*. TLS is enforced in production unless `dangerousInsecureTransportProtocol` is set (https://v2.tauri.app/plugin/updater/, read 2026-11-29). The signature is minisign (Ed25519) via `minisign-verify`. The public key is embedded in config, and a runtime key override exists for rotation.
  - Our rules: keep the signing key in an HSM or offline (SEC owns it). Do not use `TAURI_SIGNING_PRIVATE_KEY` on shared CI runners without protected environments.
  - The update manifest needs rollback protection (refuse a lower version). This is our job, to be verified in E14.
- **Windows Authenticode** for the MSI/NSIS installer and binaries is a separate step. Options are EV/OV certificates or Azure Trusted Signing (cost decision; dev knowledge). The Tauri bundler supports `signCommand` (dev knowledge).
- **File association** `.blackbox` is registered by the installer (DESKTOP-02).

## 6. Where OpenTDF runs on the desktop

- There is no official Rust OpenTDF SDK (see opentdf-qualification.md §4.11).
- Option A: a **signed Go helper** that embeds the OpenTDF Go SDK v0.36.x. It runs as a child process of the Tauri core with stdin/stdout IPC, launched with a per-launch random secret, and never sees the WebView.
- Option B: link the Go SDK as a c-archive into the Rust binary. This means one process, but two runtimes and harder memory hygiene.
- Option C: a Rust re-implementation of the TDF3 reader. This is a protocol implementation (not new primitives), but it is unqualified code on the most sensitive path. **Rejected for v1.**
- **Proposed: A**, which keeps upstream unmodified and makes the plaintext boundary explicit. The DPoP key in the helper is ephemeral per lease (the Go SDK has no `crypto.Signer` hook). The TPM key proves the device at **lease issuance**. See the crypto architecture proposal.

## 7. Alternatives

| Shell | Licence | Assessment |
|---|---|---|
| **Tauri v2** | MIT/Apache-2.0 | Small Rust core, explicit IPC permission model, signed updater, native Win32 access via windows-rs. WebView2 depends on the Evergreen runtime, which Microsoft patches. Risk: WebView2 version drift; pin a Fixed Version runtime for managed deployments (dev knowledge). |
| Electron | MIT | Mature, but Node in the main process and a bundled Chromium mean a larger attack surface and more patch burden. Context isolation and sandbox must be configured correctly. The capture API is the same (via native module). Loses on footprint and IPC hardening defaults. |
| Native WinUI 3 / WPF (C#) | MIT (WinAppSDK) | Best Windows integration (CNG and affinity are trivial). Windows-only, so no shared UI with web. Crypto boundary would be .NET calling the Go helper. Strong fallback if Tauri fails DESKTOP-01. |
| Qt 6 | LGPL-3.0 / GPL / commercial | Native rendering, no WebView. LGPL obligations (relinking) or commercial cost. Rejected unless PDF rendering needs it. |

## 8. Verdict

**Conditional GO** for Tauri v2 (≥2.11.1, pin 2.12.x).

Conditions:
- No remote origins and no fs/shell/http plugins exposed to the WebView.
- Isolation pattern enabled; CSP as in §2.
- Crypto and network live in native code plus the Go helper.
- Capture exclusion is measured on a published OS matrix.
- Device-key assurance is labelled honestly.
- Proof is required on real Windows/TPM hardware (OPEN-004).
