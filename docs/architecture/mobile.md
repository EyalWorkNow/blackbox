# Mobile clients (iOS, Android): architecture plan (workstream I)

- Status: **DESIGNED (planning only)**. No mobile code exists. Nothing here is implemented, tested, human-reviewed or approved.
- Date: 2026-11-29. Author: Claude agent. Decision record: `docs/adr/0014-mobile-architecture.md` (proposed).
- Inputs:
  - MASTER_DIRECTIVE §2 and §4 "Mobile client" (#10)
  - `docs/security/e2ee-protocol.md` and ADR-0008 (#12)
  - `docs/security/crypto-architecture-proposal.md` (main)
  - ADR-0006 and the TDF slice (#14)
  - `docs/security/revocation-recovery.md` (#7)
  - `docs/security/secrets-architecture.md` (#11)
- Platform claims below cite vendor documentation. **None has been verified on a real device in this project.** OPEN-004 and HB-7 cover hardware.

## 1. Minimum functional scope (v1)

| # | Function | Why it is in v1 | Server-side authority |
|---|---|---|---|
| M1 | **View protected documents** (read-only; PDF and images first). **Deferred to v1.1, gated on ADR-0014 Q1**; v1 ships M2–M4 | Directive §2/§4 "viewing results, files and screenshots" | Key release only through the gateway and control-plane decision (ADR-0006, INV-D4) |
| M2 | **Approve sensitive operations** (directive §8 list) with a hardware-key signature bound to the exact action | Mobile approval is a core product promise | Capability verified at execution, not at approval time (directive §8) |
| M3 | **Revoke devices and sessions; kill switch** (directive §11) | Recovery from a lost or stolen device | Revocation is ledgered (#7) |
| M4 | Sign-in, device enrolment, list of trusted devices | Prerequisite for M1–M3 | OIDC + device record |

**Out of v1:**
- editing or uploading documents;
- offline document access;
- terminal and GUI control of a desktop (they need the E2EE Terminal channel and a mobile UI threat review);
- agent task creation beyond approve/deny.

## 2. Platform security model

### 2.1 iOS / iPadOS
- **Device identity key (`IK_dev`):** a P-256 key generated inside the **Secure Enclave**, non-exportable.
  - Sources: https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave and CryptoKit `SecureEnclave.P256`.
  - The Secure Enclave supports only NIST P-256, which is why the E2EE design uses a two-key model (E2EE-Q4).
- **Access control:** `SecAccessControlCreateWithFlags` (https://developer.apple.com/documentation/security/secaccesscontrolcreateflags).
  - The identity key gets `.privateKeyUsage`.
  - A **separate approval key** gets `.privateKeyUsage` + `.biometryCurrentSet` (or `.userPresence` if a passcode fallback is accepted, a policy decision).
  - With `.biometryCurrentSet`, enrolling a new fingerprint or face invalidates the key. That is intended: a new biometric means re-enrolment.
- **Keychain:** items use `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (no iCloud Keychain sync, no restore to another device): https://developer.apple.com/documentation/security/ksecattraccessiblewhenunlockedthisdeviceonly
  - The wrapped Noise static key, the HPKE key and the pinned-peer store live there or in files with `NSFileProtectionComplete`.
- **Attestation:** App Attest (`DCAppAttestService`), documented at https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity
  - **What it proves:** the request comes from a genuine instance of our app on a genuine Apple device, and the attest key is SE-generated.
  - **What it does not prove:** that the device is uncompromised or that the user is legitimate.
  - **Server work:** verify the attestation object and the assertion counter.
  - **Availability:** not available on every device or context (`isSupported`), so the fallback path must be defined.
  - **DeviceCheck** (two bits per device, https://developer.apple.com/documentation/devicecheck) is a coarse abuse signal only.
- **Attestation is an input to the assurance label** (`hw-se` + `attested`). It is never the only gate (directive §3: no single layer).

### 2.2 Android
- **Android Keystore** (https://developer.android.com/privacy-and-security/keystore): hardware-backed in the TEE.
  - Prefer **StrongBox** (`setIsStrongBoxBacked(true)`, Android 9+) and fall back to TEE. The assurance label records which (`hw-strongbox` / `hw-tee`).
  - Key generation uses:
    - `setUserAuthenticationRequired(true)` + `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)` for the approval key (per-use authentication);
    - `setUnlockedDeviceRequired(true)`;
    - `setInvalidatedByBiometricEnrollment(true)`.
- **Key attestation** (https://developer.android.com/privacy-and-security/security-key-attestation).
  - The control plane verifies the certificate chain to Google's attestation roots, the attestation security level (StrongBox/TEE), the app package and signing-cert digest, and the verified-boot state.
  - It also checks the published attestation revocation list.
  - The chain and root handling must be kept current (Google rotates roots and uses remote key provisioning). This is an operational dependency.
- **Play Integrity API** (https://developer.android.com/google/play/integrity): device, app and account verdicts, decrypted and verified server-side.
  - It depends on Google Play services, so it is **unavailable** on devices without Play (some enterprise and de-Googled fleets).
  - Tenant policy decides whether those devices are refused or labelled lower.
  - Like App Attest, it is a signal, not a guarantee.
- **Storage:** app-private storage only, no external storage, `android:allowBackup="false"` plus data-extraction rules that exclude everything. Keys are never exportable.

### 2.3 Assurance labels (shared with desktop, SEC-Q6)
`hw-se` / `hw-strongbox` / `hw-tee` × `attested` / `unattested`, plus `software` (emulators, unsupported devices). Tenant policy can require a minimum label per action class. Approvals for sensitive actions should require a hardware label: a proposal, to be decided by SEC.

## 3. Authentication
- **OIDC Authorization Code + PKCE S256** through the **system browser**, never an embedded WebView (RFC 8252 "OAuth 2.0 for Native Apps", https://www.rfc-editor.org/rfc/rfc8252; RFC 7636, https://www.rfc-editor.org/rfc/rfc7636).
  - iOS uses `ASWebAuthenticationSession` (https://developer.apple.com/documentation/authenticationservices/aswebauthenticationsession).
  - Android uses Custom Tabs (https://developer.chrome.com/docs/android/custom-tabs).
  - Redirects: claimed HTTPS links (Universal Links / App Links), not custom schemes, to avoid redirect hijacking (RFC 8252 §7.2).
- **Library:** AppAuth-iOS (https://github.com/openid/AppAuth-iOS) and AppAuth-Android (https://github.com/openid/AppAuth-Android), both Apache-2.0 per their repositories.
  - The license must be re-checked at the pinned version, and the projects qualified under OSS rules (registry, CVE history, maintenance).
- **Sender-constrained tokens:** DPoP (RFC 9449, https://www.rfc-editor.org/rfc/rfc9449) with an **ES256 key in the Secure Enclave or Keystore**.
  - Unlike the desktop OpenTDF SDK path (`crypto-architecture-proposal.md` §3, SEC-Q7), a native mobile client signs its own DPoP proofs, so the key can stay in hardware.
  - Keycloak supports DPoP (`identity-and-keys-qualification.md`).
- **Refresh tokens:** stored in the Keychain/Keystore, short-lived, rotated, and revoked server-side on device revocation (Keycloak refresh-token revocation must be enabled, as already noted in OSS-03). The OAuth security BCP (RFC 9700, https://www.rfc-editor.org/rfc/rfc9700) is the checklist.
- **Step-up:** sensitive approvals require the hardware approval key (biometric or user presence) **and** a server-side policy check. A Keycloak step-up (ACR) may be required in addition, as a POLICY decision.

## 4. Encrypted communication
- **TLS to the control plane and relay** protects metadata and tokens. **It is not E2EE** (directive §5).
- **TLS pinning:**
  - Options: iOS `NSPinnedDomains` (https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity/nspinneddomains); Android Network Security Config `<pin-set>` with an expiration (https://developer.android.com/privacy-and-security/security-config).
  - **Risks:** a bad pin bricks the app until an update ships. Pins must be SPKI pins of our own issuing CA or intermediate, plus at least one backup key, never a leaf certificate.
  - **Self-hosted tenants** have their own CAs. Pinning then has to be per tenant configuration, delivered at enrolment.
  - **Proposal:** pin for the SaaS control plane only, with a backup pin and an expiry. Rely on E2EE, not TLS, for content.
  - Decision: SEC.
- **E2EE channel:** the Noise design from #12. Pairing is `IKpsk1` via QR; sessions are `KK` per purpose (Control, Files). The shared Rust core is reached through **UniFFI**.
  - UniFFI: https://github.com/mozilla/uniffi-rs. Its license is MPL-2.0 per the repository; this must be checked at the pinned version (see `docs/legal/commercial-distribution.md`).
  - Mobile uses the Control purpose for approvals and the Files purpose for document and screenshot results.
  - Not verified: iOS/Android builds and the UniFFI layer (E2EE-T2).
- **Push notifications** (APNs/FCM) carry **no content and no secrets**: only an opaque wake-up id. The app then fetches over TLS plus E2EE.
  - Apple and Google see push metadata, and the timing of approvals leaks to them. This is documented as residual risk MR-4.

## 5. Controlled document access
- **No plaintext at rest.**
  - The DEK and decrypted bytes live only in process memory for the view session.
  - Rendering happens from memory (PDF via a native renderer such as PDFKit on iOS or `PdfRenderer` on Android, fed from memory or a pipe, not a file path, where the API allows it).
  - No caches, no share sheet, no "open in", no clipboard for protected content, no thumbnails written to disk.
  - Any unavoidable temporary file gets `NSFileProtectionComplete` (iOS) and is excluded from backup. A test must check it is deleted.
  - **Unverified:** whether the platform renderers write their own caches. This needs a forensic scan test like the desktop's `session_forensics`.
- **Screenshot and recording protections and their limits:**

  | Platform | Mechanism | What it does | Limits |
  |---|---|---|---|
  | Android | `WindowManager.LayoutParams.FLAG_SECURE` (https://developer.android.com/reference/android/view/WindowManager.LayoutParams#FLAG_SECURE) | Blocks screenshots, screen recording and display on non-secure displays; blanks the app in Recents | Rooted or instrumented devices bypass it. A second camera is not stopped. Accessibility services can still read on-screen text from views (render protected text as bitmaps where possible). |
  | Android 14+ / 15+ | Screenshot detection callback (Android 14) and screen-recording detection (Android 15); see https://developer.android.com/about/versions/14/features/screenshot-detection and the Android 15 feature notes | Detection and audit only | Detection is after the fact. Version-dependent. |
  | iOS | **No public API blocks screenshots.** `UIApplication.userDidTakeScreenshotNotification` (after the fact) and `UIScreen.isCaptured` / `sceneCaptureState` (recording, mirroring) let the app blur content and audit | Detect, blur and log | The screenshot is already taken when the notification arrives. Undocumented tricks (secure text-field layers) must not be relied on. |
  | Both | Visible per-user watermark (VIEW/WATER track) | Deterrence and attribution | Not prevention |

  **The product contract states that screen protections are deterrence, not prevention** (consistent with RR-5 and the desktop's `SetWindowDisplayAffinity` note).
- **Jailbreak/root detection** may be used only as a lowering signal, never as a guarantee.

## 6. Revocation behaviour
- **Online check, every time.**
  - Each document open is a fresh key-release decision (gateway → control plane → ledger, INV-D4).
  - Each approval is verified server-side at execution against current device and session state.
  - Nothing is cached across opens, as on the desktop (`crypto-architecture-proposal.md` §4).
- **Offline:**
  - **No offline decryption in v1** (SEC-Q8).
  - Approvals cannot be given offline: the approval must reach the server, which re-checks at execution.
  - Offline TTL for already-open content: an open document closes and zeroizes when the lease/renew interval passes without a successful renew (proposal L = 5 min, renew 60 s; SEC-Q10/OPEN-006).
- **Push revoke:** `lease.revoked` / `device.revoked` → close the viewer, wipe in-memory keys, and delete local key material if the *device itself* is revoked.
  - A lost push is covered by the renew failure.
- **Limits:**
  - Revocation does not recall plaintext or keys already delivered (RR-5).
  - A phone that stays offline keeps whatever is in memory until its lease expires.
  - Local key deletion on revoke happens only when the app runs and learns of the revocation. The server-side deny is the authority, not the client.
- **Stolen unlocked phone:** a valid device until revoked (E2EE threat E-12). The approval key's per-use biometric limits approvals, not viewing. Viewing may also be gated behind biometrics (product decision).

## 7. Components reusable from the desktop and server

| Component | Reuse on mobile | Evidence / gaps |
|---|---|---|
| E2EE core `crates/e2ee-proto` (Rust, `snow`) | **Yes, planned** via UniFFI | Not built for iOS/Android yet (E2EE-T2); `snow` unaudited (`noise-snow-assessment.md`) |
| Gateway, decision and ledger (server) | **Yes**, unchanged: mobile is another client | ADR-0006 rev 2 |
| `bbhelper` (Go, OpenTDF Go SDK v0.36.0) | **Possible only via `gomobile bind`** (https://pkg.go.dev/golang.org/x/mobile/cmd/gomobile) | Unverified. It adds a Go runtime to the app. The SDK DPoP-key limitation (exportable keys only) would come with it. |
| **OpenTDF SDKs** | Upstream SDKs in the `opentdf` GitHub org (checked 2026-11-29 with `gh api search/repositories q=org:opentdf`): **Go** (`platform/sdk`), **Java** (`java-sdk`, `maven.compiler.release` 11, uses Bouncy Castle), **JavaScript/TypeScript** (`web-sdk`) | **No Swift/iOS or Kotlin-native SDK repository exists in the org.** OpenTDF docs describe the Java SDK as suitable for "Android development" (`docs/sdks/quickstart/index.mdx` in `opentdf/docs`), but no Android CI, sample or test was found (code search for "android" in the org: only docs and lockfiles). Bouncy Castle on Android conflicts with the platform's bundled provider: to verify. |
| Profile validator (`internal/profile`, Go) | Reimplement or wrap | Parsing and limits only, no crypto. Must match `bbx-tdf3-v1` exactly; shared test vectors are needed. |
| Desktop viewer hardening patterns (one-shot plaintext hand-out, forensic scan test) | Pattern reuse | Tests must be rewritten per platform |

**Options for M1 (document viewing). Decision: ADR-0014 Q1.**
- **(a) Native TDF client on the phone.**
  - Android: Java SDK. iOS: gomobile Go SDK, or a new Swift client.
  - This puts the DEK on the phone, and needs an iOS SDK that does not exist upstream.
- **(b) Desktop-relayed viewing.** The user's paired desktop helper decrypts and sends rendered pages over the E2EE Files channel.
  - There is no TDF client on mobile, and the DEK never reaches the phone.
  - It needs an online desktop and gives a weaker UX.
- **(c) Defer M1** until (a) is qualified. Ship approvals and revocation (M2–M4) first.
- **Proposal: (c), then (a).** (b) is a possible interim.

## 8. Maturity dependencies (what must exist first)
1. **E2EE protocol approved** (ADR-0008, E2EE-Q1/Q2), E2EE-T2 (mobile builds plus UniFFI) and E2EE-T7 (real relay).
2. **Device enrolment service** with attestation verification: App Attest, Android key attestation, Play Integrity. This is DEVICE-01, generalised beyond the Windows TPM.
3. **Capability-bound approvals** (POLICY, gap G4): action, parameters, target, policy version, nonce, expiry and use count, verified at execution. The secrets-broker capability (#11) is a prototype of the verifier side only.
4. **Revocation authority exposed to clients** (INV-D4) and the push channel for `lease.revoked`.
5. **TDF path hardening** (G6) before any mobile key release.
6. **Human decisions with cost** (HB-6-like): Apple Developer Program and Google Play developer accounts, push certificates and keys, mobile code signing. Also macOS CI runners for iOS builds (spending: human).
7. **Export-control and app-store encryption declarations** (`docs/legal/commercial-distribution.md`).

## 9. Residual risks specific to mobile (proposed register entries)

| ID | Risk | Mitigation | Residual |
|---|---|---|---|
| MR-1 | Screenshot or photo of displayed content | FLAG_SECURE, detect-and-blur on iOS, watermark | Not preventable |
| MR-2 | Compromised (jailbroken/rooted) device extracts in-memory DEK or plaintext | Hardware keys, attestation signals, short leases | Content viewed on that device is exposed |
| MR-3 | Stolen unlocked phone | Biometric per-use approval key, remote revoke | Viewing until revoked (if not biometric-gated) |
| MR-4 | Push providers (Apple, Google) see notification metadata and timing | No content in push | Metadata and timing leak |
| MR-5 | Attestation services unavailable or wrong (no Play services; App Attest unsupported) | Labelled lower assurance; tenant policy | Policy-dependent |
| MR-6 | Pinning misconfiguration bricks the app | Backup pins, expiry, SaaS-only pinning | Availability |
