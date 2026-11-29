# ADR-0014: Mobile client architecture (iOS, Android)

- Status: **proposed: planning only**. Requires human SEC and product approval. An agent must not mark it accepted.
- Date: 2026-11-29
- Deciders: SEC (approver), product owner, ARCH, MOBILE, E2EE. Drafted by a Claude agent.
- Tasks: MOBILE track (directive §14); gap G11
- Detail: `docs/architecture/mobile.md`

## Context
- The directive (§2, §4) requires iOS and Android apps for four things:
  - cryptographic device identity, hardware-backed where available;
  - viewing results and files;
  - signing approvals;
  - revoking devices, plus a kill switch.
- **Nothing exists yet.** The dependencies are still at research or prototype stage:
  - the E2EE protocol (#12, proposed);
  - capability approvals (G4, not started);
  - device attestation (DEVICE-01, not started);
  - the TDF key-release path (#14, dev stack).
- **No upstream OpenTDF SDK targets iOS.** The opentdf GitHub org has Go, Java and JS SDKs (checked 2026-11-29).

## Decision (proposed)
1. **v1 scope.** Sign-in and enrolment, sensitive-action approval, and device/session revocation plus the kill switch.
   - Document viewing is v1.1, gated on Q1.
   - No offline decryption, no editing, no terminal or GUI control.
2. **Native apps.** Swift on iOS and Kotlin on Android, with **one shared Rust core** for E2EE, framing and policy via UniFFI. This is the same core as the desktop Supervisor, so one implementation gets one review.
3. **Keys in hardware.**
   - Identity key: P-256 in the Secure Enclave or Android Keystore (StrongBox preferred, otherwise TEE), non-exportable.
   - Approval key: separate, with per-use biometric authentication.
   - Noise static key: X25519, wrapped at rest by a hardware key (E2EE-Q4).
4. **Attestation is a signal, not a gate on its own.**
   - Signals: App Attest, Android key attestation and Play Integrity, all verified server-side.
   - They feed the assurance label (SEC-Q6), which tenant policy uses.
5. **Authentication.** OIDC Authorization Code + PKCE S256 through the system browser (RFC 8252) with AppAuth.
   - Claimed HTTPS redirects.
   - DPoP proofs signed by a hardware ES256 key.
6. **Transport.**
   - TLS for transport, with SPKI pinning plus a backup pin for the SaaS control plane only.
   - All content goes over the E2EE channel.
   - Push carries no content.
7. **Document access.**
   - Memory-only plaintext, no caches or export, an online key-release decision per open, and lease/renew with close-on-failure.
   - Screen protections (FLAG_SECURE; detect-and-blur on iOS; watermark) are documented as **deterrence, not prevention**.

## Alternatives considered
- **Cross-platform UI framework** (Flutter, React Native): a larger dependency and TCB around key handling, with native bridges needed anyway for SE/Keystore and attestation. Not rejected for the UI layer, but key handling stays native and Rust. Revisit at implementation.
- **Embedded WebView login.** Forbidden by RFC 8252 best practice (credential exposure to the app). Rejected.
- **Mobile as a thin web app (PWA).** No hardware key access with the needed access control, and no attestation. Rejected.
- **Native TDF decryption on day 1.** It needs an iOS TDF client that does not exist upstream, and it puts DEKs on phones. Deferred (Q1).

## Consequences
- **Positive:**
  - Approvals become hardware-key-bound and biometric-gated.
  - One reviewed Rust core serves all clients.
  - A narrow v1 limits the attack surface.
- **Negative:**
  - It depends on four unfinished tracks (E2EE, POLICY, DEVICE, TDF).
  - It needs paid developer accounts and macOS build runners (human, cost).
  - Attestation verification is operationally heavy: root rotation, revocation lists, availability.
  - iOS cannot prevent screenshots.
- **Revisit if:**
  - upstream ships a mobile OpenTDF SDK;
  - a standard hybrid-PQ E2EE version ships (ADR-0013);
  - customers require MDM-managed app configuration (managed app config, Android Enterprise).

## Questions for humans
- **Q1:** how documents are viewed. Choose between: (a) native TDF client, (b) desktop-relayed rendering over E2EE, (c) defer. Proposal: (c), then (a).
- **Q2:** minimum assurance label for approvals (hardware only?), and treatment of devices without Play services or App Attest.
- **Q3:** whether biometrics are required for viewing as well as for approvals.
- **Q4:** TLS pinning policy, especially for self-hosted tenants.
- **Q5:** spending: Apple and Google developer accounts, push credentials, CI runners.

## Verification
None. This is planning only. Before the status can move past DESIGNED:
- a device-matrix test plan (real iOS and Android hardware; StrongBox and non-StrongBox);
- attestation negative tests (emulator, tampered app, replayed assertion);
- a forensic no-plaintext-at-rest scan;
- revocation-while-viewing tests;
- the E2EE adversarial suite running on device builds.
