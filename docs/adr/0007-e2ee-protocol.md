# ADR-0007: Mobile ↔ desktop E2EE protocol

- Status: **proposed. Requires human SEC approval** (E2EE-Q1..Q9 in `docs/security/e2ee-protocol.md` §13; MASTER_DIRECTIVE §18 "cryptographic approval")
- Date: 2026-11-29
- Deciders: SEC (approver), ARCH, MOBILE, DESKTOP. Drafted by a Claude agent.
- Tasks: E2EE track (directive §5, §14); E2EE-T1..T9

## Context

The directive (§4, §5) requires a mobile ↔ desktop channel through a cloud relay that **cannot decrypt** content. It must provide:
- authenticated key exchange, FS and replay protection;
- QR-verified pairing;
- per-purpose keys, rotation and revocation;
- no key substitution, no downgrade, and safe reconnect;
- encrypted files, screenshots and terminal output;
- size limits and at-rest encryption.

It forbids inventing cryptography and requires a comparative OSS review.

The review is in `docs/oss/e2ee-transport-qualification.md` (2026-11-29):
- Noise/`snow` (Apache-2.0 OR MIT) fits a 1:1 channel with a small TCB, but has **no formal audit**.
- OpenMLS (MIT) is over-scoped for two parties.
- libsignal is **AGPL-3.0** and unsupported outside Signal.
- boringtun (BSD-3) is a layer-3 tunnel with no pairing, and its releases are untagged.
- HPKE (`hpke`, MIT/Apache) is one-shot with no FS, so it is useful only for queued blobs.

## Decision (proposed)

1. **Live channels use the Noise Protocol Framework rev 34 through `snow` = 0.10.0.** Features: `25519`, `ChaChaPoly` and `BLAKE2s` only.
   - Pairing: `Noise_IKpsk1_25519_ChaChaPoly_BLAKE2s`. The QR carries the desktop static key, the identity key and a one-time PSK.
   - Sessions: `Noise_KK_25519_ChaChaPoly_BLAKE2s`, with pinned statics.
   - Every reconnect is a new handshake.
2. **Negotiation is bound into the Noise prologue**, and both sides enforce `MIN_VERSION`.
   - Both clear-text hellos are included: the offered versions, the selection, the purpose, the ids, the session id and a fresh responder nonce.
   - Neither handshake message 1 carries application data.
3. **One Noise session per purpose** (Control, Terminal, Files), each with a frame allow-list. Noise `REKEY` is used within a session, and a forced re-handshake at least every 24 h.
4. **Device identity** is a hardware P-256 key (Secure Enclave / StrongBox / TPM), with a software fallback that is labelled as such.
   - It signs a certificate binding the X25519 Noise static key.
   - The static key is wrapped at rest by a hardware-backed key.
5. **Payloads queued for an offline device** use RFC 9180 HPKE `mode_auth` (DHKEM-X25519/HKDF-SHA256/ChaCha20-Poly1305), plus an identity-key signature. Live data never uses this path.
6. **The relay and TLS are outside the E2EE trust boundary.** Model providers are a separate, explicit trust boundary: E2EE ends at the desktop.

## Alternatives considered

- **Noise XX for pairing, with a manual fingerprint compare.** IK makes key-substitution resistance structural instead of a user step.
- **Noise IKpsk2 (WireGuard).** Rejected after the prototype showed the responder accepts msg1 without PSK proof in a 2-message pattern.
- **MLS / OpenMLS.** Group protocol with a larger parser and state surface (5 GHSAs in 2026), and it needs a delivery-service design. Revisit for multi-party sessions.
- **Signal / libsignal.** AGPL-3.0 and "use outside of Signal is unsupported".
- **WireGuard / boringtun.** IP tunnel with no pairing, purposes or application framing. It needs OS VPN entitlements. Kept as a possible separate "network access" feature.
- **age.** No sender authentication or FS; at most a user file-export format.
- **Custom P-256 DH inside Noise**, so the static key could be hardware-held. It is not in the Noise spec, so it is non-standard and rejected.

## Consequences

**Positive:**
- A small, analysable protocol surface.
- One Rust implementation for all five OSes (mobile via UniFFI).
- Each property in directive §5 maps to a running negative test.

**Negative:**
- `snow` is unaudited and slowly maintained, so we carry review cost (E2EE-Q2).
- No PQ in v1 (E2EE-Q3).
- No post-compromise security beyond re-handshakes.
- Metadata stays visible to the relay.
- The static key is software (wrapped), not in hardware.

**Reversibility:** high. The library can be swapped (e.g. `clatter`) without wire changes. A protocol change ships as a new version, and the downgrade rules already handle that.

**Revisit if:**
- a `snow` advisory has no timely fix;
- a standard hybrid-PQ Noise appears;
- multi-party sessions become a requirement;
- a FIPS-validated build is required.

## Verification

- `crates/e2ee-proto`: `cargo test` gives 27 positive and adversarial tests. All passed on 2026-11-29 on `aarch64-apple-darwin` with Rust 1.100.1. Manual mutation checks are listed in `docs/security/e2ee-protocol.md` §14.
- Before the status moves past DESIGNED:
  - E2EE-T1..T9 (vectors, cross-platform builds, fuzzing, hardware at-rest, revocation freshness, CI SCA, real relay, HPKE, human review).
