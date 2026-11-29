# BLACKBOX mobile ↔ desktop E2EE protocol

## Status

| Field | Value |
|---|---|
| Overall status | **DESIGNED** (MASTER_DIRECTIVE §16) |
| Crypto selection | **PROPOSED**: needs human SEC approval (§13). It is AI-authored and has had no human review |
| Prototype | `crates/e2ee-proto` is **UNIT_TESTED** on `aarch64-apple-darwin` only. It is not IMPLEMENTED in any product component |
| Track | E2EE |
| Date / author | 2026-11-29, Claude agent |
| Evidence | `docs/oss/e2ee-transport-qualification.md`; ADR-0008 (proposed); `crates/e2ee-proto` tests |
| Rule | No new cryptography. Primitives and handshakes come from the Noise Protocol Framework rev 34 (`snow` 0.10.0), RFC 9180 HPKE and platform P-256 ECDSA. This design only composes them: prologue contents, framing, policy, key storage |

## 1. Scope and trust boundaries

```text
 Mobile app ──TLS──► Cloud relay / control plane ──TLS──► Desktop Security Supervisor ──► brokers ──► agent ──TLS──► model provider
   │                        (UNTRUSTED for content)                      │                              (sees what it is sent)
   └──────────────── Noise E2EE channel (this document) ─────────────────┘
```

- **E2EE endpoints:** the mobile app process and the desktop Security Supervisor process. Nothing in between holds a content key, and that includes the relay, the control plane, push services, load balancers and CDNs.
- **The relay is treated as fully malicious.** It may read, drop, delay, reorder, replay, modify and inject bytes. It may pretend to be either endpoint and keep every transcript forever. It knows all metadata it routes. It cannot read the QR code shown on the desktop screen.
- **The relay cannot be stopped from doing these:**
  - **denial of service** (drop everything);
  - **traffic analysis** (who talks to whom, when, sizes, volume);
  - learning **device ids**.
- **Out of scope:**
  - A compromised endpoint. Malware on the phone or desktop with the user's privileges sees plaintext. It also defeats on-screen confirmation (product contract; threat-model AV-END).
  - Side channels on the endpoint.

### 1.1 TLS to the relay is NOT E2EE

Clients reach the relay over TLS 1.3 (with certificate pinning to our CA set on mobile). That TLS:
- protects only the hop to the relay. The relay terminates it and sees whatever is inside;
- authenticates the **relay** to the client, not the peer device;
- is kept for metadata confidentiality against network observers and to authenticate the client to the control plane. **No security claim in this document rests on it.**

Every claim below holds even if the relay's TLS private key and the whole cloud account are compromised.

### 1.2 External model-provider trust boundary

E2EE ends at the desktop Supervisor. Agent sessions (Claude Code, Codex and similar) then send prompts, file contents, terminal output and screenshots to the **model provider's cloud over the provider's TLS**.

- **That content is visible to the provider** and is processed under the provider's retention terms. This includes tasks the user typed on the phone, which travel E2EE to the desktop and then go to the provider in the agent's request.
- E2EE does not, and cannot, protect data from a service the user's agent deliberately sends it to.
- **Required product behaviour** (owned by AGENT/POLICY; listed here so it is not lost):
  1. The UI labels any session that talks to an external provider, naming the provider.
  2. Secrets are never placed into model context by default (VAULT, §6 of the directive).
  3. A tenant policy can restrict which providers are allowed. Options include local models and providers under zero-data-retention contracts.
  4. The audit log records which provider received content in each session. It records the fact, never the content.
- Prompt injection in provider responses is handled by the POLICY/SANDBOX tracks. **E2EE gives no protection against it.**

## 2. Keys

| Key | Algorithm | Where it lives | Lifetime | Purpose |
|---|---|---|---|---|
| **Identity key** `IK_dev` | P-256 ECDSA (SHA-256) | **Hardware, non-exportable** where present (§3) | Life of the device enrolment | Signs static-key certificates, revocations and approvals |
| **Noise static key** `S_dev` | X25519 | Software key, **wrapped at rest** by a hardware-backed key (§8) | Rotated ≤ 90 days or on demand (§6.3) | Noise `s` in pairing and sessions |
| **Static-key certificate** | `IK_dev` signature over `(ctx, device_id, S_dev.pub, issued_at)` | Sent in the pairing handshake and on rotation | Until rotation | Binds the Noise key to the device identity |
| **Ephemeral keys** | X25519 | Memory only | One handshake | Forward secrecy (`ee`, `es`, `se`) |
| **Pairing PSK** | 256-bit random | Desktop memory + QR code only | ≤ 120 s, single use, closed after 3 failures | Proves the initiator saw the QR |
| **Transport keys** | ChaCha20-Poly1305, derived by Noise `Split()` | Memory only | One session per purpose, rekeyed (§6.2) | Channel encryption |
| **HPKE key** `H_dev` | X25519 (RFC 9180 DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305) | Wrapped at rest like `S_dev` | Rotated with `S_dev` | Queued payloads to an offline device only (§9.4) |
| **At-rest wrapping key** | AES-256-GCM or ECIES, platform-native (§8) | Hardware-backed key store | Device lifetime | Wraps `S_dev`, `H_dev`, pinned-peer store |

## 3. Device identity: hardware-backed where available

The hardware stores on every target platform hold **P-256** keys, not X25519:
- Apple **Secure Enclave**: P-256 only.
- Android **StrongBox** / TEE Keystore: EC P-256, RSA.
- **TPM 2.0**: P-256 and RSA.

So the design uses two keys **[E2EE-Q4]**:
- the hardware P-256 key (`IK_dev`) as the **root identity**, which never leaves the chip;
- a software X25519 Noise static key, bound to it by a signed certificate and wrapped at rest by hardware.

| Platform | `IK_dev` | Assurance label | Notes |
|---|---|---|---|
| iOS / iPadOS | Secure Enclave, `kSecAttrTokenIDSecureEnclave`, access control `.privateKeyUsage` (+ optional `.userPresence` for approvals) | `hw-se` | App Attest can add an attestation (MOBILE track) |
| Android | Keystore with `setIsStrongBoxBacked(true)` if available, else TEE | `hw-strongbox` / `hw-tee` | Key attestation chain verified by the control plane at enrolment |
| macOS | Secure Enclave (Apple silicon / T2) via CryptoKit `SecureEnclave.P256` | `hw-se` | No SE → `software` |
| Windows | CNG Platform Crypto Provider (TPM 2.0), non-exportable | `hw-tpm` / `hw-tpm-unattested` | Same key path as DEVICE-01 (OPEN-004: unverified on hardware) |
| Linux | TPM 2.0 via `tpm2-tss` if present; else software key in Secret Service | `hw-tpm` / `software` | Secret Service does not isolate from same-user processes (directive §6) |

- The label travels with the enrolment record. Tenant policy can refuse `software` devices for sensitive purposes (ties to threat model T-006).
- **Prototype limitation:** `IK_dev` is a software P-256 key (RustCrypto `p256`) so the tests run anywhere.

## 4. Pairing (QR-verified authenticated key exchange)

**Pattern:** `Noise_IKpsk1_25519_ChaChaPoly_BLAKE2s`.

```text
IKpsk1:
  <- s                      (desktop static known from QR)
  ...
  -> e, es, s, ss, psk      payload: mobile StaticCert (device_id, S_m, IK_m, issued_at, sig)
  <- e, ee, se              payload: desktop StaticCert
```

1. **Desktop opens a pairing offer.** This happens only after the local user unlocks the Supervisor and clicks "Pair phone" (local presence).
   - It generates a 256-bit PSK and an expiry (now + 120 s).
   - It shows a QR with the string `BBX1.` + base64url(no pad) of:

     ```text
     version(1)=1 | desktop_id(16) | S_d.pub(32) | IK_d.pub(33, SEC1 compressed) | psk(32) | expires_at(8, BE unix s)
     ```

     The total is 122 bytes, about 168 characters, which fits a QR version 8–10 at ECC-M.
2. **Mobile scans the QR.** This is the out-of-band channel. It rejects a wrong prefix, a wrong length, an unknown version or an expired offer. It then runs IK with `rs = S_d`, the PSK at position 1, and **prologue** `"BLACKBOX-E2EE pairing v1" ‖ desktop_id ‖ S_d.pub ‖ IK_d.pub ‖ expires_at`. msg1 carries the mobile `StaticCert`.
3. **The relay forwards msg1 to the desktop.** The desktop:
   - refuses if the offer is closed or expired;
   - reads msg1, which **fails unless the sender knew the PSK and encrypted to the real `S_d`**;
   - verifies that the certificate's static key equals the static Noise authenticated (`get_remote_static`) and that the ECDSA signature verifies;
   - replies with msg2 carrying its own `StaticCert`;
   - **closes the offer** (single use);
   - after 3 failed msg1 attempts the offer is also closed.
4. **Mobile checks msg2.** It verifies the desktop certificate and requires `IK_d`, `desktop_id` and `S_d` to **equal the QR values**.
5. **Both sides pin the peer** `(device_id, S.pub, IK.pub)`. Both screens show a 6-digit **SAS** derived from the Noise handshake hash (channel binding, Noise §11.2), plus the peer's device name. The desktop asks the local user to confirm. Pairing is committed only after that confirmation.
6. **Registration with the control plane** (DEVICE track). Each side then registers the pairing with the control plane, signed by its `IK`, so that:
   - routing works;
   - an admin can see and revoke it;
   - the relay can refuse traffic for revoked pairs (defence in depth, never relied on).

**Why `psk1` and not WireGuard's `psk2`.**
- In a 2-message `IKpsk2` the PSK is mixed only into msg2. The desktop therefore **accepts msg1 without any proof of PSK knowledge**, and a relay that knows `S_d.pub` could get its own key pinned.
- The prototype test `relay_cannot_pair_its_own_key_without_the_qr_secret` failed with `psk2` and passes with `psk1`.
- `psk1` makes msg1's payload key depend on the PSK, so the desktop authenticates knowledge of the QR **before** it pins anything.
- Cost: msg1 is not forward-secret against later theft of both `S_d` and the PSK. The PSK is ephemeral and the payload is a public certificate, so this is accepted.

**Pairing residual risks:**
- **An attacker who photographs the QR within its 120 s lifetime and beats the real phone can pair instead of it.** Mitigations:
  - single use;
  - short expiry;
  - the desktop shows the paired phone's name and the SAS, and requires local confirmation;
  - the control plane notifies the account's other devices.
- Desktop screen-capture malware can read the QR (AV-END; out of scope).

## 5. Session establishment

Every connection, and every reconnect, runs a fresh handshake. There is no resumption and no 0-RTT.

**Pattern:** `Noise_KK_25519_ChaChaPoly_BLAKE2s`. Both statics are pinned from pairing.

```text
1. M → D  ClientHello  = session_id(16) | purpose(1) | initiator_id(16) | responder_id(16) | n(1) | versions(2·n), n ≤ 8
2. D → M  ServerHello  = selected_version(2) | responder_nonce(32)
   prologue = "BLACKBOX-E2EE session" ‖ len‖ClientHello ‖ len‖ServerHello      (each side uses the bytes it sent/received)
3. M → D  KK msg1: e, es, ss       payload MUST be empty
4. D → M  KK msg2: e, ee, se       payload MUST be empty
```

The desktop processes the hellos in this order:
1. It checks that `responder_id` is its own id.
2. It looks up `initiator_id` in its pinned peers. The result is **revoked → `PeerRevoked`** or **unknown → `UnknownPeer`**, and nothing more is sent.
3. It selects the highest version in `offered ∩ supported`. Policy `MIN_VERSION`:
   - **if every offered version is below the minimum → `DowngradeRefused`**;
   - **if the selection is below the minimum, the initiator refuses** too.

Properties:
- **Transcript binding.** Both hellos go into the prologue, so any relay edit makes msg1 fail to decrypt. This covers the offer list, the selection, the purpose, the ids and the session id. Tested:
  - `relay_editing_offer_list_is_detected_by_transcript_binding`
  - `relay_changing_purpose_is_detected`
  - `relay_tampering_with_any_handshake_message_fails`
- **Handshake replay.** `responder_nonce` is fresh per handshake, so a recorded ClientHello+msg1 fails against any new desktop state. Tested: `recorded_handshake_replayed_later_fails`.
- **No 0-RTT.** KK msg1 is encrypted under `es`+`ss`. That has no forward secrecy and is replayable, so its payload must be empty (enforced).
- **Mutual authentication and key-substitution resistance.** KK uses the pinned keys on both sides. A relay key on either side fails the `es`/`ss`/`se` DH. Tested: `key_substitution_by_relay_fails_in_both_directions`.
- **Forward secrecy.** Transport keys depend on `ee`. Stealing **both** static private keys later does not decrypt recorded traffic. Tested: `forward_secrecy_static_key_theft_does_not_decrypt_recorded_traffic`.

## 6. Key separation, rotation and revocation

### 6.1 Per-purpose and per-session separation

- **One Noise session per purpose.** Each purpose is a separate handshake, and its `purpose` byte is bound in the prologue. The purposes are:
  - `Control`: approvals, session management, rekey and close;
  - `Terminal`;
  - `Files`: files and screenshots.

  The purposes therefore have **independent transport keys**. We do not derive extra keys from Noise ourselves; we never use `risky-raw-split`.
- A ciphertext from one purpose fails on another. Tested: `per_purpose_keys_are_separate`.
- Each channel has a frame allow-list. For example, a Terminal channel can never carry file frames or approvals, and a violation closes the channel.
- Each Noise session has its own two directional `CipherState`s.
- **Approvals** (directive §8) travel on `Control` and are additionally signed by `IK_mobile` over the full capability tuple. The E2EE channel is transport and is **not** the authorization proof (POLICY track).

### 6.2 Rekey within a session

- Either side sends a `Rekey` frame and then calls Noise `REKEY` (§11.3: `k ← ENCRYPT(k, 2^64−1, zeros)`) on its outgoing cipher. The receiver calls it on its incoming cipher after decrypting that frame.
- Trigger: every `REKEY_AFTER_MESSAGES` = 10 000 messages, or every 10 minutes **[E2EE-Q6 numbers]**.
- Effect:
  - old ciphertext cannot be decrypted with the new state;
  - a compromise of the current key does not reveal earlier keys, because REKEY is one-way.
- Tested: `rekey_changes_keys_and_old_ciphertext_is_dead`, including a relay that drops the Rekey frame.
- **Limitation:** REKEY gives no post-compromise security. Recovering from a stolen current key needs a **new handshake**, so sessions are also re-established at least every 24 h **[E2EE-Q6]**.

### 6.3 Static-key rotation

1. A device generates a new `S_dev'`.
2. It sends the new `StaticCert` (signed by the same `IK_dev`) over an established `Control` channel.
3. The peer verifies the certificate and updates its pin.
4. The old key is destroyed after both sides acknowledge.

Rotation of `IK_dev` itself is a re-pairing. *Not prototyped.*

### 6.4 Device revocation

- **Initiation.** Revocation starts from the user's other device, an admin, or the kill switch. It is a record signed by an authorised `IK`, or by the control plane's revocation authority (DATA-04 anchor work).
- **Effect.** The desktop calls `PeerStore.revoke(id)`:
  - the pin is deleted;
  - the id is **permanently blocked**, so it cannot be re-pinned even by a new pairing with the same id;
  - **all open channels for that id are closed immediately**.
- Tested: `revoked_and_unknown_devices_are_refused`.
- **Defence in depth.** The relay also stops routing for revoked pairs. That is not relied on, because the relay is untrusted.
- **Offline desktop.** A desktop that cannot reach the control plane does not learn about a revocation. For `Control` (approvals) and sensitive actions, the desktop requires a **signed revocation-list freshness proof** no older than T. Without it, it accepts only non-sensitive purposes, or refuses entirely by tenant policy. This fails closed, consistent with directive §9 / DATA-04 **[E2EE-Q7: T]**.
- **Limits.** Revocation cannot recall data a revoked device already received. A revoked phone that is still connected loses its channel as soon as the desktop learns of the revocation.

## 7. Relay attacks and reconnect semantics

| Relay action | Result |
|---|---|
| Modify any handshake byte | `Crypto(Decrypt)`; handshake aborted |
| Modify a transport frame | `Crypto(Decrypt)`; **channel closes (fail closed)**; endpoints re-handshake |
| Replay or reorder a transport frame | `Crypto(Decrypt)` (Noise nonce); channel closes. Tested: `transport_replay_and_tamper_fail_and_close_the_channel`, `reordering_by_relay_fails` |
| Inject garbage | Fails; with snow ≥ 0.9.5 the nonce does not advance (`dependency_regression_rustsec_2024_0011`) |
| Drop or delay | Cannot be prevented. App-level timeouts surface it to the user |
| Offer/selection downgrade | `DowngradeRefused`, or `Crypto` via transcript binding |
| Substitute a static key | `Crypto(Decrypt)` (KK/IK) or `KeySubstitution` (certificate mismatch) |
| Pair its own device | Impossible without the QR PSK (`relay_cannot_pair_its_own_key_without_the_qr_secret`) |
| Stole the QR and answers as the desktop | Fails: the IK binds the mobile to `S_d` from the QR (`relay_substituting_its_own_desktop_key_fails_even_with_stolen_qr`) |

**Reconnect.**
- Any channel error or transport loss means the channel is dead. There is no attempt to resynchronise nonces.
- The next connection is a new handshake: new ephemerals, new responder nonce, new keys.
- **Terminal resume.** The desktop keeps a bounded in-memory ring buffer of recent output per terminal stream (≤ 1 MiB, never on disk). After reconnect the mobile sends `resume(stream, last_offset)` over the new channel.
- **File transfers** restart, or resume by chunk index under a new `file_id` after re-authorisation.
- **Approvals:** a pending approval is **never** auto-replayed. It must be re-requested and re-signed, because approvals are single-use (POLICY).

## 8. Limits, queues and encryption at rest

**Limits** (enforced on both send and receive; tested: `frame_size_limits`, `file_and_screenshot_transfer_with_limits`, `relay_queue_limit`):

| Item | Limit |
|---|---|
| Noise message | 65 535 B, including the 16 B tag. Frame plaintext ≤ 65 519 B |
| Terminal frame body | 16 KiB |
| Control frame body | 4 KiB |
| File/screenshot chunk | 32 KiB |
| File total | 64 MiB per transfer (tenant-configurable downward) |
| Screenshot total | 16 MiB |
| Relay queue per recipient | 1 024 messages / 8 MiB, with a TTL of 7 days for queued HPKE blobs. Overflow means **refuse, never drop silently** (`QueueFull`) |
| ClientHello versions | ≤ 8 |
| Pairing attempts | 3 per offer |

**At rest.** *Designed only, not prototyped (E2EE-T4).*

| Data | Protection |
|---|---|
| `S_dev`, `H_dev` private keys | **macOS/iOS:** Keychain, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, encrypted with an SE key via `SecKeyCreateEncryptedData` (ECIES cofactor X9.63 SHA-256 AES-GCM). **Android:** encrypted by a Keystore AES-256-GCM key (StrongBox if present), `setUserAuthenticationRequired` per policy. **Windows:** sealed by a TPM-bound CNG key; DPAPI-NG as the software fallback. **Linux:** TPM2 sealed object, or the Secret Service fallback labelled `software` |
| Pinned-peer store and revocation set | Same wrapping, plus an AEAD with a monotonic counter in the key store. **A store edit could substitute a peer key, so integrity is the critical property here.** Rollback of the whole store is a residual risk on devices without a hardware monotonic counter |
| Received files, screenshots, scrollback on mobile | iOS Data Protection `complete`; Android encrypted with a Keystore key. Deleted on unpair or revoke |
| Desktop terminal ring buffer | Memory only; zeroised on close |
| Relay queue | HPKE ciphertext only (§9.4). The relay never holds plaintext or keys |
| Logs | Never contain keys, PSKs, QR strings, plaintext frames or SAS. Device ids and sizes only |

## 9. Payload framing

Inside each Noise transport message is exactly one frame: `type(1) ‖ body`. The Noise message length gives the frame length. The AEAD covers type and body, and the Noise nonce provides ordering.

| Type | Body | Channel |
|---|---|---|
| `0x01` Terminal | raw bytes (≤ 16 KiB) | Terminal |
| `0x02` Control | structured message (≤ 4 KiB; schema from ARCH contracts) | Control |
| `0x10` FileStart | `file_id(16) ‖ kind(1: 0=file, 1=screenshot) ‖ total_len(8)` | Files |
| `0x11` FileChunk | `file_id(16) ‖ index(4) ‖ data(≤ 32 KiB)` | Files |
| `0x12` FileEnd | `file_id(16)` | Files |
| `0x7E` Rekey | empty | all |
| `0x7F` Close | empty | all |

- **9.1 Terminal.** Output is chunked at 16 KiB. Mobile → desktop keystrokes use the same frame type. The desktop broker (not the transport) decides whether input is allowed.
- **9.2 Files.** The receiver enforces:
  - one transfer at a time per channel;
  - sequential chunk indexes;
  - the running total never exceeds the declared length;
  - an exact length match at `FileEnd`.

  Any violation aborts the transfer. Content type is detected by the receiver and never trusted from the sender.
- **9.3 Screenshots.** These are files with `kind=1` and a 16 MiB cap. Capture permission and redaction belong to the COMPUTER track.
- **9.4 Queued payloads for an offline device.** Used when the recipient is not connected, for example a screenshot result for a phone that is asleep. *Designed, not prototyped.*
  - The blob is sealed with **HPKE `mode_auth`** (RFC 9180 §5.1.3). The suite is DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305. The sender uses `H_sender` and the recipient's pinned `H_recipient.pub`.
  - `info` = `"BLACKBOX-E2EE queued v1" ‖ sender_id ‖ recipient_id ‖ purpose ‖ blob_id(16) ‖ created_at`.
  - The blob is also **signed by `IK_sender`**, because Auth mode is deniable and an approval-grade action needs non-repudiation.
  - The recipient keeps a `blob_id` replay set until `created_at + TTL`.
  - Queued blobs have **no forward secrecy** against later theft of `H_recipient`, so `H` rotates with `S` (≤ 90 days).

## 10. Platform availability (plan)

- The Rust core (`snow`, `hpke`, framing, policy) is built into every client:
  - desktop: directly in the Supervisor (Tauri/Rust);
  - iOS and Android: through **UniFFI** bindings.

  One implementation then gets one review.
- Platform code supplies only:
  - the hardware `IK_dev` operations (sign, attest);
  - the at-rest wrapping key;
  - the network socket.
- **Verified so far:** `aarch64-apple-darwin` (tests below).
- **Not verified:** iOS, Android, Windows and Linux builds, plus the UniFFI layer (E2EE-T2).

## 11. Security invariants

- **E2EE-INV-1:** No component outside the two endpoint processes ever holds a transport key, `S_dev` private, a PSK or plaintext.
- **E2EE-INV-2:** A device acts on a channel only if the peer's static key equals a pinned, non-revoked key.
- **E2EE-INV-3:** Every negotiable field is bound into the Noise prologue. Versions below `MIN_VERSION` are refused by both sides.
- **E2EE-INV-4:** Any authentication failure closes the channel. Nothing is retried on the same keys.
- **E2EE-INV-5:** Handshake msg1 carries no payload in sessions. Pairing msg1 carries only a public certificate.
- **E2EE-INV-6:** Pairing secrets are single-use, ≤ 120 s, never logged, and never sent through the relay.
- **E2EE-INV-7:** Each purpose has its own handshake and keys. Frames outside a purpose's allow-list are rejected.
- **E2EE-INV-8:** All size limits are checked before allocation on receive.

## 12. Threat table

| # | Attacker | Capability | Mitigation | Residual risk | Test idea / status |
|---|---|---|---|---|---|
| E-01 | Malicious relay (passive) | Records all ciphertext forever | Noise ChaChaPoly; `ee` FS; per-purpose sessions | Metadata (ids, timing, sizes). **No PQ**: a future quantum attacker with a transcript breaks X25519 (E2EE-Q3) | `session_happy_path…` checks no plaintext in the relay transcript ✔ |
| E-02 | Relay (active) | Substitutes the desktop static key at pairing | IK with `rs` from the QR; mobile checks cert = QR | Stolen QR within 120 s (E-05) | `relay_substituting_its_own_desktop_key…` ✔ |
| E-03 | Relay (active) | Pairs its own key with the desktop | `psk1` from the QR; single use; 3-failure close | none known | `relay_cannot_pair_its_own_key…` ✔, `pairing_secret_is_single_use…` ✔ |
| E-04 | Relay (active) | Substitutes keys in a session (either side) | KK with pinned statics | none known | `key_substitution_by_relay_fails_in_both_directions` ✔ |
| E-05 | Shoulder-surfer / camera | Photographs the QR and pairs first | 120 s expiry, single use, SAS + local confirmation, notification to the user's other devices | User clicks through the confirmation | UI test (MOBILE/DESKTOP), planned |
| E-06 | Relay (active) | Downgrades version or suite | Prologue transcript binding; `MIN_VERSION` on both sides; suite fixed per version | Future versions must keep this rule | `relay_downgrade_of_offer…` ✔, `…of_selection…` ✔, `…offer_list…` ✔ |
| E-07 | Relay (active) | Replays a handshake | Fresh responder nonce in the prologue; no 0-RTT | none known | `recorded_handshake_replayed_later_fails` ✔ |
| E-08 | Relay (active) | Replays, reorders or modifies transport | Noise nonces + AEAD; fail closed | DoS | `transport_replay_and_tamper…` ✔, `reordering_by_relay_fails` ✔ |
| E-09 | Relay (active) | Splices a terminal stream into an approval/file channel | Separate handshake per purpose; frame allow-list | none known | `per_purpose_keys_are_separate` ✔ |
| E-10 | Thief of a static key after the fact | Decrypts recorded sessions | `ee` FS; ephemerals never stored | Pairing msg1 (public certificate only) | `forward_secrecy_static_key_theft…` ✔ |
| E-11 | Thief of a current transport key (memory read) | Reads earlier traffic | One-way REKEY; ≤ 24 h re-handshake | Traffic until the next handshake (no PCS) | `rekey_changes_keys…` ✔ (behaviour, not key secrecy) |
| E-12 | Stolen phone (locked) | Uses the paired identity | `IK` in SE/StrongBox with user-presence for approvals; remote revoke | Unlocked phone = valid device until revoked | MOBILE track device test, planned |
| E-13 | Revoked device + offline desktop + malicious relay | Keeps acting after revocation | Permanent revoke set; freshness proof required for sensitive purposes | Non-sensitive purposes until freshness expires (E2EE-Q7) | `revoked_and_unknown_devices_are_refused` ✔; freshness test planned (E2EE-T5) |
| E-14 | Local malware on the desktop (same user) | Edits the pinned-peer store to add its own key | AEAD-sealed store with a hardware-bound key; Supervisor runs as a separate user (SANDBOX) | Same-user malware can often call the key store too (directive §6) | Tamper-store test, planned (E2EE-T4) |
| E-15 | Relay or peer | Memory exhaustion via huge frames or queues | Hard limits on every length field; queue caps; refuse on overflow | Relay can still DoS its own users | `frame_size_limits` ✔, `relay_queue_limit` ✔, `file_and_screenshot…` ✔; fuzzing planned (E2EE-T3) |
| E-16 | Supply chain | Malicious or buggy `snow`/dalek release | Exact pins + lockfile; vendored, checksummed source; minimal features; Noise test vectors; independent review | Unaudited upstream (E2EE-Q2) | `cargo deny`/`audit` in CI, planned (E2EE-T6) |
| E-17 | Dependency bug | Nonce advance on garbage (RUSTSEC-2024-0011) | snow ≥ 0.9.5 pinned | — | `dependency_regression_rustsec_2024_0011` ✔ |
| E-18 | Model provider | Reads content the agent sends it | Out of E2EE scope (§1.2); provider labels, allow-list, secret exclusion | **Full visibility of sent content** | AGENT/POLICY tests |
| E-19 | Cloud operator with the TLS key | Reads "TLS-protected" traffic | Nothing relies on TLS for content (§1.1) | Metadata | covered by E-01 |
| E-20 | Relay | Traffic analysis (keystroke timing in terminal) | Optional padding / batching of terminal frames **[E2EE-Q8]** | Timing leaks remain | measurement test, planned |

✔ = a test that exists in `crates/e2ee-proto` and passed in the run recorded in §14.

## 13. Decisions needing a human (SEC)

- **E2EE-Q1:** Approve the selection:
  - Noise rev 34;
  - pairing `IKpsk1` and sessions `KK`;
  - suite `25519_ChaChaPoly_BLAKE2s`;
  - library `snow` 0.10.0.

  The alternative is BLAKE2s → SHA256 for FIPS-leaning customers (a FIPS build would need a different library entirely).
- **E2EE-Q2:** `snow` has **no formal audit** and slow, single-maintainer upkeep. Is an independent review of `snow`'s handshake/transport code (pinned commit `4bb43f5`) required before any production use? Is a paid audit required? Proposal: yes to review; audit before G4.
- **E2EE-Q3:** Post-quantum. Options:
  - accept classical X25519 for v1, with a harvest-now-decrypt-later risk on recorded traffic;
  - add a hybrid ML-KEM-768 secret as an extra Noise PSK per session, via a KEM run inside the first transport messages and fed into a second handshake. This is a composition that needs review;
  - wait for a standard PQNoise/hybrid Noise.

  Proposal: classical in v1; schedule hybrid as a v2 protocol version (the downgrade rules already cover this).
- **E2EE-Q4:** The two-key identity model (hardware P-256 `IK` + software X25519 Noise static wrapped at rest). Is the software static key acceptable, versus custom non-spec P-256 DH inside Noise (rejected here as non-standard)?
- **E2EE-Q5:** Is the SAS + local desktop confirmation in pairing mandatory, or optional for managed devices?
- **E2EE-Q6:** Numbers: rekey interval (10 000 messages / 10 min), forced re-handshake (24 h), static-key rotation (90 days), QR TTL (120 s), queue TTL (7 days), file limits.
- **E2EE-Q7:** Revocation freshness bound T for an offline desktop, and which purposes require it (ties to DATA-04 trust anchor).
- **E2EE-Q8:** Is terminal traffic padding/batching (keystroke-timing leak) required?
- **E2EE-Q9:** Queued-blob design: HPKE Auth + `IK` signature. Should queued payloads be allowed at all for high-tier tenants, given they have no FS?

## 14. Evidence (what was actually run)

```text
cd crates/e2ee-proto
cargo test          # Rust 1.100.1 (rust-toolchain.toml), aarch64-apple-darwin, 2026-11-29
→ test result: ok. 27 passed; 0 failed  (tests/adversarial.rs)
cargo clippy --all-targets -- -D warnings   → clean
```

**Manual mutation checks.** Each mutation was applied, the suite was re-run, and the code was then restored:

| Mutation | Tests that failed (good) |
|---|---|
| `IKpsk2` instead of `IKpsk1` | `relay_cannot_pair_its_own_key_without_the_qr_secret` (this is how the design flaw was found) |
| Prologue ignores the hellos | `recorded_handshake_replayed_later_fails`, `relay_changing_purpose_is_detected`, `relay_tampering_with_any_handshake_message_fails` (+ the FS test, which rebuilds the prologue) |
| Seal skips the purpose allow-list | `per_purpose_keys_are_separate` |
| Responder nonce fixed to zeros | `recorded_handshake_replayed_later_fails` |
| Revocation not checked | `revoked_and_unknown_devices_are_refused` |

**Not done (E2EE tasks):**
- **E2EE-T1:** Noise test vectors in CI (snow `vector-tests`) and a vendored, checksummed source.
- **E2EE-T2:** Builds and tests on iOS, Android, Windows and Linux, plus the UniFFI bindings.
- **E2EE-T3:** `cargo-fuzz` targets for `Frame::decode`, `ClientHello::decode`, `StaticCert::decode` and `PairingOffer::from_qr_string`.
- **E2EE-T4:** At-rest wrapping with real hardware keys; pinned-store tamper test.
- **E2EE-T5:** Revocation freshness proof (with DATA-04).
- **E2EE-T6:** `cargo deny` / `cargo audit` / no-`avx512`-backend check in CI.
- **E2EE-T7:** Real relay integration (WebSocket service in `services/`), with integration tests across processes.
- **E2EE-T8:** HPKE queued-blob implementation.
- **E2EE-T9:** Independent human review.

## 15. Limitations (honest summary)

- The prototype is an in-process simulation. The "relay" is a Rust struct, not a network service. The test API exposes static private keys so that the FS test can play the thief.
- Hardware identity keys are simulated in software.
- No claim of post-compromise security beyond re-handshakes. No PQ.
- No claim about metadata privacy.
- E2EE does not protect content the desktop agent sends to model providers.
- Everything here is AI-authored and AI-tested. It has not been HUMAN_REVIEWED or SECURITY_APPROVED.
