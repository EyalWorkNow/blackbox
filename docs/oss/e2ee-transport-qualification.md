# E2EE transport qualification: Noise, MLS, Signal, WireGuard, HPKE/age

- Track: **E2EE** (MASTER_DIRECTIVE §5, §12, §14). Status: **RESEARCHED**. Selection is **PROPOSED** and needs human SEC approval (E2EE-Q1 in `docs/security/e2ee-protocol.md` §13).
- Check date for every claim: **2026-11-29**, unless stated.
- Sources:
  - crates.io API (`/api/v1/crates/<name>`): versions, publish dates, SPDX licence per version.
  - GitHub API: repo metadata, tags, `LICENSE*` files at the pinned ref, README and `SECURITY.md` text, repository security advisories.
  - RustSec advisory-db (`crates/<name>/`).
- **[K]** marks a claim from the author's prior knowledge that was **not re-fetched** today. Verify these before relying on them.
- Never chosen by stars or downloads; download counts are omitted on purpose.

## 1. What we need (from §5 and the threat model)

Requirements:
- A 1:1 channel between a paired mobile and a desktop Security Supervisor.
- Mutual authentication with pinned device keys. QR-verified pairing.
- Forward secrecy, replay protection, downgrade resistance.
- Works through an **untrusted relay**, so it must ride on any byte stream (WebSocket/HTTP2).
- One audited-as-possible implementation for **iOS, Android, macOS, Windows and Linux**.
- Small TCB inside the Supervisor, which the directive prefers in Rust.

Group messaging is not a v1 need. A user with several phones is N pairwise channels.

## 2. Summary

| Candidate | Pinned version | Licence at that version | Commercial fit | Fit for mobile↔desktop channel | Verdict |
|---|---|---|---|---|---|
| **Noise Protocol Framework**, via `snow` | spec rev 34; `snow` **0.10.0** (2025-07-19, tag `v0.10.0` = `4bb43f5`) | `Apache-2.0 OR MIT` (crate metadata; `LICENSE-APACHE`, `LICENSE-MIT` at tag) | Good | Good: patterns made for exactly this, transport-agnostic, tiny | **PROPOSED** |
| MLS (RFC 9420), via OpenMLS | `openmls` 0.9.2 (2026-10-22); 0.10.0-rc.1 exists | MIT (crate + `LICENSE` at `openmls-v0.9.0`) | Good | Over-scoped: group key agreement, needs a delivery service and an authentication service; 2-party use pays for the complexity | Rejected for v1; revisit for multi-device groups |
| Signal protocol, via libsignal | v0.108.7 (2026-11-24) | **AGPL-3.0-only** (`LICENSE` at tag) | **Poor**: AGPL in a closed mobile/desktop app, CLA, "use outside of Signal is unsupported" (README) | Built for async messaging with prekey servers | **Rejected** (licence and support) |
| WireGuard, via boringtun | `boringtun` 0.7.1 (crates.io 2026-05-01) | BSD-3-Clause | Good | Layer-3 VPN tunnel; we need an app-level channel through a relay, plus pairing, which WireGuard leaves out | Rejected as the E2EE layer; optional later for network-level remote access |
| HPKE (RFC 9180), via `hpke` (rust-hpke) | 0.15.2 (2026-11-26) | MIT OR Apache-2.0 (crate metadata) | Good | One-shot, no FS against the recipient's key; good for **stored/queued blobs** | **PROPOSED for at-rest/queued payloads only** (protocol §9), not for the live channel |
| age, via `age` (rage) | 0.12.1 (2026-07-14) | MIT OR Apache-2.0 (`LICENSE-*` at `v0.12.1`) | Good | File format with no sender authentication and no FS | Rejected for transport; possible for user-facing file export |

## 3. Noise Protocol Framework + `snow`

**Spec.** Noise rev 34 is the latest revision, and `snow` tracks it (README).
- The handshake hash covers the protocol name and the prologue, so suite substitution and transcript edits fail the handshake. This is a downgrade guard when both sides put their negotiation into the prologue (Noise §6, §14) **[K]**.
- Formal analyses **[K]**:
  - Noise Explorer (Kobeissi, Nicolas, Bhargavan, EuroS&P 2019) verified every base pattern's claimed properties.
  - Girol et al., "A Spectral Analysis of Noise" (CCS 2020).
- Production use **[K]**: WireGuard (IKpsk2), WhatsApp (XX/IK), Lightning (XK), libp2p (XX).

**Pattern choice for BLACKBOX.**
- Pairing: `IKpsk1`. The mobile knows the desktop static key from the QR; the PSK is the QR one-time secret.
- Sessions: `KK`. Both static keys are pinned after pairing.

The protocol doc explains both choices, including why `psk2` was rejected. The prototype test `relay_cannot_pair_its_own_key_without_the_qr_secret` showed that in a 2-message `IKpsk2` the responder accepts msg1 without any PSK proof.

**XX/IK/KK compared.**

| Pattern | Who knows what in advance | Mutual auth | Initiator identity hiding | Relay key substitution | Use |
|---|---|---|---|---|---|
| XX | nothing | after msg 2/3 | yes | blocked only by comparing the learned key out-of-band (fingerprint/SAS) | flexible pairing, but the check is a manual step |
| IK | initiator knows responder static | after msg 2 | yes | **structurally blocked** for the responder key | pairing (with PSK from the QR) |
| KK | both statics pinned | after msg 2 | n/a | **structurally blocked** both ways | every session after pairing |

**Implementation `snow`.**
- Repo `mcginty/snow`. Pushed 2026-07-06; last commits 2026-03-25 (dependency bumps, "require aes-gcm that doesn't have a rustsec vuln"). 49 open issues. Not archived.
- Latest release 0.10.0, **16 months old**. Main maintainer is effectively a single person.
- **Audit: none.** README: "This library has not received any formal audit."
- **Advisories:**
  - RUSTSEC-2024-0011 / CVE-2024-58265 / GHSA-7g9j-g5jg-3vv3 (medium). Unauthenticated nonce increment in stateful `TransportState` enables DoS. Patched in ≥0.9.5, so 0.10.0 is unaffected. The prototype has a regression test for it (`dependency_regression_rustsec_2024_0011`).
  - No other RustSec or GHSA entries.
- **Dependencies at 0.10.0, with our feature set** (Cargo.lock): `curve25519-dalek` 4.1.3, `chacha20poly1305` 0.10.1, `blake2` 0.10.6, `getrandom` 0.3.4.
  - RUSTSEC-2026-0620 (curve25519-dalek AVX-512 backend, published 2026-11-29) does not apply. In the 4.x line it needs nightly plus runtime AVX-512, and x25519 x-only multiplication is unaffected per the advisory. Release builds must still not enable the `avx512` backend; add a check in CI (E2EE-T6).
- **Features used:** only 25519, ChaChaPoly and BLAKE2s. Default AES-GCM, SHA-2 and P-256 are disabled to shrink the TCB. The `hfs`/Kyber feature (pre-standard `pqcrypto-kyber`) is not used.
- **Platforms.** Pure Rust, `no_std`-capable. It builds for every Rust tier-1/2 target we need: `aarch64-apple-ios`, `aarch64-linux-android`, `x86_64/aarch64` macOS, Windows, Linux. Only `aarch64-apple-darwin` was **built and tested here**; the other targets are not verified.
- **Mobile use.** Mobile-native Noise libraries are weak **[K]**:
  - `noise-java` (rweather): unmaintained since about 2016.
  - `noise-c` (MIT): last push 2024-07-18.
  - No first-party Swift implementation.

  Proposal: compile the same Rust crate into the mobile apps through **UniFFI** (`uniffi` 0.33.0, MPL-2.0, Mozilla, pushed 2026-11-25). Then one implementation is reviewed once and runs on every platform. UniFFI's MPL-2.0 is file-level copyleft and fits commercial use: we ship generated bindings and do not modify its files **[K]**.
- **Alternatives if `snow` maintenance fails:**
  - `clatter` 2.3.0 (MIT, 2026-08-30): Noise plus PQ hybrid, `no_std`.
  - `noise-protocol` 0.2.1 (Unlicense).

  Neither has an audit. A switch keeps the same Noise patterns, so wire compatibility holds.

**Threat-model fit.** Strong.
- The relay sees only Noise messages.
- Pinned statics stop key substitution.
- Ephemeral-ephemeral DH gives FS.
- Nonces reject replay and reordering.
- The prologue binds negotiation and purpose.

**Gaps:**
- No PQ (harvest-now-decrypt-later), see E2EE-Q3.
- No library audit, see E2EE-Q2.
- Rekey is one-way per Noise §11.3. It does not heal after a key compromise; only a new handshake does (protocol §6).

## 4. MLS + OpenMLS

- RFC 9420 (2023). Group continuous key agreement; FS and post-compromise security across a ratchet tree.
- `openmls`:
  - 0.9.2 (2026-10-22) and 0.10.0-rc.1 (2026-11-23). MIT. Active: pushed 2026-11-28, 212 open issues.
  - The 0.8.x line was still being patched (0.8.3 on 2026-10-22).
- **Advisories (GitHub repository advisories):**
  - GHSA-gc79-23g3-8g52, high: unbounded recursion decoding nested extensions.
  - GHSA-94v4-rg25-x625, medium: removed leaves reappear after an external commit.
  - GHSA-p276-g3f3-wwgh, low: rejected private messages advance the sender ratchet.
  - GHSA-w62v-gv48-63rh, medium: quadratic pre-auth decoding.
  - GHSA-rrmv-c79f-cf5r, medium: OOB panic means remote DoS.

  These show an active, honest disclosure process. They also show a parser and state-machine surface far larger than Noise.
- No published third-party audit found in README or `SECURITY.md` (checked). `SECURITY.md` adopts the RFC 9420 threat model, with a delivery service the adversary controls.
- **Fit.**
  - Over-scoped for one phone ↔ one desktop.
  - Needs credential/authentication-service design and commit ordering by the delivery service, so the relay takes on more protocol role.
  - Larger TCB in the Supervisor.

  Revisit if we need shared sessions across several devices of several users (e.g. team approvals).

## 5. Signal protocol + libsignal

- `signalapp/libsignal` v0.108.7 (2026-11-24). **AGPL-3.0** (`LICENSE` at tag). Contributions need a CLA.
- README: "Use outside of Signal is unsupported… All APIs and implementations are subject to change without notice."
- Protocol analyses exist **[K]**: Cohn-Gordon et al. 2017 for Double Ratchet/X3DH; the PQXDH analyses of 2023.
- **Licence.** AGPL-3.0 would require offering corresponding source of the combined mobile and desktop apps to every user, and AGPL obligations reach network users. That conflicts with a commercial closed-source product. App-store distribution under AGPL is legally contested **[K, legal opinion needed only if we ever reconsider]**. The crates.io `libsignal-protocol` 0.1.0 (2019, MIT/Apache) is an unrelated, abandoned third-party wrapper, so it is not an alternative.
- **Fit.** X3DH + Double Ratchet target asynchronous messaging with a prekey server. Our channel is online-interactive, and the per-message ratchet adds little over Noise plus a frequent re-handshake. **Rejected.**

## 6. WireGuard + boringtun

- WireGuard is Noise `IKpsk2` + cookie DoS defence over UDP. Formal analyses exist **[K]**: Donenfeld–Milner (Tamarin, 2017) and Lipp–Blanchet–Bhargavan (CryptoVerif, 2019).
- `boringtun`:
  - 0.7.1 on crates.io (2026-05-01), BSD-3-Clause. Pushed 2026-06-29; 116 open issues.
  - **The latest git tag is v0.5.0**, so 0.7.x has no matching tag. README: "currently undergoing a restructuring. You should probably not rely on or link to the master branch."
  - That is a supply-chain and reproducibility concern.
  - No RustSec or GHSA entries.
  - Deployed in Cloudflare WARP on iOS and Android (README). Supported targets in the README include iOS, Android and Windows.
- Official alternatives: `wireguard-go` (MIT, pushed 2026-10-24) and `wireguard-apple` (MIT, last push 2024-08-09).
- **Fit.**
  - It is an IP tunnel: it needs a TUN device, OS VPN entitlements (NetworkExtension, VpnService) and UDP reachability.
  - Our relay is a store-and-forward application relay.
  - WireGuard has no pairing, no purpose separation and no application framing.
  - Using it would mean tunnelling a second E2EE protocol inside anyway.

  **Rejected as the E2EE layer.** Keep it in mind for a later "network-level remote access" feature (Headscale/WireGuard), which is a separate threat-model entry.

## 7. HPKE (RFC 9180) and age

**HPKE.**
- RFC 9180 single-shot public-key encryption, with Base/PSK/Auth/AuthPSK modes and IETF test vectors.
- `hpke` (rust-hpke) 0.15.2 (2026-11-26), MIT OR Apache-2.0. Active. **No paid audit**; Cloudflare did an internal review of v0.8 (README).
- `hpke-rs` (libcrux, Cryspen) 0.8.1, **MPL-2.0**, which is usable. Cryspen offers formally verified primitives **[K]**.
- **Platform-native HPKE:**
  - Apple CryptoKit `HPKE` on iOS 17+/macOS 14+ **[K]**.
  - Android: no framework API; Google **Tink** Java HPKE (Apache-2.0, pushed 2026-11-20) **[K]**.
  - BoringSSL `EVP_HPKE_*` **[K]**.
  - Windows CNG: none **[K]**.

  So a Rust implementation through UniFFI is again the uniform option.
- **Properties.** No forward secrecy against compromise of the recipient's private key. Replay protection is the application's job. `Auth` mode authenticates the sender's key but is not a signature (it is deniable).

**age.**
- `age` 0.12.1, MIT OR Apache-2.0. Spec at C2SP **[K]**.
- RUSTSEC-2024-0433: plugin-name code execution, fixed in 0.11.1 and later. 0.12.1 is not affected; we would not use plugins anyway.
- No sender authentication. Designed for files at rest.

**Use.** HPKE is proposed only for payloads that must wait in the relay queue while the recipient is offline. One example is a screenshot or file the desktop produces for a phone that is not connected. Each such payload is sealed with HPKE `Auth` mode to the recipient's pinned HPKE key and signed by the sender identity key (protocol §9). Live terminal, file and screenshot streams use the Noise channel, which has FS.

## 8. Decision input

| Criterion | Noise/snow | OpenMLS | libsignal | boringtun | rust-hpke |
|---|---|---|---|---|---|
| Licence fit | ✔ MIT/Apache | ✔ MIT | ✘ AGPL | ✔ BSD-3 | ✔ MIT/Apache |
| Audit of implementation | ✘ none | ✘ none found | (Signal-internal) | ✘ none found | ✘ (internal Cloudflare review) |
| Protocol analysis | ✔ formal (patterns) | ✔ RFC + analyses **[K]** | ✔ | ✔ formal | ✔ RFC + analyses **[K]** |
| Maintenance | ⚠ slow, single maintainer | ✔ active | ✔ active | ⚠ restructuring, untagged releases | ✔ active |
| FS / replay / downgrade | ✔/✔/✔ (prologue) | ✔/✔/✔ | ✔/✔/✔ | ✔/✔/n.a. | ✘/app/✔ |
| All 5 OSes | ✔ via Rust + UniFFI (only macOS verified) | ✔ via Rust | ✔ (Signal) | ✔ (README) | ✔ via Rust |
| TCB size | small | large | large | medium + tunnel | small |

**Proposal:**
- Noise (`IKpsk1` pairing, `KK` sessions, `25519_ChaChaPoly_BLAKE2s`) via `snow` 0.10.0 for every live channel.
- HPKE via `hpke` 0.15.x for queued blobs only.
- Mitigations for the missing `snow` audit:
  - independent review of the ~3 kLOC handshake/transport core, required before IMPLEMENTED → SECURITY_APPROVED;
  - Noise test vectors in CI (`vector-tests` feature);
  - a fuzzing harness;
  - a pinned, vendored source with checksum.

  Human SEC decides (E2EE-Q1, E2EE-Q2).
