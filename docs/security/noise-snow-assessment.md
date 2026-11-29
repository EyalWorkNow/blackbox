# Noise and `snow`: status note (workstream H)

- Status: **RESEARCHED**. AI-authored and not human-reviewed. This note restates findings from PR #12 (`e2ee/protocol`) and adds dependency facts checked on 2026-11-29. **It approves nothing.**
- Scope: the Noise Protocol Framework (rev 34) as used by `crates/e2ee-proto` (#12), and the `snow` = 0.10.0 Rust implementation.

## 1. Proposed classification of `snow`

| Use | Proposed classification | Why |
|---|---|---|
| Development, prototypes, adversarial test harnesses | **Permitted** (the current use in #12) | Exact pin, minimal features, and a regression test for RUSTSEC-2024-0011 |
| Pilot or production use, or any claim of "certified", "audited" or "approved" crypto | **Not permitted** until a human SEC decision on E2EE-Q1/E2EE-Q2 | See §2 |

This is a proposal. Only a human SEC reviewer can make it a decision (HB-3, OPEN-009, MASTER_DIRECTIVE §18 "cryptographic approval"). Nothing in BLACKBOX may describe the E2EE channel as production-certified while it depends on unaudited `snow`.

## 2. Facts

- **No formal audit.** The upstream README says verbatim: *"This library has not received any formal audit."* (https://github.com/mcginty/snow, read 2026-11-29).
- **Maintenance.** `docs/oss/e2ee-transport-qualification.md` (#12) records slow, single-maintainer upkeep (E2EE-Q2).
- **Past advisory.** RUSTSEC-2024-0011 (https://rustsec.org/advisories/RUSTSEC-2024-0011.html) let the nonce advance on garbage input, fixed in 0.9.5. The prototype pins 0.10.0 and keeps the regression test `dependency_regression_rustsec_2024_0011`.
- **Features.** The prototype disables the default features and enables only `use-curve25519`, `use-chacha20poly1305`, `use-blake2` and `use-getrandom`.
  - However, `cargo tree --locked -i ring` (run 2026-11-29 on `crates/e2ee-proto`) shows that **`ring` 0.17.14 is still compiled in** as a non-optional dependency of `snow` 0.10.0.
  - The intent of a minimal TCB is therefore only partly met. Whether `ring` code runs on any path was not verified (DOC-F-7 in `crypto-inventory.md`).
- **Spec.** Noise rev 34: https://noiseprotocol.org/noise.html. The PSK modifiers are in §9 of that spec.

## 3. Finding from #12: `IKpsk1`, not `IKpsk2`, for pairing

- **What was found.** With `Noise_IKpsk2`, as used by WireGuard, the PSK is mixed in only at the end of message 2. In a two-message pairing handshake the responder (the desktop) therefore **processes and accepts message 1 without any proof that the initiator knows the PSK**.
  - A relay that knows the desktop's static public key could then get its own static key pinned.
- **How it was found.** The prototype test `relay_cannot_pair_its_own_key_without_the_qr_secret` **failed with `psk2`** and passes with `psk1`. It is recorded as a mutation in `docs/security/e2ee-protocol.md` §14 (#12).
- **Why `psk1` fixes it.** It mixes the PSK into the keys protecting message 1's payload. The responder therefore cannot decrypt message 1 unless the initiator used the PSK from the QR, and it pins nothing before that check passes.
- **Why WireGuard is not wrong.** In WireGuard the responder already knows and trusts the initiator's static key (configured peers), so a missing PSK proof in message 1 does not enable key enrolment. Pairing is different, because the initiator's static key is **not yet known**: it is exactly what is being enrolled. The PSK position is a protocol-composition choice, which is why it needs the human crypto review (E2EE-Q1).
- **Limit of the evidence.** This is one AI-written test against one AI-written composition. It shows the `psk2` design flaw is caught. It does not show that `psk1` is free of other flaws.

## 4. What a reviewer should check (suggested)
1. The prologue contents and the transcript binding of the clear-text hellos (`src/lib.rs`, `src/session.rs`). These carry all downgrade protection.
2. The single-use PSK, the 3-failure close and the 120 s expiry (`src/pairing.rs`).
3. Use of `snow`'s `HandshakeState` and `TransportState`: no reuse after an error (E2EE-INV-4), and rekey handling.
4. The `snow` handshake and transport code at the pinned commit (E2EE-Q2 names `4bb43f5`), including the `ring` dependency.
5. Alternatives to keep in view if `snow` fails review:
   - another Noise implementation, without wire changes (ADR-0007-e2ee mentions `clatter`; **not evaluated here**);
   - a hybrid-PQ protocol version (ADR-0013 §5).

## 5. Decisions required from a human
- E2EE-Q1: approve or reject the Noise patterns, the suite and the library.
- E2EE-Q2: whether an independent review and/or a paid audit of `snow` is required, and before which gate.
- Whether `ring` in the TCB is acceptable, or whether a fork or feature patch is wanted. Note that a patched `snow` is itself a maintenance burden.
