# crates/e2ee-proto — RustSec advisory triage (2026-11-30)

Source: `cargo audit` 0.22.2 in CI job `supply-chain` (first run on PR #27). The crate is a **prototype**
(`src/lib.rs`: "PROPOSED / prototype. Not SEC-approved, not production code"); it is not shipped in any
artifact and is not linked into the desktop app or any service.

## RUSTSEC-2026-0387 — crypto-bigint < 0.7.6: timing variability in "constant-time" operations
- Advisory: https://rustsec.org/advisories/RUSTSEC-2026-0387 · fix: https://github.com/RustCrypto/crypto-bigint/pull/1365
- Path: `e2ee-proto → p256 0.13.2 → elliptic-curve 0.13.8 → crypto-bigint 0.5.5`.
- Reachability: **plausibly reachable.** The prototype signs static-key certificates with a P-256 ECDSA
  secret key (`identity.rs`, software stand-in for the hardware identity key); elliptic-curve 0.13 uses
  crypto-bigint for scalar arithmetic. Practical exploitability depends on compiler/CPU and an observer of the
  side channel; not assessed further.
- **Resolution: FIXED in this PR.** `p256` `=0.13.2` → `=0.14.0` (2026-07-03), which pulls `elliptic-curve` 0.14.1,
  `ecdsa` 0.17.0 and `crypto-bigint` 0.7.11 (2026-11-08). Every crate added or changed in `Cargo.lock` (38) was
  checked against crates.io: all were published on or before 2026-11-10, i.e. ≥ 14 days old (ADR-0001 §6).
  One source change: `VerifyingKey::to_encoded_point(true)` → `to_sec1_point(true)` (same SEC1 compressed
  33-byte encoding; `static_cert_binds_identity_to_static_key` passes).
- Verification (rust 1.100 container, `cargo test --locked`): 27/27 adversarial tests pass;
  `cargo tree -i crypto-bigint` → only `crypto-bigint v0.7.11`. CI `supply-chain` on 9ba9dfc: `cargo audit` now reports
  only `RUSTSEC-2026-0620` (curve25519-dalek); RUSTSEC-2026-0387 is gone.

## RUSTSEC-2026-0620 — curve25519-dalek 1.1.0–5.0.0: AVX-512 backend scalar-multiplication bug
- Advisory: https://rustsec.org/advisories/RUSTSEC-2026-0620 · https://github.com/dalek-cryptography/curve25519-dalek/issues/934
- Path: `e2ee-proto → snow =0.10.0 → curve25519-dalek 4.1.3`.
- Reachability: **not reachable in our builds.** For 4.0.0–4.1.3 the AVX-512 backend is used only when compiled
  with a **nightly** toolchain and run on an `avx512ifma`+`avx512vl` CPU. This repository pins stable Rust
  1.100.1 (`rust-toolchain.toml`). In addition, Noise `_25519_` DH uses X25519 (Montgomery x-only
  multiplication via `x25519-dalek` ^2.0, a dependency of snow 0.10.0), which the advisory states is unaffected;
  the prototype source references no Edwards/Ristretto API.
- Fix availability: `curve25519-dalek` 5.1.0, published 2026-11-29 → **eligible under the 14-day rule on
  2026-12-13**. `snow` 0.10.0 (latest) requires `curve25519-dalek` ^4.1.3 (crates.io dependency list), so the fix also needs a `snow` release
  that accepts 5.x (none exists as of 2026-11-30).
- **Resolution: ACCEPTED RISK (tracked), not ignored.** No `audit.toml` ignore was added: the `supply-chain`
  CI job keeps failing on this advisory until a human either (a) approves a documented ignore, or (b) the
  dependency is upgraded. Owner: E2EE track. Re-check date: 2026-12-13 (5.1.0 eligible) and on any `snow` release.
  Compensating control: stable toolchain pin; do not build this crate with nightly or `--cfg curve25519_dalek_backend`.
