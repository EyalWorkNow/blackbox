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
- Path: `e2ee-proto → snow =0.10.0 (feature use-curve25519) → curve25519-dalek 4.1.3` (optional dependency of snow,
  enabled by that feature; `x25519-dalek` is not in the lock file).
- Reachability: **not reachable in our builds**, for two independent reasons:
  1. For 4.0.0–4.1.3 the AVX-512 backend is compiled only with a **nightly** toolchain (runtime selection on an
     `avx512ifma`+`avx512vl` CPU). The repository pins stable Rust 1.100.1 (`rust-toolchain.toml`); CI uses it.
  2. snow 0.10.0's 25519 resolver (`src/resolvers/default.rs`) uses `MontgomeryPoint::mul_clamped` on the peer's
     (attacker-chosen) key — the x-only Montgomery ladder, which the advisory states is unaffected — and
     `MontgomeryPoint::mul_base_clamped` for its own key (fixed base point, not attacker-chosen). The prototype source
     uses no Edwards/Ristretto API.
- Fix availability (checked on crates.io 2026-11-30): `curve25519-dalek` 5.1.0 published **2026-11-29T06:38Z**, not
  yanked → eligible under the 14-day rule on **2026-12-13**. But `snow` 0.10.0 is the latest release (2025-07-19) and
  its `Cargo.toml` (release and current main branch) requires `curve25519-dalek = "4.1.3"`: **snow cannot use 5.x**
  until a new snow release. So on 2026-12-13 the fix may still be unavailable to us.
- Isolation (why a scoped exception is acceptable): there is no root Cargo workspace; `crates/e2ee-proto` has its own
  `Cargo.lock`; `apps/desktop/src-tauri/Cargo.toml` has no path/git dependencies and its `Cargo.lock` contains none of
  `e2ee-proto`, `snow`, `curve25519-dalek`, `x25519-dalek`; no Go module can link a Rust crate; the only references to
  the crate outside itself are the CI audit/SBOM steps. `infra/ops/cargo-audit-scoped.sh` re-checks this on every run
  and refuses the exception if the crate ever appears in a shipped artifact.
- **Resolution (owner decision 2026-11-30): time-boxed, dev-only exception — no permanent or repo-wide ignore.**
  `infra/ops/audit-exceptions.txt`: `crates/e2ee-proto RUSTSEC-2026-0620 2026-12-13 <this file>`. CI runs
  `cargo-audit-scoped.sh crates/e2ee-proto` (`cargo audit --ignore RUSTSEC-2026-0620`, printed as `EXCEPTION ACTIVE`),
  and **fails from 2026-12-14** (`EXCEPTION EXPIRED`) — at that point the dependency must be upgraded or the owner must
  decide again. The desktop app is audited by the same script with no exceptions; an exception entry for it is refused.
  Tests: `infra/ops/test-cargo-audit-scoped.sh` (before/at/after expiry, isolation, desktop refusal).
  Compensating control meanwhile: stable toolchain pin; never build this crate with nightly or `--cfg curve25519_dalek_backend`.
