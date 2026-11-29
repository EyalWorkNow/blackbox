# Cryptographic inventory (workstream H)

- Status: **RESEARCHED**. This is an AI-compiled inventory. It is **not** HUMAN_REVIEWED or SECURITY_APPROVED, and it approves nothing.
- Date: 2026-11-29. Author: Claude agent (documentation/research track).
- **Method.** Each open branch was read at its `origin/` head on 2026-11-29 with `git archive`.
  - Go: import scan for `crypto/*`, `golang.org/x/crypto`, JOSE/OIDC and OpenTDF packages.
  - Rust: `Cargo.toml`, `Cargo.lock`, and `cargo metadata` / `cargo tree --locked`.
  - SQL: scan of migrations for `pgcrypto` calls.
  - Shell/config: scan of dev-stack scripts.
  - Every row names the files it was found in. Upstream internals (OpenTDF, Keycloak, OpenBao) are cited from existing qualification documents, not re-read here.
- **Branches covered:**
  - `main` (`d357b5f`)
  - `data-04-deletion-lifecycle` (#7)
  - `pool/vertical-slice` (#8)
  - `ent/vertical-slice-r3` (#14)
  - `desk/windows-viewer` (#6)
  - `vault/architecture` (#11)
  - `e2ee/protocol` (#12)
  - `agent/isolation-research` (#13)
  - `plan/master-directive` (#10, docs only)
- **Related documents:**
  - `docs/adr/0013-crypto-agility.md` (versioning, rotation and the PQ plan)
  - `docs/security/noise-snow-assessment.md`
  - `docs/security/crypto-architecture-proposal.md` (main)
  - `docs/security/kas-key-wrapping-evaluation.md` (#14)
- **RSA-OAEP-SHA1.** A separate agent is investigating the OpenTDF RSA-OAEP-SHA1 compatibility question in `docs/security/opentdf-sha1.md`. This inventory only records **where** that algorithm is used and does not repeat the analysis.

Status column values:
- **in code (dev)**: running in a branch, dev or test stack only
- **prototype**: in `prototypes/` or a standalone crate
- **designed**: in a document only
- **test-only**: only in `_test.go` files or fixtures

## 1. Control plane: database, ledger, Data Pool

| ID | Algorithm / protocol | Library (version) | Where | Purpose | Status | Notes / flags |
|---|---|---|---|---|---|---|
| C-01 | HMAC-SHA256 over `tenant.expiry[.binding]` (transaction-bound tenant scope) | Go stdlib `crypto/hmac`, `crypto/sha256` (Go 1.27.4); PostgreSQL `pgcrypto` `hmac(…, 'sha256')` | `services/control/internal/db/db.go` (`Scoper.sign`); migrations `0001_core.sql`, `0002_isolation_review_2.sql` (main and every branch) | The DB checks the tenant scope the app sets | in code (main) | Key ≥ 32 bytes is enforced in Go. **The token has no version or key-id field** (DOC-F-2). The SQL side compares with `<>` instead of a constant-time compare. The compare runs inside the DB, so timing is not observable to network peers (low). |
| C-02 | HMAC-SHA256 receipts for `bb.apply_entry` | pgcrypto `hmac`; Go stdlib | `migrations/0004_lifecycle.sql`; `internal/ledger/ledger.go` (#7, also carried on #8 and #14) | A tracked change applies only with a ledger receipt (INV-D3) | in code (dev) | No key id (DOC-F-2) |
| C-03 | SHA-256 hash chain plus a per-entry HMAC-SHA256 | Go stdlib | `internal/ledger/ledger.go` (verify loop) (#7) | Tamper evidence for the revocation ledger | in code (dev) | A symmetric MAC means **every party holding the verify key can also create valid MACs** (DOC-F-4). Joint rollback is not detected (RR-2). |
| C-04 | HMAC-SHA256 over `state|nonce|head|entries`, with a 128-bit random nonce | Go stdlib; pgcrypto | `ledger.go` `TargetState`; `ledger_target_state()` SQL (#7) | Online revocation-authority answer (INV-D4) | in code (dev) | The message has a domain prefix (`state|`) but no version or key id (DOC-F-2) |
| C-05 | SHA-256 of migration files | Go stdlib | `db.go` `Migrate` | Detects an edited, already-applied migration | in code (main) | Integrity against accidents, not a security control |
| C-06 | 256-bit random invitation token, stored as SHA-256 | Go stdlib `crypto/rand`, `crypto/sha256` | `internal/pool/invitations.go` (#8) | Single-use, identity-bound invitations | in code (dev) | An unsalted hash is fine for a 256-bit random secret |
| C-07 | HMAC-SHA256 pagination cursor (`CursorKey`), verified with `hmac.Equal` | Go stdlib | `internal/pool/service.go` (#8) | Cursors bound to tenant and actor | in code (dev) | No key id (DOC-F-2) |
| C-08 | **Ad-hoc key derivation**: `HMAC-SHA256(k, "bb-subkey-v1\0" ‖ purpose)` | Go stdlib | `cmd/control/datapool.go` `subKey` (#8) | Per-purpose subkeys from one secret | in code (dev) | Not a new primitive. It is equivalent to one HKDF-Expand block without the counter byte. Prefer RFC 5869 HKDF (`crypto/hkdf`, Go ≥ 1.24) for reviewability (DOC-F-3). Versioned label: good. |
| C-09 | OIDC ID/access-token verification: RS256, PS256, ES256 (allow-list) | `github.com/coreos/go-oidc/v3` v3.21.0; `go-jose/v4` v4.1.9 (tests) | `internal/auth/auth.go` (#8) | API authentication (Keycloak) | in code (dev) | `none` and HS* are excluded by the allow-list |
| C-10 | TOTP (RFC 6238, HMAC-SHA1, 6 digits, 30 s) | Go stdlib `crypto/sha1` | `cmd/control/idp_integration_test.go` (#8) | Drives Keycloak OTP in tests | test-only | SHA-1 is the RFC 6238 default and the Keycloak configuration. It is not used by BLACKBOX code. |
| C-11 | `gen_random_uuid()` | pgcrypto / PostgreSQL 18.7 | all migrations | Row identifiers | in code | Not secrets. Never use as tokens. |

## 2. Protected files: OpenTDF slice (#14, `ent/vertical-slice-r3`)

| ID | Algorithm / protocol | Library (version) | Where | Purpose | Status | Notes / flags |
|---|---|---|---|---|---|---|
| C-20 | AES-256-GCM payload segments (random 96-bit nonce); segment integrity GMAC (default) or HS256; root signature HMAC-SHA256 | OpenTDF `sdk` v0.36.0, `lib/ocrypto` v0.14.0 (unmodified) | `services/bbhelper/main.go` (`protect`/`open`) | `.blackbox` TDF3 payload | in code (dev) | The manifest is unauthenticated until the DEK is recovered (TDF3 property; see `container-profile-bbx-tdf3-v1.md`). Upstream compares the root signature with a plain `==` (low; reported in `kas-key-wrapping-evaluation.md` §4). |
| C-21 | **RSA-2048 OAEP, SHA-1 + MGF1-SHA-1** (DEK share wrapped to the KAS key) | `lib/ocrypto` v0.14.0; KAS `service` v0.31.0 | `infra/dev/opentdf/opentdf.yaml` (`alg: rsa:2048`); `services/bbhelper/main.go:230` (`Algorithm: "rsa:2048"`) | KAS key wrapping | in code (dev) | **SEC-Q2 / OPEN-009.** The analysis is in `opentdf-sha1.md` (separate agent) and `kas-key-wrapping-evaluation.md`. RSA-2048 lifetime limit: see ADR-0013 §4. |
| C-22 | RSA-2048 OAEP-SHA1 rewrap to the client's ephemeral session key (SDK default `WithSessionKeyType`) | same | SDK default; the demo decrypts it with `rsa.DecryptOAEP(sha1.New(), …)` in `enttest/demo_test.go:331` | Returns the DEK share to the client | in code (dev) | An all-EC path (EC KAO plus EC session key) exists only as an upstream **preview** |
| C-23 | Policy binding HMAC-SHA256(DEK share, base64(policy)), constant-time compare in KAS | upstream | upstream `service/kas/access/rewrap.go` | Policy tamper detection | in code (dev) | Exercised by demo step I3 |
| C-24 | DPoP (RFC 9449) proofs. Generated: ES256 on P-256. Accepted: ES256, ES384, RS256, PS256. `ath` = SHA-256(access token) | `github.com/lestrrat-go/jwx/v2` v2.1.7; Go stdlib `crypto/ecdsa` | `services/bbhelper/internal/dpop/dpop.go` | Sender-constrained tokens (client→gateway, gateway→KAS) | in code (dev) | The keys are in-memory software keys. The `jti` replay cache is per-process (ADR-0006). |
| C-25 | JWT signing ES256 (gateway issuer, JWKS published); user-token allow-list RS256, ES256, PS256 | jwx v2.1.7 | `internal/tokens/tokens.go`; `internal/gateway/gateway.go` (SRT re-signed ES256) | KAS trusts only gateway-minted tokens (ADR-0006) | in code (dev) | The signing key is regenerated per start and lives in memory. It must move to KMS/HSM (F-B-1, CRYPTO-03). |
| C-26 | OAuth 2.0 Authorization Code + PKCE S256 (RFC 7636); `state` checked with `subtle.ConstantTimeCompare`; loopback redirect (RFC 8252) | `golang.org/x/oauth2` v0.36.0 | `internal/idp/idp.go` | User login, no password grant | in code (dev) | Demo steps P0–P5 |
| C-27 | TLS: min 1.2 on the gateway and dev clients; **1.3 + mTLS** (`RequireAndVerifyClientCert`) on `bbkasdecide`; PostgreSQL `verify-full` | Go stdlib `crypto/tls`, `crypto/x509` | `internal/devtls/devtls.go`; `cmd/bbkasgw/main.go:89`; `services/control/cmd/bbkasdecide/main.go:232` | Transport on every hop (demo step T) | in code (dev) | TLS 1.2 minimum on the gateway: see DOC-F-5 (the Go hybrid PQ key exchange is TLS 1.3 only) |
| C-28 | Dev PKI: ECDSA P-256 CA and leaf certs, SHA-256 signatures, 30-day validity; dev KAS key RSA-2048 | `openssl` CLI (host) | `infra/dev/opentdf/up.sh:41-63` | Runtime-generated dev trust anchor | in code (dev) | Keys sit unencrypted in `.state/`, which is git-ignored (F-B-5, dev only) |
| C-29 | Random identifiers | Go stdlib `crypto/rand` | `internal/audit/audit.go` | Audit event ids | in code (dev) | — |
| C-30 | Transitive crypto modules (not called directly) | `github.com/cloudflare/circl` v1.6.3, `golang.org/x/crypto` v0.55.0, `decred/dcrd/dcrec/secp256k1/v4` v4.4.1 | `services/bbhelper/go.mod` (indirect) | circl provides ML-KEM / X-Wing / hybrid KEMs used by `ocrypto` hybrid types; secp256k1 comes via jwx | linked, PQ types **not enabled** | ADR-0013: no experimental PQ is enabled now |

## 3. E2EE prototype (#12, `e2ee/protocol`, `crates/e2ee-proto`)

| ID | Algorithm / protocol | Library (version) | Where | Purpose | Status | Notes / flags |
|---|---|---|---|---|---|---|
| C-40 | Noise rev 34 `Noise_IKpsk1_25519_ChaChaPoly_BLAKE2s` | `snow` =0.10.0 (default resolver: `curve25519-dalek` 4.1.3, `chacha20poly1305` 0.10.1, `blake2` 0.10.6) | `src/pairing.rs`, `src/session.rs` | QR-verified pairing | prototype | **snow is unaudited** (see the note). The IKpsk1-vs-IKpsk2 finding is in the note, §3. |
| C-41 | `Noise_KK_25519_ChaChaPoly_BLAKE2s`, pinned statics, `REKEY`, prologue binding of the negotiation | same | `src/session.rs`, `src/lib.rs` | Per-purpose sessions | prototype | Versioned and downgrade-checked (`MIN_VERSION`) |
| C-42 | ECDSA P-256 / SHA-256 identity key signing the static-key certificate | `p256` =0.13.2 (software stand-in for SE/StrongBox/TPM) | `src/identity.rs` | Binds the X25519 static key to the device identity | prototype | Hardware keys are simulated |
| C-43 | 256-bit pairing PSK; OS RNG | `getrandom` =0.3.4 | `src/pairing.rs` | Proof that the initiator saw the QR | prototype | ≤ 120 s, single use |
| C-44 | `ring` 0.17.14 | pulled in by `snow` 0.10.0 as a **non-optional** dependency (`cargo tree --locked -i ring`, run 2026-11-29) | `Cargo.lock` | — | linked | The `Cargo.toml` comment intends a minimal TCB, but `ring` is compiled in even though `ring-resolver` is off. Whether any `ring` primitive is on a code path was **not verified** (DOC-F-7). |
| C-45 | HPKE RFC 9180 `mode_auth` DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305, plus an `IK` signature | not chosen (`hpke` crate named) | `docs/security/e2ee-protocol.md` §9.4 | Queued blobs for offline devices | designed | E2EE-T8 |
| C-46 | At-rest wrapping of `S_dev`/`H_dev`: AES-256-GCM or ECIES under a platform key | platform | e2ee-protocol §8 | At-rest protection of E2EE keys | designed | E2EE-T4 |

## 4. Secrets broker prototype (#11, `vault/architecture`)

| ID | Algorithm / protocol | Library (version) | Where | Purpose | Status | Notes / flags |
|---|---|---|---|---|---|---|
| C-50 | Ed25519 signature over `"blackbox.secrets-broker.capability.v1\0" ‖ JSON(capability)` | Go stdlib `crypto/ed25519` | `prototypes/vault/broker.go` (`Sign`, `Canonical`) | Approval capability check | prototype | Versioned domain separation: good. JSON from `encoding/json` struct order is deterministic for this struct, but it is not a general canonical form (no RFC 8785). There is no key id. The use counter is in memory (O7). |
| C-51 | SHA-256(`action\0target\0input`) | Go stdlib | `broker.go` `ParamsHash` | Binds exact parameters to an approval | prototype | — |
| C-52 | OpenBao Transit `ed25519` sign (brokered action) | OpenBao 2.7.3 (`openbao/openbao:2.7.3@sha256:ba4b133e…`) | `broker_vault_test.go`; `Makefile` `vault-it` | Tier-1 brokered use: the secret is never handed over | prototype | Transit key versioning is available upstream (ADR-0013 §3) |
| C-53 | Proposed KEK: Transit `aes256-gcm96` per tenant | OpenBao | `docs/security/crypto-architecture-proposal.md` §1 (main) | KAS private-key envelope | designed | Transit RSA = OAEP-SHA-256, which does not match OpenTDF OAEP-SHA-1 (ADR-0005) |

## 5. Desktop (#6) and agent sandbox (#13)

| ID | Algorithm / protocol | Library (version) | Where | Purpose | Status | Notes / flags |
|---|---|---|---|---|---|---|
| C-60 | 128-bit random session and document tokens | `getrandom` 0.4.3 | `apps/desktop/src-tauri/src/state.rs:60`, `path.rs:169` | One-shot plaintext hand-out to the WebView | in code (CI) | Not cryptographic protection of content |
| C-61 | Tauri isolation pattern: IPC messages from the isolation iframe are encrypted with AES-GCM via WebCrypto, using a key generated per app run (Tauri docs: https://v2.tauri.app/concept/inter-process-communication/isolation/) | `tauri` =2.12.5, `tauri-build` =2.7.4 (`isolation` feature) | `src-tauri/Cargo.toml`, `apps/desktop/isolation/` | Integrity and origin separation of IPC inside the WebView | in code (CI) | Upstream mechanism. It is not an E2EE or at-rest control. |
| C-62 | SHA-256 file hashes before and after a denied open | `sha2` 0.10.9 (dev-dependency) | `src-tauri/tests/denied_open.rs` | Proves a file is unchanged (INV-W2) | test-only | — |
| C-63 | Decryption | — | `bbhelper-stub` always denies | — | **stubbed** | The real path is the Go `bbhelper` from #14 (not integrated) |
| C-64 | Dummy secret: 32 random bytes, `String()` = `[REDACTED]` | Go stdlib | `prototypes/agent-sandbox/` | Leak canary | prototype | No other crypto in #13 |

## 6. Proposed but not implemented anywhere
- TPM / Secure Enclave / StrongBox P-256 device identity keys and attestation: DEVICE-01, `crypto-architecture-proposal.md` §3, `docs/architecture/mobile.md`.
- KMS/HSM-held KAS and gateway keys: CRYPTO-03, `kas-ha-kms-design.md` (#14).
- WORM checkpoint of the ledger head signed by a KMS key: `revocation-recovery.md` §5 (#7), HB-5.
- Update signing (minisign for the Tauri updater; TUF/Sigstore evaluation): G7, HB-6.

## 7. Findings raised by this inventory (AI-raised, not confirmed by a human)

| ID | Severity (AI view) | Finding | Suggested handling |
|---|---|---|---|
| DOC-F-2 | Medium (design) | Scope tokens (C-01), ledger receipts and MACs (C-02/03), target-state answers (C-04) and pool cursors (C-07) carry **no key id or format version**. Rotating any of these keys needs a flag day or trial verification against several keys. | ADR-0013 §2: add `v`/`kid`, then dual-key verification windows |
| DOC-F-3 | Low | `subKey` (C-08) is a hand-rolled HKDF-Expand variant | Replace with RFC 5869 HKDF in a reviewed change, with a versioned info label |
| DOC-F-4 | Medium (design, for human review) | Ledger and authority MACs are symmetric (C-03/C-04), so every verifier can forge. `revocation-recovery.md` says the key is held by no network peer. Any process that verifies, i.e. holds the key, is inside the trust root. | Decide whether verifiers are trusted. If not, use asymmetric signatures (Ed25519 or ECDSA P-256 in KMS) for answers and checkpoints (ADR-0013 §3) |
| DOC-F-5 | Low | Gateway and dev clients accept TLS 1.2 (C-27). Hybrid PQ key exchange in Go `crypto/tls` (X25519MLKEM768, on by default since Go 1.24: https://go.dev/doc/go1.24#crypto-tls) is TLS 1.3 only. | Set min TLS 1.3 on internal hops when the stack allows (ADR-0013 §5) |
| DOC-F-7 | Low | `ring` is linked into the E2EE crate via `snow` despite the minimal-feature intent (C-44) | Confirm the code paths; include `ring` in the review and SCA scope (E2EE-T6) |
| DOC-F-8 | Info | Crypto-relevant code that is not yet in any test of algorithm identifiers: OpenTDF accepts any KAO `type` the SDK knows. The profile validator pins `type=wrapped` only. | When a new KAO type is allowed, the profile version must change (ADR-0013 §4) |
