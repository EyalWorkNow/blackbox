# ADR-0013: Crypto agility: algorithm identifiers, key rotation, migration and the hybrid-PQ plan

- Status: **proposed**. Requires human SEC approval (OPEN-003, OPEN-009, HB-3). An agent must not mark it accepted.
- Date: 2026-11-29
- Deciders: SEC (approver), ARCH, TDF, E2EE, DATA. Drafted by a Claude agent.
- Tasks: workstream H; inputs to CRYPTO-01..04, E2EE-Q3, SEC-Q2/Q4/Q9
- Evidence: `docs/security/crypto-inventory.md` (rows C-xx, findings DOC-F-x)

## Context

- Crypto lives in several formats. Some can be migrated today, others cannot. From the inventory:

  | Format | Algorithm identifier | Key id | Version | Migratable without a flag day? |
  |---|---|---|---|---|
  | `.blackbox` TDF3 (#14) | KAO `type` (`wrapped` / `ec-wrapped` / `hybrid-wrapped`) + KAS key `alg` | KAO `kid` | profile `bbx-tdf3-v1` in the `bbx-meta` assertion | **yes**: new kid/type for new files, old kid kept for decryption |
  | JWT / DPoP (#8, #14) | JOSE `alg` (allow-listed) | JOSE `kid` via JWKS | — | yes (JWKS overlap) |
  | E2EE Noise (#12) | suite fixed per protocol version | static key, pinned | protocol version in the prologue, `MIN_VERSION` | yes, by version bump |
  | Secrets capability (#11) | implied by the `…capability.v1` prefix | **none** | `v1` prefix | partly (no kid) |
  | Tenant scope token, ledger receipts/MACs, ledger target-state answer, pool cursor (main, #7, #8) | **none** | **none** | **none** | **no** (DOC-F-2) |

- **The directive requires:**
  - no invented crypto (§3, §12);
  - key rotation (§5);
  - a stated position on RSA-OAEP-SHA1 without "non-standard crypto changes just to clear a finding" (§9).
- **The OAEP question.** It is analysed in `docs/security/kas-key-wrapping-evaluation.md` (#14) and, separately, in `docs/security/opentdf-sha1.md` (another agent). This ADR does not repeat either.
- **Post-quantum standards now exist:**
  - **FIPS 203** ML-KEM: https://csrc.nist.gov/pubs/fips/203/final
  - **FIPS 204** ML-DSA: https://csrc.nist.gov/pubs/fips/204/final
  - **FIPS 205** SLH-DSA: https://csrc.nist.gov/pubs/fips/205/final
  - All three were published August 2024.
- **NIST's transition timeline.** The draft **NIST IR 8547** (https://csrc.nist.gov/pubs/ir/8547/ipd) proposes deprecating 112-bit-security RSA/ECC (including RSA-2048) after 2030 and disallowing quantum-vulnerable public-key algorithms after 2035.
  - It is an initial public draft, so the dates may change. A human should re-check its status.
  - SP 800-131A Rev. 2 (https://csrc.nist.gov/pubs/sp/800/131/a/r2/final) and SP 800-57 Pt 1 Rev. 5 (https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final) set the current key-length guidance.
- **IETF hybrid work (all drafts at the time of writing; check datatracker status before relying on any of them):**
  - Hybrid TLS key exchange: `draft-ietf-tls-hybrid-design` (https://datatracker.ietf.org/doc/draft-ietf-tls-hybrid-design/) and `draft-ietf-tls-ecdhe-mlkem` (X25519MLKEM768; https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/).
  - X-Wing KEM: `draft-connolly-cfrg-xwing-kem` (https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/).
  - LAMPS composite ML-KEM: `draft-ietf-lamps-pq-composite-kem` (https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/). OpenTDF's `hpqt:secp*-mlkem*` types cite revision -14 (`kas-key-wrapping-evaluation.md` §3).
  - Composite ML-DSA signatures: `draft-ietf-lamps-pq-composite-sigs` (https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/).
  - HPKE PQ work in the HPKE WG: https://datatracker.ietf.org/wg/hpke/documents/
  - Agility guidance: **RFC 7696** (https://www.rfc-editor.org/rfc/rfc7696).
- **Noise and PQ.** Noise has no standard PQ or hybrid pattern. PQNoise (Angel et al., ACM CCS 2022, https://eprint.iacr.org/2022/539) is research, not a standard.
- **Library support:**
  - Go `crypto/tls` negotiates X25519MLKEM768 by default since Go 1.24 (https://go.dev/doc/go1.24#crypto-tls), on TLS 1.3 only. The repo uses Go 1.27.4.
  - Upstream OpenTDF ships `hpqt:*` and `mlkem:*` KAS key types as **experimental**, behind `preview.hybrid_tdf_enabled`. The `mlkem:*` direct wrap uses no KDF (SEC-Q4).

## Decision (proposed)

### 1. Rules
1. **No experimental PQ implementation now.**
   - No OpenTDF `hpqt`/`mlkem` preview flags.
   - No home-made hybrid combiner.
   - No extra-PSK-from-KEM composition in Noise.
   - We adopt PQ only through a standard (FIPS or RFC) mechanism shipped by a vetted upstream, after SEC approval.
2. **Version, don't negotiate.** Each wire or stored format carries a **format version** that fixes the whole suite (RFC 7696 §3.1 favours a small number of suites). There is no per-message free choice of algorithm.
   - Verifiers hold an explicit allow-list of versions and refuse unknown or lower-than-minimum versions.
   - The version is authenticated: inside the MAC/signature, the Noise prologue, or the TDF policy binding.
3. **Every key has an id**, carried next to the version. Verification selects the key by id from a set. It never tries keys in turn.
4. **Rotation is routine.** Each key class has a defined rotation and overlap rule (§3), and keys can be rotated without data loss.
5. **No non-standard change to clear a finding.** For example, no private OAEP-SHA-256 fork of `ocrypto`. This follows the directive §9 and `kas-key-wrapping-evaluation.md` §5.

### 2. Format changes required (planned, NOT implemented; each needs its own reviewed PR with mutation tests)

| Format | Today | Proposed v2 | Migration |
|---|---|---|---|
| Tenant scope token (C-01) | `tenant.expiry[.binding].hex(hmac)` | `v2.<kid>.tenant.expiry.binding.mac` | `bb.current_tenant()` accepts v1 with the old key only, until all sessions expire (token TTL). After that v1 is refused (tests: v1 refused after cutover; unknown kid refused). |
| Ledger receipts and entry MAC (C-02/C-03) | MAC over canonical text, no kid | add a `key_id` column inside the MACed text | Ledger entries are permanent, so old keys stay **verify-only** forever, or until a signed checkpoint (`revocation-recovery.md` §5) re-anchors the chain under the new key |
| Ledger target-state answer (C-04) | `state|nonce|head|entries` | `state|v2|kid|nonce|head|entries` | Live protocol: both sides upgrade together; nonce-bound, nothing persisted |
| Pool cursor (C-07) | HMAC, no kid | prefix `v2.kid.` | Cursors are short-lived. Accept the old key for one TTL. |
| `subKey` (C-08) | HMAC-SHA256 label construction | RFC 5869 HKDF-SHA256 with info `bb-subkey-v2\0<purpose>` | Derived keys change, so roll out with the key-rotation procedure of the consuming key |
| Secrets capability (C-50) | `…capability.v1\0` + JSON | `…capability.v2\0` + JSON with `kid` | Verifier accepts v1 until the approval TTL elapses |
| `.blackbox` profile | `bbx-tdf3-v1` pins `type=wrapped` | `bbx-tdf3-v2` names the allowed KAO types | §4 |

### 3. Key rotation, per key class

| Key | Holder | Rotation trigger | Overlap rule | Notes |
|---|---|---|---|---|
| Tenant scope key (C-01) | control plane + DB | schedule or compromise | ≤ scope TTL | needs v2 format |
| Ledger MAC key (C-03/C-04) | ledger DB + verifier | compromise; schedule after HA | old key verify-only | DOC-F-4: consider an asymmetric KMS signature so verifiers cannot forge |
| KAS private key (C-21) | KAS (→ KMS/HSM, CRYPTO-03) | schedule, algorithm migration, compromise | new kid for new files; old kid decrypt-only until re-wrap/re-encrypt; deleting it = crypto-shred of every file wrapped to it | SEC-Q9 (re-wrap or keep) |
| Tenant KEK (proposed, Transit) | OpenBao/KMS | schedule | Transit versioned keys; raise `min_decryption_version` after rewrap (https://openbao.org/docs/secrets/transit/) | ADR-0005 |
| Gateway token-signing key (C-25) | gateway (→ KMS) | schedule, restart today | publish old and new in JWKS ≥ KAS JWKS refresh (15 min default, ADR-0006) + token TTL | Today the key is regenerated per start, which forces a platform restart |
| DPoP keys (C-24) | clients, gateway | per session | none needed | ephemeral |
| E2EE Noise static `S_dev` (C-40/41) | device, wrapped | ≤ 90 days or on demand (E2EE-Q6) | new static cert signed by `IK_dev`; peers re-pin | E2EE doc §6.3 |
| Device identity `IK_dev` (C-42) | SE / StrongBox / TPM | device re-enrolment | revoke the old device record | never exported |
| TLS certs (C-27/C-28) | services | ≤ CA policy | standard | dev CA is 30 days |
| Capability approval key (C-50) | approver device | re-enrolment | kid (v2) | — |

### 4. Migrating TDF key wrapping
Stage 0 (today): `rsa:2048` OAEP-SHA1, kid `r1`, as upstream ships it. Status and acceptance are pending SEC-Q2 (see `opentdf-sha1.md`).

1. **Choose the target with SEC.**
   - Candidates: `rsa:4096` (same OAEP-SHA1, larger margin), or the all-EC path (`ec:secp256r1` KAO plus EC session key, with no SHA-1 on any leg), once upstream marks `ec_tdf_enabled` GA or SEC accepts the preview after the SEC-Q11 review.
   - A PQ target is a **separate, later** decision (§5).
2. **Interop gate.** Before any change, a cross-SDK test (Go, Java and JS readers) decrypts files written with the target type.
3. **Add, don't replace.**
   - Add the new KAS key (new kid) to the keyring. Writers switch to it, and the profile becomes `bbx-tdf3-v2`, listing the allowed KAO types.
   - Readers accept v1 and v2 during the migration.
   - KAO `type` values are distinct, so a downgrade cannot be silent. The reader-side profile validator must still refuse a type not allowed by the file's profile version (test: a v2 file with a v1-only type is refused).
   - **The profile version must be authenticated.** The `bbx-meta` assertion is not covered by the TDF policy-binding MAC (that covers only the policy), so an attacker who can edit a file could relabel a v2 file as v1 or vice versa. Readers must therefore take the profile version only from an authenticated source: either bind it into the policy object itself (covered by the policy binding), or require the assertion to be signed/bound (OpenTDF assertion binding with the payload key) and refuse files whose assertion binding does not verify. Until one of these is implemented and tested, the profile version is advisory and readers must enforce the union rule: accept only KAO types allowed by the CURRENT reader policy, never by a file-supplied label. Open item CA-1.
4. **Existing files.**
   - Re-wrapping a KAO needs the DEK, so it runs inside KAS as a privileged job (SEC-Q9).
   - The alternative is re-encryption (new DEK and new object version, through DATA-04 lifecycle).
   - Choice: SEC-Q9.
5. **Retire the old kid.** Mark it decrypt-only, then destroy it with dual approval once no live object references it. Destruction is irreversible crypto-shredding (RR-6).

### 5. Migrating Noise suites and the hybrid-PQ plan
- **Noise.** A new suite always means a **new protocol version**. Both versions are offered in the authenticated prologue, and `MIN_VERSION` is raised once the fleet has upgraded (the downgrade tests already exist in #12). There is no in-version suite negotiation.
- **PQ order of priority**, by exposure to harvest-now-decrypt-later:
  1. **TDF key wrapping of long-lived documents.** Most exposed, because ciphertext and wrapped keys are stored and copied indefinitely.
     - Plan: track OpenTDF `hpqt:*`/X-Wing (FIPS 203 ML-KEM inside). Adopt only when it is non-experimental upstream, SEC-Q4 is answered, and the interop gate passes.
  2. **E2EE recorded traffic.** E2EE-Q3 proposes classical v1 and hybrid in a later protocol version.
     - Wait for a standardised or widely reviewed hybrid Noise, or a library-provided one.
     - Rejected for now: running ML-KEM inside the transport and feeding its secret back as a PSK. That is a new composition (E2EE-Q3, option 2).
  3. **TLS hops.** This needs no BLACKBOX crypto code: Go `crypto/tls` already offers X25519MLKEM768 on TLS 1.3.
     - Action: raise the minimum to TLS 1.3 on internal hops (DOC-F-5) and confirm the negotiated group in a test.
  4. **Signatures** (JWT, DPoP, device identity, capabilities, ledger checkpoints). Signatures are not exposed to harvest-now-decrypt-later.
     - Hardware keystores (Secure Enclave, StrongBox, TPM) offer only classical keys today.
     - Plan: ML-DSA or composite signatures (FIPS 204 / LAMPS drafts) once platform and library support exists; revisit by 2030 per NIST IR 8547.
- **FIPS posture** is a separate human decision. The Noise suite (BLAKE2s, ChaChaPoly) is not FIPS-approved. A FIPS build would need different libraries (E2EE-Q1).

## Alternatives considered
- **Fork OpenTDF to use OAEP-SHA-256.** A private wire format, a custom crypto fork in the TCB, and no interop. Rejected (directive §9).
- **Enable upstream experimental hybrid KAS types now.** Upstream says they "may be removed or changed", and SEC-Q4 is open. Rejected for now.
- **Per-message algorithm negotiation.** A larger downgrade surface (RFC 7696 §2.4). Rejected in favour of versioned suites.
- **Leave formats without key ids until a rotation is needed.** Rotation would then mean a forced logout and a ledger re-anchoring under incident pressure. Rejected.

## Consequences
- **Positive:** rotation and algorithm migration become routine operations with tests. The PQ path is explicit and ordered by risk.
- **Negative:**
  - The §2 format changes touch security-critical SQL (SECURITY DEFINER functions) and need human review (HB-2).
  - Verify-only keys must be kept for the ledger.
  - Until §4 runs, long-lived documents remain RSA-2048-wrapped.
- **Revisit if:**
  - OpenTDF marks EC or hybrid types GA, or removes them;
  - NIST IR 8547 is finalised with different dates;
  - a hybrid Noise is standardised;
  - a customer requires FIPS 140-3.

## Verification (none run; this ADR is design only)
Each future PR implementing a row of §2–§5 must include:
- (a) a test that an unknown version or kid is refused;
- (b) a test that the old key is refused after the overlap window;
- (c) a mutation that removes the version check and makes (a) fail;
- (d) for TDF, the cross-SDK interop test.
