# KAS key wrapping: RSA-OAEP-SHA1 and alternatives (decision record for SEC, OPEN-009 / SEC-Q2)

- Status: **RESEARCHED. Recommendation only. No decision has been made.** This record is for the human SEC decision under OPEN-009 (SEC-Q2, and SEC-Q4 if PQ is chosen). No crypto was changed in the slice.
- Date: 2026-11-29. Author: Claude agent (workstream B).
- Source pins read: `service@v0.31.0`, `sdk@v0.36.0`, `lib/ocrypto@v0.14.0`, read from the Go module cache.
  - A sub-agent did the code reading, and I spot-checked it in the same files. **Everything marked "inferred" was not verified in code.**
- Abbreviations: **O** = `lib/ocrypto@v0.14.0`, **S** = `sdk@v0.36.0`, **K** = `service@v0.31.0`.

## 1. What the slice uses today
- **KAS key:** `rsa:2048`, kid `r1`.
- **Wrapping:** every RSA leg uses RSA-OAEP with SHA-1, MGF1-SHA-1 and an empty label:
  - **SDK wraps the DEK to the KAS key:** `S/tdf.go:783-795` calls `ocrypto.AsymEncryption.Encrypt`, which runs `rsa.EncryptOAEP(sha1.New(), …)` (`O/asym_encryption.go:220`).
  - **KAS unwraps:**
    - `K/internal/security/in_process_provider.go:262` calls `RSADecrypt(crypto.SHA1, …)`.
    - `StandardCrypto.RSADecrypt` **ignores its hash argument** (`K/internal/security/standard_crypto.go:388`).
    - Decryption then runs with `OAEPOptions{Hash: SHA1}` (`O/asym_decryption.go:115-117`).
  - **KAS rewraps to the client's ephemeral RSA key:** the same SHA-1 `EncryptOAEP` call (`K/kas/access/rewrap.go:1234`, `O/protected_key.go:77-90`).
    - The slice's demo decrypts this leg with `rsa.DecryptOAEP(sha1.New(), …)`. That confirms it on the wire (`enttest/demo_test.go`, step 5).
- **Configurability:** none. No option, flag or config field selects the OAEP hash, and no key alg string does either. `KeyType` has only `rsa:2048` and `rsa:4096` (`O/key_type.go:8-9`).

## 2. Is RSA-OAEP-SHA1 a real weakness?
- OAEP's security does not rest on SHA-1 collision resistance. Collisions are what is broken. OAEP uses the hash as a random oracle inside the padding and in MGF1.
  - No practical attack on RSA-OAEP with SHA-1 is publicly known.
  - NIST SP 800-56B Rev. 2 still permits SHA-1 in OAEP.
- The finding is therefore **policy and compliance driven**, not a known break:
  - the "no SHA-1" rule;
  - FIPS and customer questionnaires;
  - OpenBao Transit supports only OAEP-SHA-256 (ADR-0005).
- **RSA-2048 itself** has the more relevant lifetime limit for data that must stay confidential past about 2030 (NIST SP 800-57 / SP 800-131A), and it gives no PQ resistance.
  - For "harvest now, decrypt later" on long-lived documents, the wrap algorithm matters more than the OAEP hash.

## 3. Alternatives that exist upstream at these versions
| Option | Upstream status | Mechanism | Enable | Notes |
|---|---|---|---|---|
| `rsa:4096` | supported | RSA-OAEP-**SHA1** | keyring alg | Bigger margin; **same SHA-1 OAEP** |
| `ec:secp256r1` (`ec-wrapped`) | **preview** | ephemeral ECDH, HKDF-SHA256 (salt = SHA256("TDF"), info nil), AES-256-GCM with a random 96-bit nonce (S/tdf.go:735-781, O/ec_key_pair.go:173) | `services.kas.preview.ec_tdf_enabled: true` (K/kas/access/rewrap.go:902-907) | No SHA-1. **Inferred gap:** the in-process provider has only a P-256 case (in_process_provider.go:264), so P-384/521 KAS keys may fail |
| `hpqt:xwing`, `hpqt:secp256r1-mlkem768`, `hpqt:secp384r1-mlkem1024` (`hybrid-wrapped`) | **experimental** ("may be removed or changed") | X-Wing: HKDF-SHA256. NIST composite: SHA3-256 combiner per draft-ietf-lamps-pq-composite-kem-14, then AES-GCM (O/xwing.go, O/hybrid_nist.go:315-351, O/kem.go:230-248) | `preview.hybrid_tdf_enabled: true` | PQ. Drafts may change |
| `mlkem:768/1024` (`mlkem-wrapped`) | experimental | ML-KEM shared secret used **directly** as the AES-256 key, no KDF (O/kem.go:207-217) | turned on by the hybrid flag | SEC-Q4 asks whether no-KDF is acceptable |
| RSA-OAEP-**SHA256** | **does not exist upstream** | — | — | Needs a fork of ocrypto, the SDK and the KAS, plus a new alg marker on both sides |

- **Client session key for the rewrap leg:** selected by `WithSessionKeyType`. The default is RSA-2048, which again means OAEP-SHA1.
  - **EC session keys** use ECDH, HKDF-SHA256 and AES-GCM, and need `ec_tdf_enabled` (rewrap.go:1244-1255).
  - Hybrid client keys are refused (rewrap.go:497-527).
  - So **an all-EC path is possible**: EC KAO plus EC session key, with no SHA-1 anywhere.

## 4. Interop constraints
- **Inferred, not verified here:**
  - The Java SDK (`OAEPWithSHA-1AndMGF1Padding`), the JS SDK (WebCrypto RSA-OAEP, SHA-1) and the TDF3 spec all assume RSA-OAEP-SHA1 for `wrapped` KAOs.
  - Changing the OAEP hash on one side breaks every existing TDF and every upstream SDK and KAS.
- **`ec-wrapped` and the hybrid types** are separate KAO `type` values, so they cannot silently downgrade.
  - The cost is that all readers must support them. Older SDKs reject them.
  - Mixed fleets need a KAS keyring with both an RSA and an EC key during migration. TDFs written to the RSA key stay SHA-1 OAEP until they are re-encrypted.
- **Policy binding** is HMAC-SHA256, compared in constant time.
  - KAS accepts both Base64(raw) and the legacy Base64(hex) (rewrap.go:575-590).
  - Nothing weaker is accepted. A missing binding is refused (rewrap.go:1056).
- **Minor finding** for upstream reporting, not urgent: the root-signature check uses a plain string `==` (S/tdf.go:1704), not a constant-time compare.

## 5. Recommendation (for SEC; not applied)
1. **Make no non-standard change.** Do not fork ocrypto to OAEP-SHA256. It would be a private wire format with no interop, and it would put a custom crypto fork into the trusted base.
2. **Short term (dev and pilot):** keep `rsa:2048` OAEP-SHA1, documented as an accepted, policy-only deviation with the reasoning in §2. Or move to `rsa:4096` for a larger RSA margin.
3. **Target:** an all-EC path (`ec:secp256r1` KAO plus EC session key).
   - Adopt it only when upstream marks `ec_tdf_enabled` GA, or when SEC accepts it as preview after the independent review (SEC-Q11).
   - It removes SHA-1 from every leg using only upstream-standard mechanisms.
   - It also removes the OpenBao Transit OAEP-SHA-256 conflict, since KAS would need ECDH, not RSA decrypt. Transit has no ECDH, so ADR-0005's adapter must then use a KMS/HSM with ECDH, or unwrap the EC private key into KAS memory.
4. **PQ:** track the hybrid types. Do not adopt them while upstream calls them experimental. SEC-Q4 (ML-KEM without a KDF) must be answered first.
5. **Before any change:** run a cross-SDK interop test (Java/JS readers) on the chosen type. Prepare a migration and re-encryption plan for existing RSA TDFs.

## 6. Decision needed (human SEC, OPEN-009 / SEC-Q2)
- **(a)** Accept RSA-OAEP-SHA1 (`rsa:2048` or `rsa:4096`) for the pilot, as a documented deviation. Yes or no.
- **(b)** Approve the EC target, and say whether preview status is acceptable.
- **(c)** PQ position and SEC-Q4.

Until then, the slice stays on upstream `rsa:2048`, and OPEN-009 stays **OPEN**.
