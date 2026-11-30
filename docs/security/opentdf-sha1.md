# Why the OpenTDF pilot uses RSA-OAEP with SHA-1, and the secure alternative

- Status: **RESEARCHED** (code read at the pinned versions; no crypto changed). Complements and does not
  replace `kas-key-wrapping-evaluation.md` (the SEC decision record, OPEN-009 / SEC-Q2).
- Pins: platform `service@v0.31.0`, `sdk@v0.36.0`, `lib/ocrypto@v0.14.0` (the version both require),
  read from the Go module cache on 2026-11-29. Abbreviations: **O** ocrypto, **S** SDK, **K** service.

## 1. Exact reason
SHA-1 is **hard-coded in OpenTDF's `lib/ocrypto`**, not chosen by BLACKBOX and not configurable:
- Encrypt (SDK wraps the DEK to the KAS RSA key; KAS wraps the DEK share to the client's ephemeral RSA
  session key): `O/asym_encryption.go:220` `rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, data, nil)`
  (`//nolint:gosec // used for padding which is safe`).
- Decrypt: `O/asym_decryption.go:115-117` `PrivateKey.Decrypt(nil, data, &rsa.OAEPOptions{Hash: crypto.SHA1})`;
  KAS's in-process provider calls `RSADecrypt(crypto.SHA1, …)` (`K/internal/security/in_process_provider.go:262`).
- MGF1 uses the same hash (Go's `rsa.EncryptOAEP` default), label empty.
- It is the TDF3 `wrapped` KAO format: the Java/JS SDKs and existing TDFs interoperate on OAEP-SHA-1
  (inferred from upstream SDK docs, not verified here). That compatibility is the reason it persists.
- The slice uses it because it is the upstream default for KAS key `rsa:2048` (`opentdf.yaml`
  keyring `alg: rsa:2048`; bbhelper protects with `Algorithm: "rsa:2048"`) and because the SDK's
  default rewrap session key is RSA-2048 (`S/sdk.go:148-153`). The demo proves the rewrap leg on the
  wire by decrypting with `rsa.DecryptOAEP(sha1.New(), …)` (`enttest/demo_test.go`, `rawRewrap`).

## 2. What is and is not supported at these versions
| Mechanism | Supported? | How to select | SHA-1? |
|---|---|---|---|
| RSA-OAEP-SHA-256 | **No.** No option, flag, config field or key-type string selects the OAEP hash (`O/key_type.go:8-14` has only `rsa:2048`, `rsa:4096`, `ec:*`, `mlkem:*`; hpqt types in `O/hybrid_nist.go`, `O/xwing.go`) | would need a fork of ocrypto + SDK + KAS and a new KAO marker (non-standard; not done) | — |
| `rsa:4096` | yes | keyring `alg: rsa:4096` | yes (same OAEP) |
| EC KAO `ec:secp256r1` (`ec-wrapped`): ephemeral ECDH + HKDF-SHA-256 (salt = SHA-256("TDF")) + AES-256-GCM (`O/asym_encryption.go:66-68,254-259`) | **preview** | `services.kas.preview.ec_tdf_enabled: true` (`K/kas/access/rewrap.go:902-907`, mechanisms filtered in `K/kas/kas.go:225-238`); SDK `WithWrappingKeyAlg(ocrypto.EC256Key)` (`S/tdf_config.go:330`) | no |
| EC **session** key for the rewrap response (KAS → client) | **preview** | SDK reader `WithSessionKeyType(ocrypto.EC256Key)` (`S/tdf_config.go:510`); KAS refuses EC responses unless `ec_tdf_enabled` (`K/kas/access/rewrap.go:1244-1255`) | no |
| Hybrid PQ `hpqt:xwing`, `hpqt:secp256r1-mlkem768`, `hpqt:secp384r1-mlkem1024`; `mlkem:768/1024` | **experimental** | `preview.hybrid_tdf_enabled` / `mlkem_tdf_enabled` (`K/kas/access/provider.go:63-75`) | no |

The slice config sets `ec_tdf_enabled: false` and `hybrid_tdf_enabled: false` (`infra/dev/opentdf/opentdf.yaml`).

## 3. Assessment
- No practical attack on RSA-OAEP with SHA-1 is publicly known: OAEP relies on the hash as a random
  oracle in the padding and MGF1, not on collision resistance; NIST SP 800-56B Rev. 2 still lists SHA-1
  as an approved hash for OAEP. The issue is a **policy/compliance** conflict (the BLACKBOX "no SHA-1"
  rule, FIPS questionnaires, OpenBao Transit offering only OAEP-SHA-256) plus RSA-2048's lifetime and
  lack of PQ resistance for long-lived data.
- **Rule applied:** SHA-1 must not be used for **new** security-critical guarantees. It is confined to
  the upstream KAO/rewrap padding. Nothing BLACKBOX adds uses it: ADR-0011 capabilities are ES256 JWS,
  DPoP `ath` and JWK thumbprints are SHA-256 (RFC 9449, RFC 7638), the ledger MAC and scope tokens are
  HMAC-SHA-256 (DATA-04), the policy binding is HMAC-SHA-256 (upstream), TLS is 1.2/1.3 with
  SHA-256 certificates. The only `sha1` import in BLACKBOX code is the demo's test-side decryption of
  the upstream rewrap response.

## 4. Secure alternative (recommendation; not applied)
1. Do **not** fork OpenTDF to OAEP-SHA-256 (private wire format, custom crypto fork in the TCB).
2. Target the **all-EC path** with upstream mechanisms: EC KAS key (`ec:secp256r1`) **and** EC session
   keys (`WithSessionKeyType(ocrypto.EC256Key)`), `ec_tdf_enabled: true`. This removes SHA-1 from every
   leg. Preconditions: SEC accepts preview status (or upstream GA), cross-SDK interop test, KAS keyring
   with both RSA and EC keys during migration, re-encryption plan for existing RSA TDFs, KMS/HSM with
   ECDH (OpenBao Transit has none; ADR-0005).
3. An intermediate, lower-risk step: EC **session** keys only (client-side option plus the same preview
   flag) removes SHA-1 from the KAS → client leg while KAOs stay `rsa:2048`.
4. PQ hybrid types: track; do not adopt while experimental (SEC-Q4).
Decision owner: human SEC (OPEN-009). Until then the slice stays on upstream `rsa:2048`.
