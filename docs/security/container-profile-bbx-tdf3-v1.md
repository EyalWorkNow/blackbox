# `.blackbox` container profile `bbx-tdf3-v1` (CRYPTO-01 draft)

- Status: **DRAFT, IMPLEMENTED + INTEGRATION_TESTED in the dev slice only.** Not approved: SEC-Q2..Q11 (OPEN-009) and the patent question (OPEN-008) stay OPEN. Not production-ready.
- Owner: workstream B. Implementation: `services/bbhelper/internal/profile` (reader-side validator), `services/bbhelper/main.go` (`protect`), `services/bbhelper/internal/gateway` (KAS-side policy check).
- Upstream format: OpenTDF TDF3 / ZTDF zip, spec 4.3.0, written and read by the **unmodified** OpenTDF Go SDK `sdk/v0.36.0`. We add no cryptographic primitive and no new wire format; the profile only *restricts* TDF3.

## 1. File

- Extension `.blackbox`, media type (proposed) `application/vnd.blackbox+zip`. The bytes are a valid TDF3 zip; any conformant OpenTDF reader with access to the KAS can open it.
- Exactly two zip entries, no others, no duplicates: `0.manifest.json`, `0.payload`.
- `0.manifest.json` ≤ 1 MiB compressed and uncompressed (`MaxManifestBytes`; also passed to the SDK as `WithMaxManifestSize`, whose upstream default is unlimited).

## 2. Manifest constraints (checked before any network call)

| Field | Rule |
|---|---|
| `encryptionInformation.type` | `split` |
| `encryptionInformation.keyAccess` | **exactly one** KAO: `type=wrapped`, `protocol=kas`, non-empty `kid`, **no** `sid` (no key splitting in v1) |
| KAO `url` | must be **byte-equal to an entry of the reader's configured KAS allowlist**. The URL in the file is never fetched otherwise (no discovery, no redirect to a manifest-supplied host). The SDK is also given `WithKasAllowlist` + `WithIgnoreAllowlist(false)`. |
| `payload` | `url=0.payload`, `protocol=zip`, `isEncrypted=true`; MIME must match `^[a-z]+/[a-z0-9.+-]{1,100}$` |
| policy (base64 JSON) | ≥1 and ≤8 `dataAttributes`; every attribute in namespace `https://blackbox.local` (dev); **exactly one** `…/attr/tenant/value/<lowercase uuid>`; **exactly one** `…/attr/asset/value/<lowercase uuid>` (control-plane `bb.assets` id, bound by the policy binding; the unencrypted `bbx-meta` `asset_id` must equal it, rev 2); at most one `…/attr/classification/value/{public,internal,confidential,restricted}`; `dissem` **empty** (upstream ignores it, G-OTDF-2); attribute-less policies are **refused** (upstream would permit them without a PDP call, G-OTDF-1) |
| assertion `bbx-meta` | exactly one; statement JSON `{"profile":"bbx-tdf3-v1","asset_id":<uuid>,"version_id":<uuid>}` |

Everything in the manifest is **unauthenticated** until the DEK is recovered (TDF3 property). The checks above only decide whether we are willing to *ask* for a key; integrity is established afterwards by the SDK (segment GMAC/HS256 + root HS256 signature with the payload key) and by KAS (policy binding HMAC with the DEK share).

## 3. Crypto (upstream, unchanged)

- Payload: AES-256-GCM segments, random DEK per protect call (one DEK per asset version), root signature HS256 (`sdk/tdf_config.go`).
- Key wrap: KAS `rsa:2048`, RSA-OAEP-SHA1 (upstream; conflicts with a "no SHA-1" rule and with OpenBao Transit — SEC-Q2/Q4, OPEN-009).
- Policy binding: `HMAC-SHA256(DEK, base64(policy))`, verified by KAS.

## 4. Key release (who may obtain the DEK)

See ADR-0006 (proposed) and `docs/work/workstreams/B-opentdf.md`. The KAO URL is the **BLACKBOX gateway**, not KAS. KAS trusts only gateway-minted, gateway-DPoP-bound tokens. The gateway re-checks the policy shape (§2) on the rewrap request itself, so a non-conforming file produced by another tool is refused at the gateway too.

## 5. Rejection behaviour (implemented)

| Condition | Where | Result code (`errs`) |
|---|---|---|
| not a zip / truncated / extra entry / oversized manifest | reader, before network | `UNSUPPORTED_FORMAT` |
| KAO URL not allowlisted, ≠1 KAO, split, external payload | reader, before network | `UNSUPPORTED_FORMAT` |
| policy shape violation | reader, before network; gateway | `ACCESS_DENIED` |
| policy rewritten (binding mismatch) | KAS | `INVALID_REQUEST` |
| payload bit flip | SDK integrity / AEAD | `INVALID_REQUEST` |

Unit tests: `internal/profile/profile_test.go` (13 malformed cases). Integration: `enttest/demo_test.go` step 3 and E6a–E6d.

## 6. Open items

Versioning/upgrade rule for `bbx-tdf3-v2`; production attribute namespace (per-tenant authority); asset-version attribute so KAS can bind to server-side version state (G-OTDF-3); signed `bbx-meta` assertion (today it is only HS256-bound to the payload key, i.e. any DEK holder can rewrite it); large-file streaming limits (bbhelper `open` holds ≤64 MiB in memory).
