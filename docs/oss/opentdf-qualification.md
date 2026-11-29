# OpenTDF qualification (OSS-01, OSS-02 research part)

- Status: **desk research only, not VERIFIED.** No encrypt/decrypt interoperability test was run. That test is the OSS-01 acceptance criterion and is blocked by OPEN-001 (disk). Nothing here replaces OSS-01/OSS-02 evidence.
- Author: Claude agent (crypto/OSS workstream). Check date for every claim: **2026-11-29**, unless another date is given.
- Method: source was read through `gh api repos/<o>/<r>/contents/<path>?ref=<sha>` (no clone). Web pages were read where noted.

## 1. Pinned sources

| Item | Pin | Date |
|---|---|---|
| opentdf/platform (monorepo: service, sdk, lib/ocrypto, otdfctl, protocol) | `main` @ `f353c9b67a54e4770fa2ffa81e61f91dd6fd2181` | commit 2026-11-24 |
| Latest tagged releases | `service/v0.31.0` (2026-11-13), `sdk/v0.36.0` (2026-10-30), `otdfctl/v0.41.0` (2026-11-02), `protocol/go/v0.44.0` (2026-10-28) | GitHub releases API |
| opentdf/spec | `main` @ `0a30366b18b58a314a570ea06c03e6c92c985ab5`, `VERSION` = 4.3.0 | commit 2026-07-22 |
| opentdf/java-sdk | `v0.20.0` | 2026-11-12 |
| opentdf/web-sdk | `sdk-v0.23.0` | 2026-10-23 |
| opentdf/otdfctl (standalone) | **archived**; moved into platform/otdfctl (platform ADR `2026-03-24-otdfctl-migration.md`) | repo metadata |

Every component is still **0.x**, so semver gives no API-stability promise. Platform `service/go.mod` declares `go 1.26.11`.

## 2. Licence and patents

- Licence: **BSD-3-Clause-Clear** on platform, spec, java-sdk, web-sdk and otdfctl (GitHub licence API, plus the `LICENSE` text at the pin). The copyright holder is Virtru Corporation. The licence text says verbatim: *"NO EXPRESS OR IMPLIED LICENSES TO ANY PARTY'S PATENT RIGHTS ARE GRANTED BY THIS LICENSE."*
- Contributions come in under the **DCO** (`CONTRIBUTING.md`). There is no CLA and no contributor patent licence.
- Virtru's published patent list (https://virtru.com/intellectual-property, read 2026-11-29) includes US 8,589,673, 8,874,902, 9,578,021 ("Distributing Cryptographic Data to Authenticated Recipients"), 9,225,709 ("…Trusted Recipients"), 9,577,989, application 14/834,461 ("Enforcing, by a Kernel Driver, a Usage Restriction Associated with Encrypted Data") and others. A Justia assignee listing also shows key-service patents such as US 11,044,239 (unverified; seen only in a search result summary). The page makes **no** non-assertion or patent-licence statement for OpenTDF.
- **Assessment (not legal advice):** Apache-2.0 includes a patent grant. This licence explicitly withholds one. The holder of the copyright, of patents on recipient-key distribution, and of a commercial competitor (Virtru) is the same company. Using OpenTDF code therefore gives us no defence against a Virtru patent claim covering KAS-style key release, whether or not we use their code. A clean-room re-implementation would carry the same exposure. **This must go to counsel before G1** (SEC-Q1). Expiry dates have not been checked. The earliest family is about 2011–2012 priority, so expiry is roughly 2031+ (unverified).

## 3. Maintenance, cadence and security posture

- Activity: platform pushed 2026-11-25, 335 open issues and 53 stars. Releases are frequent: service minor releases about every 1–3 weeks (v0.18 on 2026-06-23 to v0.31 on 2026-11-13) and SDK v0.22→v0.36 between 2026-06-16 and 2026-10-30. Patch back-ports exist for `service/v0.25.x` (v0.25.5 on 2026-11-04), so some branch maintenance happens. No LTS policy has been found (unverified).
- Contributor concentration: of commit authors in the 3 months before 2026-11-29, the top non-bot authors are about 8 people, most with Virtru-affiliated handles. **Bus factor and vendor dependence are high.**
- Security advisories: the GitHub Advisory DB has **0** GHSA records for `github.com/opentdf/platform/service`, `/sdk` and `/lib/ocrypto` (Go ecosystem), and the repo's published security advisories endpoint returns 0. A disclosure policy exists (`SECURITY.md`: security@opentdf.io or a draft GHSA). There is no SLA. *Zero published advisories for a crypto/KAS service is not evidence of security.* It could mean fixes ship silently. Assume an independent review is needed (RELEASE-01).
- Supply chain: there is a `vulnerability-check` workflow badge. Signing and SBOM of release artifacts were **not checked** (SUPPLY-01 follow-up).

## 4. Architecture as implemented at the pin

### 4.1 Formats
- **TDF3 / "ZTDF"** (the zip container with `manifest.json` and `0.payload`) is the only format the KAS serves. NanoTDF was **removed from the platform** in PR #3013 ("fix!: remove nanotdf support", merged 2026-01-20) and from the spec (spec PR #63). A NanoTDF v1alpha spec re-documentation PR (#3909) is still open. **Decision input: `.blackbox` must use the TDF3/ZTDF zip profile.** In upstream wording, ZTDF means OpenTDF plus mandatory assertions defined in Five-Eyes contexts. That profile is maintained separately and is not in the spec repo (spec README).

### 4.2 Payload crypto and integrity
- AES-256-GCM per segment with a random 12-byte nonce (`lib/ocrypto/aes_gcm.go`). Default segment is 2 MiB and the maximum is 4 MiB (`sdk/tdf_config.go`). There is a per-DEK segment-count cap (`maxAESGCMSegmentsPerDEK`).
- Segment integrity is either `SegmentGMAC` (the GCM tag) or `SegmentHS256`. The root signature is `RootHS256`, an HMAC-SHA256 over concatenated segment hashes keyed by the payload key (spec `concepts/security.md`, `sdk/tdf_config.go`). **Truncation, reordering and bit flips are detected only after a full DEK is obtained.** The manifest itself (KAS URL, segment table) is unauthenticated until the DEK is available.
- Reader hardening options exist: `WithKasAllowlist` (rejects unlisted KAS URLs; `WithIgnoreAllowlist` must stay off), `WithMaxManifestSize` (**default 0 = unlimited**, so we must set it), `WithSchemaValidation`, and assertion verification keys. This lines up with CRYPTO-01 ("no network requests to arbitrary hosts").

### 4.3 Key wrapping (KAS key types)
`BasicManagerSupportedAlgorithms` at the pin: `rsa:2048`, `rsa:4096`, `ec:secp256r1/384r1/521r1`, hybrid `hpqt:xwing`, `hpqt:secp256r1-mlkem768`, `hpqt:secp384r1-mlkem1024`, and `mlkem:768/1024`.
- RSA wrap uses **RSA-OAEP with SHA-1** (`lib/ocrypto/asym_decryption.go`, `rsa.OAEPOptions{Hash: crypto.SHA1}`). This is cryptographically acceptable for OAEP but fails a "no SHA-1" rule, and it is **incompatible with OpenBao Transit RSA decrypt, which hard-codes OAEP-SHA-256** (`openbao/sdk/helper/keysutil/policy.go` @ `cd3e10aa`, line ~1214). See identity-and-keys-qualification.md.
- EC wrap uses ECDH, HKDF-SHA256 and AES-GCM, and is gated by `preview.ec_tdf_enabled` (default false). It is still "preview".
- ML-KEM direct wrap uses the decapsulated secret as the AES-GCM key with no KDF (platform ADR `2026-06-16-mlkem-direct-key-wrap.md`, made for Thales Luna HSM compatibility). **SEC-Q4.**

### 4.4 Policy binding
`policyBinding.hash = HMAC-SHA256(DEK-share, base64(policyJSON))`, one per KAO. The KAS unwraps the share, recomputes the HMAC and compares it in constant time (`service/kas/access/rewrap.go` `verifyPolicyBinding`). Consequences:
- A policy **cannot be swapped** without knowing the DEK share. Anyone who has ever held the DEK (any past authorized reader) can mint a new TDF/KAO with any policy for that same DEK, but only by re-wrapping to a KAS public key. The KAS then decides against the new policy. Mitigation: the KAS/PDP must also authorize on **server-side asset-version state**, not only on what the policy says.
- The policy embedded in the file is **fixed at creation**. "Dynamic policy" in OpenTDF means the KAS evaluates the embedded attribute FQNs **at each rewrap** against the *current* attribute definitions and subject mappings in the policy DB, which is a live call (§4.6). Changing *who* is entitled is dynamic. Changing *which attributes a file carries* needs a re-encrypt or re-wrap.

### 4.5 Key splitting / multi-KAS
Supported: each KAO carries `sid`, shares are XOR-combined, and each KAS checks its own binding (spec `concepts/security.md` §4; `sdk/key_splitter.go`). This is usable later for customer-held-key (split between our KAS and a customer KAS). It is not needed for MVP.

### 4.6 Rewrap decision path (what happens at open time)
From `service/kas/access/rewrap.go` and `accessPdp.go` at the pin:
1. The request carries a **Signed Request Token (SRT)**. If the access token is DPoP-bound, the SRT must be signed by the **DPoP key** (`verifySRTSignature`). **If no DPoP key is present, the SRT is parsed with `jwt.WithVerify(false)` and accepted** ("letting the request through makes sense"). DPoP enforcement is `server.auth.dpop.enforce`, **default false**, so we **must** enable it.
2. Access token validation covers a single issuer (`server.auth.issuer`) plus audience and JWKS (cache refresh default 15m), skew `1m`, and DPoP proof max age `auth.dpopskew` **default 1h**. DPoP `jti` replay is checked with an **in-memory, per-process cache** (`service/internal/auth/dpop_replay.go`), which is not shared across replicas.
3. Per KAO: unwrap DEK share → verify binding → **authorization by calling `AuthorizationService v2 GetDecision`** with `{entity token, action=read, resource = attribute-value FQNs from the policy}`, on every rewrap (no decision cache in KAS). The authorization service resolves the entity via ERS (`keycloak` mode with an optional `cache_expiration`, default off; or `claims` mode) and evaluates subject mappings. The optional `entitlement_policy_cache` is **default off**. If enabled, policy changes lag by up to `refresh_interval`.
4. On permit, the share is rewrapped to the **client-supplied ephemeral public key** (`clientPublicKey`) and returned. Obligations (for example watermark) can be returned as `X-Required-Obligations` (platform ADR `2025-10-17-sdk-obligations-from-rewrap.md`).
5. Every KAO produces an audit event (`REWRAP_AUDIT.md`) with failure reasons and a `suspected_tamper` flag.

**Critical upstream behaviours found (must be covered by OSS-02 tests):**
- **G-OTDF-1: a policy with no `dataAttributes` is permitted without calling the PDP** (`canAccess`: `else { res = append(res, PDPAccessResult{Access: true…}) }`). Any authenticated caller with a valid token can rewrap an attribute-less TDF. Our profile must forbid attribute-less TDFs at creation **and** we need a guard at the KAS (upstream issue/patch or our wrapper). SEC-Q3.
- **G-OTDF-2: `dissem` (recipient list) is ignored** in the v2 KAS ("dissems check is not enabled in v2 platform kas"). Per-user sharing cannot rely on the policy dissem field.
- **G-OTDF-3:** the KAS decision is made only from the token and the attribute FQNs. It does **not** see client IP, device state or lease, and it does not get the policy UUID as a resource. Anything else must be carried in the token or the attribute FQNs, or enforced in front of KAS.

### 4.7 Revocation in practice
- New rewraps re-evaluate live policy, so removing a subject mapping, deactivating an attribute value, or (in our design) revoking a lease in our PDP denies the *next* rewrap. The bounds are token lifetime, DPoP proof age, ERS cache (if on) and entitlement cache (if on).
- **There is no lease, no expiry on a rewrapped DEK, and no push to an open client.** Once the SDK holds the DEK, it can decrypt the whole file offline indefinitely. Upstream does not deliver "notify open viewer on revoke" (POLICY-04) or "bounded lease" at all.
- KAS key rotation: `kid` in each KAO, multiple keys in the keyring with `legacy` for kid-less TDFs, and `RotateKey`/`SetBaseKey` RPCs in `kasregistry` when `key_management: true`. Rotation does **not** re-wrap existing files. Old private keys must stay available until files are re-wrapped. Deleting a KAS private key is crypto-shredding for every TDF wrapped to it (ADR `2025-06-26-delete-keys.md`, title only read).

### 4.8 Key custody inside KAS
- With `key_management: false`, private keys are PEM files from `cryptoProvider`/`keyring`.
- With `key_management: true`, keys live in the policy DB wrapped by the **"basic" manager under a hex `root_key` from config** (AES-GCM). Other managers plug in through `server.WithTrustKeyManagerCtxFactories(...)` (`service/pkg/server/options.go`). The key-provider proto names `aws`, `gcp`, `azure`, but **no such provider exists in the OSS tree** (none found in the file list at the pin). An OpenBao/KMS/HSM key manager would be **our adapter** (Go, in-process, built against the `trust.KeyManager` interface).

### 4.9 Dependencies and footprint
- Platform: a single Go binary, modular by `mode` (`all`, `core`, `kas`; see `opentdf-kas-mode.yaml`). It **requires PostgreSQL** (policy DB, migrations on by default; compose uses `postgres:15-alpine`). It requires **an external OIDC issuer**. Keycloak (`ghcr.io/opentdf/keycloak-standard:26.4.0`) is only the quickstart IdP. README: *"should be replaced with a production-grade OIDC provider"*. ERS `claims` mode removes any Keycloak admin-API dependency.
- `mode: kas` runs KAS only and calls a remote **core** endpoint (`sdk_config.core.endpoint`) for authorization. That gives us an integration seam (§6).

### 4.10 Multi-tenancy
- Policy **namespaces** exist (`policy/namespaces`). `namespaced_policy` (default **false**) makes subject mappings and actions namespace-scoped (ADR `2026-03-30-namespaced-subject-mappings-decisioning.md`). Namespaces are **not tenant isolation**: there is one DB, **one OIDC issuer per deployment**, one Casbin role model for admin endpoints, and no per-namespace admin delegation was found.
- Conclusion: for SaaS, use one platform deployment with a namespace and KAS key per tenant **only if** our control plane is the sole admin of the policy service and the PDP is ours. Otherwise run one deployment per tenant (on-prem is naturally one).

### 4.11 SDKs
- Go SDK: the most complete. **DPoP key must be an exportable JWK/PEM** (`WithDPoPJWK`, `WithDPoPKeyPEM`, `sdk/dpop_key.go`). There is **no `crypto.Signer` hook, so a TPM-resident DPoP key cannot be used as-is.**
- Java and JS SDKs exist and are active. **There is no official Rust SDK.** Community crates (`arkavo-org/opentdf-rs`, Apache-2.0, 11 stars) are unqualified and not considered.

## 5. Fit-gap against BLACKBOX requirements

| Requirement (plan ID) | OpenTDF gives | Gap → what we build |
|---|---|---|
| Arbitrary bytes, streaming, unique key per version (CRYPTO-02, E01) | TDF3 segmented AES-256-GCM, random DEK per encrypt | Profile + atomic output + size limits (ours) |
| Tamper detection (E07, CRYPTO-01) | Binding HMAC, segment and root integrity, KAS allowlist, max-manifest option | Profile validator: manifest bounds, required attributes, allowed KAS set, mandatory `WithMaxManifestSize` |
| Server-side current policy (POLICY-02) | Live `GetDecision` per rewrap | **Our PDP** implements `authorization.v2` GetDecision (seam §6) |
| Device-bound authorization (DEVICE-01, E02, E04) | DPoP-bound tokens + SRT signature (if enforced) | Lease token bound (cnf.jkt) to a key the device holds; device attestation/TPM proof at **our** lease endpoint; PDP checks jkt ∈ approved devices |
| Network constraints (DEVICE-03, E03) | `http.trustedProxies` only | Enforced at our gateway, recorded in the lease; KAS reachable only via the same gateway |
| Bounded leases (POLICY-04) | none | Lease = short-lived token minted by control plane; PDP denies after expiry or revocation; client discards DEK at lease end (client trust) |
| Notify open viewer on revoke (E05) | none | Control-plane push channel + heartbeat renew; viewer fails closed on missed renew |
| Direct KAS call cannot bypass control plane (POLICY-03) | Single-issuer config | KAS trusts only the **lease-token issuer** (control plane), DPoP enforced, KAS not publicly routable |
| KAS outage → no decrypt (E06) | Yes, no offline mode | none (no offline DEK cache in v1) |
| Revocation survives restore (E13) | Policy DB state | Lease/grant revocation lives in our DB plus restore runbook (OPS-02) |
| Tenant-scoped KEK (CRYPTO-03) | Pluggable `trust.KeyManager` | **Our OpenBao/KMS key manager** |
| Attribute-less policy permit (G-OTDF-1) | upstream permits | Profile forbids it, plus KAS-side guard; raise upstream |
| Per-recipient dissem (G-OTDF-2) | ignored | Recipients expressed as grants in our PDP, not in the file |

## 6. Proposed integration seam (hypothesis, to prove in OSS-02)
Run upstream KAS **unmodified** in `mode: kas` with `sdk_config.core.endpoint` → **our control-plane PDP implementing the `authorization.v2.AuthorizationService/GetDecision` and `GetDecisionMultiResource` ConnectRPC methods.** The PDP receives the raw entity JWT (`EntityIdentifier_Token`) plus attribute FQNs such as `https://<kas-authority>/attr/bbx-asset-version/value/<uuid>`. It re-validates the JWT and decides from authoritative DB state (grant, lease, device, tenant). To verify:
1. Does the KAS in `kas` mode need any other core RPC with `key_management: false` (well-known, kasregistry)?
2. Is the token passed through unchanged, including `cnf`?
3. How do timeouts and error codes map (`classifyAccessError` treats Unavailable as an error, not a permit, so it is fail-closed)?
4. Are attribute FQNs with UUID values accepted by SDK `WithDataAttributes` without being pre-registered in the policy DB? (unverified; SDK autoconfigure may look them up)

If the seam fails: fall back to a thin KAS-front proxy that does our checks and forwards to KAS. That adds one more hop and duplicates token validation.

## 7. Alternatives (no custom crypto primitives allowed)

| Option | Licence | Why it wins / loses |
|---|---|---|
| **OpenTDF (TDF3) + our PDP** | BSD-3-Clear | Wins: open format, KAS rewrap model matches "revoked user cannot obtain new decryption authorization", streaming, split keys, PQ options, audit events. Loses: no patent grant, vendor bus factor, 0.x APIs, gaps G-OTDF-1..3, no Rust SDK |
| Tink (`tink-crypto/tink-go` v2.9.0, 2026-10-16) streaming AEAD + KMS envelope, own manifest | Apache-2.0 (patent grant) | Wins: strong, misuse-resistant primitives, patent grant, KMS integrations. Loses: **we would design the container, binding and key-release protocol ourselves**. That is custom protocol design, needs SEC review, and gives no interoperability. Original `google/tink` monorepo archived; Rust not officially supported (unverified) |
| AWS Encryption SDK (`aws/aws-encryption-sdk`, Dafny-generated multi-language) | Apache-2.0 | Wins: specified message format with key commitment, keyrings, framed streaming. Loses: no KAS/ABAC/rewrap; tied to KMS keyrings; release is client-side unwrap with KMS creds, which is the wrong trust model for an untrusted endpoint |
| age / minisign-style envelope | BSD-3 / ISC | Recipient-key file encryption; **no online authorization**, so revocation is impossible. Rejected for the container. Fine for updater signing (Tauri uses minisign) |
| Cossack Themis | Apache-2.0, last push 2026-04-24 | Messaging/storage crypto library; no policy server; low activity. Rejected |
| Virtru commercial (Virtru Data Security Platform) | proprietary | Same model with support, and it **solves the patent question by licence**; vendor lock-in, cost, SaaS dependency for on-prem/air-gap (E20) unverified |
| Microsoft Purview Information Protection | proprietary | Mature Windows/Office RMS. Requires an M365/Entra tenant, closed format, and conflicts with on-prem isolated profile and arbitrary bytes. Rejected for core; possible connector |
| Seald SDK | proprietary SaaS | E2EE SDK with revocation through its server; closed, SaaS-only (unverified for on-prem). Rejected |

**Recommendation:** **Conditional GO** for OpenTDF TDF3 as the container format and KAS, **conditional on**:
(a) counsel clearing the patent position (SEC-Q1);
(b) OSS-02 proving the PDP seam, DPoP enforcement and G-OTDF-1 mitigation with the real binary;
(c) pinning `service/v0.31.x` / `sdk/v0.36.x` and tracking upstream weekly.

Fallback if (a) or (b) fails: Tink streaming AEAD + KMS with our own KAS. That needs a separate SEC design review and is **not** pre-approved.

## 8. OSS-02 test list (to execute, nothing run yet)
1. Encrypt/decrypt round-trip (empty, 1 B, Unicode name, 0-byte segments, >4 GiB) using Go SDK v0.36.0 against KAS v0.31.0. Test cross-SDK too (Java/JS decrypt of Go output).
2. Remove the subject's entitlement after distribution → next rewrap is denied. Measure latency with each cache on and off.
3. Expired token, expired DPoP proof (`dpopskew`), replayed DPoP `jti` on the same and on a different replica.
4. `dpop.enforce=false` vs `true`: an unsigned SRT is accepted vs rejected.
5. Attribute-less TDF → expect permit upstream (G-OTDF-1). Confirm the guard works.
6. Modified manifest, policy, segment, truncated zip, oversized manifest, foreign KAS URL not in allowlist → fail before any network call.
7. KAS down / PDP down → no key (fail closed).
8. KAS key rotation: old files still open, new files use the new kid; deleting the old key makes old files unreadable.
9. Lease revoke while viewer open → measure exposure window (E05).
