# HA and KMS/HSM custody for the gateway signing key and the KAS keys

- **Status:** **DESIGNED only.** Nothing in this document is implemented or tested. It needs human SEC approval (OPEN-003, OPEN-009, SEC-Q3 key custody).
- **Builds on:**
  - ADR-0005 (key custody, proposed)
  - ADR-0006 rev 2 (gateway as KAS's only issuer)
  - `kas-gateway-privilege-separation.md`
  - `kas-key-wrapping-evaluation.md`
- **Date:** 2026-11-29. Author: Claude agent (workstream B).

## 1. Today (dev slice), for contrast
- **Gateway:**
  - The ES256 signing key and the DPoP key are generated in memory at start.
  - A restart rotates both. The platform must then restart to refetch the JWKS, since KAS caches it for up to 15 min.
  - It runs as a single replica.
- **KAS:**
  - `r1` is an RSA-2048 PEM baked into a local image.
  - It is loaded by the upstream "standard" crypto provider, with the private key in process memory.
  - It runs as a single replica.
- **DPoP `jti` replay caches** are per process, in both the gateway and KAS.

## 2. Requirements
1. **No exportable copy of a KAS private key exists outside an HSM/KMS boundary.**
   - Not in images, config, logs or backups.
   - The exception is an explicit, dual-approved escrow for disaster recovery (ADR-0005), if SEC wants one.
2. **The gateway token-signing key is non-exportable.** It signs inside the KMS/HSM.
3. **Gateway and KAS each run with ≥ 2 replicas** across failure domains. A single replica loss causes no key-release outage and no security downgrade.
4. **Fail closed.** If the KMS/HSM, the control plane or the ledger is unavailable, there is no key release. There is no "cached allow" fallback.
5. **Rotation without downtime:**
   - publish the new public key before first use;
   - keep the old key for verification or unwrap until the overlap window ends.
6. **Replay protection holds across replicas.**

## 3. Design
### 3.1 Gateway signing key (KAS trusts it)
- **Key and identity:**
  - One logical signing key per environment: ECDSA P-256 in the KMS/HSM, `sign` only.
  - Usable only by the gateway workload identity, via SPIFFE/IRSA/workload identity federation, not static credentials.
- **Minting:** every replica mints KAS tokens by calling KMS `Sign(SHA-256 digest)`.
  - Expected latency is about 5–20 ms per call, one call per rewrap.
  - Signing caches are not allowed: each token is unique (jti, exp).
- **JWKS:**
  - Served by every replica from a **static, versioned** published document containing the current and next public keys.
  - The document is generated from the KMS public keys by the deploy pipeline, not per process, so restarts do not change the JWKS.
- **Rotation:**
  1. Create the new key version.
  2. Publish it in the JWKS (current + next).
  3. Wait at least KAS's JWKS refresh interval plus the maximum token TTL (15 min + 60 s).
  4. Switch signing.
  5. Keep the old public key for one more TTL.
  6. Remove it.
- **DPoP key for the gateway → KAS hop:** also KMS-resident (P-256, `sign`). Alternatively a per-replica key that lives only in memory, since its public half is bound per token through `cnf.jkt` and needs no publishing.
  - Per-replica memory keys are acceptable *only* because each minted token binds its own jkt.
  - The signing key is the trust anchor; the DPoP key is not.

### 3.2 KAS keys
- **Keyring:** one keyring per tenant (or per tenant tier), with kids `t-<tenant>-<n>`.
  - A per-tenant key bounds the blast radius of a key compromise to that tenant.
- **Custody, two options for SEC:**
  - **(A) KMS/HSM-resident private key; KAS calls `Decrypt`/`ECDH` per rewrap.** This needs a `trust.KeyManager` adapter (ADR-0005) that maps KAS unwrap to the KMS operation.
    - Constraint: RSA unwrap must be **OAEP-SHA1**. Many KMSs (OpenBao Transit, some cloud KMS) offer only OAEP-SHA256. See `kas-key-wrapping-evaluation.md`.
    - With the EC target, the KMS must support ECDH (PKCS#11 `CKM_ECDH1_DERIVE`). Cloud KMS support varies.
  - **(B) Envelope:** the KAS private key is stored wrapped by a tenant KEK in the KMS (ADR-0005) and unwrapped into KAS memory at start.
    - Simpler, and it works with any KMS.
    - **Residual:** a KAS memory compromise yields the private key, which means offline unwrap of all of that tenant's data.
  - **Recommendation:** (A) for the regulated tiers, (B) only for the pilot. The difference must be stated in customer-facing assurance tiers.
- **HA:** N KAS replicas share the *same* key, through the KMS (A) or the KEK unwrap (B). They are stateless apart from:
  - the OpenTDF policy DB (HA Postgres);
  - the DPoP replay cache (§3.3).
- **Rotation:**
  1. Add the new kid. Writers use the new kid from rollout.
  2. Keep the old kid for unwrap of existing TDFs **indefinitely**, or until re-encryption.
  3. Destroying an old kid is **crypto-shredding**: everything still wrapped to it becomes unreadable. This is CRYPTO-04 and needs dual approval.

### 3.3 Replay caches and state across replicas
- DPoP `jti` replay protection needs a **shared** store: Redis or Postgres with a TTL equal to the proof max age (60 s).
  - The gateway also uses it for the client-proof jti.
  - KAS uses upstream's cache, which is per process. Mitigation: the gateway's KAS token TTL (60 s) and its proof binding make each KAS-side proof single-use per gateway replica.
  - **Residual:** a captured gateway→KAS proof could be replayed to *another* KAS replica within 60 s. TLS on that hop and short TTLs bound this. A shared cache would close it.
- **Control-plane decision:** no caching. Every rewrap asks `bb.access_allowed`. HA comes from Postgres HA plus several `bbkasdecide` replicas, and each replica holds no state.
  - The reconciler is a singleton, guarded by its row lock on `bb.authz_state`. A standby takes over within `max_staleness`; until then decisions fail closed.

### 3.4 Failure behaviour
| Failure | Behaviour |
|---|---|
| KMS sign unavailable (gateway) | no KAS token → deny, `DEPENDENCY_UNAVAILABLE` |
| KMS decrypt/ECDH unavailable (KAS, option A) | KAS rewrap error → deny |
| Control plane / DB down | gateway denies (implemented, step U shape) |
| Ledger unreachable longer than `max_staleness` | `bb.access_allowed` BB503 → deny (implemented, step U) |
| One gateway/KAS replica down | others serve; no state lost except in-flight requests |
| JWKS stale in KAS after rotation | tokens from the new key are refused until refresh → availability impact only; mitigated by publish-before-use |

## 4. Residual risks (explicit)
1. **Revocation cannot recall.**
   - Revocation prevents **future** key release. It **cannot recall** a DEK, a DEK share or plaintext already delivered to a client, or copies of them.
   - Nothing in this design changes that: not HSMs, HA or leases.
2. **A lease does not revoke a copied key.**
   - A lease (POLICY-04) bounds how long a compliant client keeps a key.
   - A client that copied the DEK keeps decrypt capability for that container permanently.
   - Only re-encryption under a new DEK protects future versions.
3. **An HSM does not stop an online attacker.**
   - It stops key *exfiltration*, not online *misuse*.
   - A compromised gateway or KAS can still sign or unwrap through the HSM while it is compromised.
   - Detection relies on cross-checking audit streams (gateway `key.release` vs KMS usage logs vs KAS logs). Rate limits only bound the damage.
4. **The gateway remains a single logical trust anchor for KAS** (F-B-1). HA multiplies replicas, not trust domains.
   - Removing that anchor needs the PDP seam (KAS asks the control plane directly) or a two-party release, where two independent services each hold a KAO share. Both are out of scope here.
5. **Option B (envelope) leaves the KAS private key in memory.** A memory disclosure is equivalent to key exfiltration for that tenant.
6. **KMS operator / cloud provider trust:**
   - Whoever administers the KMS can use the keys.
   - BYOK/HYOK tiers move, but do not remove, that trust.
7. **Upstream constraint:** OAEP-SHA1 (RSA) is incompatible with OAEP-SHA256-only KMSs (OPEN-009). Choosing EC changes the KMS requirement to ECDH.
8. **Clock dependence:** token TTLs, DPoP `iat` and `max_staleness` assume sane clocks. A clock set back on the DB host is treated as not ready (DATA-04 `authz_ready`), but gateway and KAS clocks are not cross-checked.

## 5. Decisions needed (human)
- SEC: custody option (A) or (B) per tier; KMS product (OpenBao 2.7 PKCS#11, cloud KMS, HSM vendor); rotation periods; escrow yes/no.
- SEC: whether F-B-1 (gateway as sole issuer) is acceptable for the pilot, or whether the PDP seam is required first.
- OPS: replay-cache store, failure-domain layout.
