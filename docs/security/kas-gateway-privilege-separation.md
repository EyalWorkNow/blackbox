# KAS / gateway / control-plane privilege separation (Enterprise slice)

- **Status:** DESIGNED and IMPLEMENTED in the dev slice.
  - INTEGRATION_TESTED by `make ent-demo`: steps T, I, U, 9 and 10.
  - Not AI_REVIEWED or HUMAN_REVIEWED. Not production-ready.
- **Related documents:** ADR-0006 (rev 2), **ADR-0011** (key release needs an end-user-bound capability; amends this table), `kas-key-wrapping-evaluation.md`, `opentdf-sha1.md`, `kas-ha-kms-design.md`.
- **Rev 3 (ADR-0011, proposed):** KAS's only trusted issuer is now the control-plane capability authority, not the gateway. Rows below are updated; the pre-ADR-0011 gateway row is kept struck through for history.

## 1. Who holds what (as implemented)
| Component | Secrets / keys it holds | What it can decide | What it never holds |
|---|---|---|---|
| **Gateway** (`bbkasgw`) | TLS server key; **mTLS client key `bb-ent-gateway`** (control plane). **No token-signing key, no DPoP key** (ADR-0011) | pre-checks only: user IdP token + DPoP on capability requests; capability + DPoP + SRT + profile/policy shape + policy asset == capability asset + execution-time re-check on rewrap; relays end-user proofs; audit | DB credentials, grant state, KAS private key, capability key, users' DPoP keys, DEK, user passwords |
| ~~Gateway (rev 2)~~ | ~~ES256 KAS-token signing key; ES256 DPoP key~~ | ~~minted KAS tokens, re-signed SRT~~ | removed by ADR-0011 |
| **Control plane** (`bbkasdecide serve`) | `bb_app` DB password (RLS-bound, `db.GrantApp` privileges only), ledger **writer** password, tenant **scope key**, TLS server key, **ES256 capability signing key** (memory only, per start; KAS trusts its JWKS as the only issuer) | **verifies the end user's own IdP token + DPoP proof** (tenant+asset bound) and mints DPoP-bound capabilities (`cnf.jkt` = user key, 60 s); `bb.access_allowed` (membership in the policy's tenant, active asset, active unexpired unrevoked grant with the action, tenant active, **reconciled within `max_staleness`** else BB503) and `RevokeGrant` via the ledger | KAS keys, token-signing keys, ledger MAC key, owner role |
| **Reconciler** (`bbkasdecide reconcile`) | schema **owner** DB password, ledger MAC **key** (verify), scope key | marks authz state ready only after verifying and replaying the ledger | KAS / gateway keys; it serves no network endpoint |
| **KAS** (OpenTDF platform, unmodified) | **KAS RSA private key `r1`** (dev: PEM baked into a local image); TLS server key; OpenTDF DB password (dev: the Postgres superuser, see §4) | verifies the control-plane capability (iss, aud, exp, DPoP `cnf` = the user's key, `jti` replay cache), the user-signed SRT, **policy binding** (HMAC-SHA256 with the DEK share), and ABAC on `bb_tenant`, `bb_asset`, `bb_clearance` (= the asset's registered classification) | user IdP trust, BLACKBOX grants or revocation |
| **Keycloak** | realm signing keys, user credentials | user authentication (PKCE, DPoP-bound tokens) | anything about keys or grants |
| **Admin** (`bbent-admin`) | mTLS client key `bb-ent-admin`; IdP client secret (OpenTDF policy admin through the gateway) | revoke a grant (ledgered); manage OpenTDF attributes and mappings | cannot create grants through any endpoint; cannot obtain keys |

**Network:**
- Clients reach only the gateway and Keycloak.
- KAS shares the gateway's network namespace. Port 18101 is a deliberate bypass probe and must not exist in the product.
- The control plane accepts only two client certificates. Each is pinned to one route: CN equals the DNS SAN, and the issuer is the dev CA.

## 2. What a compromise of each gives an attacker
Rows are ordered by severity.

| Compromised | Attacker gains | Not gained | Detectable by | Mitigation (design) |
|---|---|---|---|---|
| **KAS private key** (exfiltrated) | **Offline unwrap of every DEK wrapped to that key**: every copy of every container, past and future, until the key is rotated, with no network access needed. Revocation, gateway and control plane are irrelevant. | nothing else is needed | nothing at the time of use (offline) | non-exportable key in an HSM/KMS (`kas-ha-kms-design.md`), so a compromise becomes an *online* oracle only while the attacker has access; per-tenant keys to bound blast radius; rotation + re-wrap; split KAOs over two KASes (key splitting) for the highest tiers |
| **KAS process** (online, key not exportable) | rewrap any KAO it sees for anyone while the compromise lasts | the key bytes (with an HSM) | HSM/KMS audit volume vs gateway audit (cross-check) | HSM rate limits; KAS-side audit shipped off-host |
| **Gateway process or host (rev 3, ADR-0011)** | denial of service; re-checks of capabilities it relayed (no questions about chosen subjects since rev 2); request metadata; forwarding or withholding a user's genuine in-flight request (no replay; result usable only with the user's key); skipping its execution-time re-check (a capability issued before a revocation stays usable *by its user* ≤ 60 s) | **any key**: it cannot mint capabilities, forge users, reuse/replay proofs, retarget a proof to another asset, use a relayed capability (no user DPoP key) or redirect a wrapped key (SRT is user-signed). Demo step G | control-plane `capability issued` log vs gateway audit; KAS audit | ADR-0011 residuals R1-R6 |
| ~~Gateway process or its signing key (rev 2)~~ | it could mint KAS tokens for **any** subject, tenant or asset, and it re-signs the SRT, so it can replace the client's ephemeral public key with its own. The gateway is therefore a **full key-release oracle for every container whose KAO and policy it is shown**. It bypasses the control-plane decision and revocation. KAS still enforces the policy binding and the tenant/asset/classification ABAC, but on claims the gateway chooses. | containers it has never seen (it needs the KAO and policy, which are in every container); offline decryption (it needs KAS online); creating or revoking grants; the ledger | KAS audit (gateway-issued tokens without a matching gateway `key.release` allow event); control-plane decision log vs KAS releases | signing key in an HSM/KMS (stops *exfiltration*, not online abuse); a KAS-side independent decision check, i.e. the `authorization.v2` PDP seam of ADR-0006 alternatives, so KAS asks the control plane itself; short token TTL (60 s); reviewed minimal code (SEC-Q11) |
| **Gateway mTLS client key** (`bb-ent-gateway`) | relay end-user proofs it holds; re-check capabilities it relayed. **No** questions about chosen subjects: `/v1/kas/decision` is removed (demo T5, G7) | any key, any token KAS accepts, revocation, `bb.subjects` growth | control-plane capability/recheck log | ADR-0011 rev 2 |
| **Control-plane process / `bb_app` credentials** | answers `allow` (process), or **inserts grants** (`bb_app` has INSERT on `bb.grants`; *creation* is not ledgered, only revocation and expiry are) → future key releases | revoked grants cannot be un-revoked (DB trigger plus ledger); no keys | ledger vs grant table diff; outbox audit | ledger grant creation too (core DB change, **not made**, see report); separate decision role with SELECT only |
| **Reconciler / owner credentials** | everything the schema owner can do, incl. marking state reconciled with a wrong ledger id configured out of band | the ledger MAC key does not let it forge entries the *ledger DB* would hold | DATA-04 fingerprint and ledger checks | owner credential only in a batch job; human-reviewed (OPEN-003) |
| **Admin mTLS key** (`bb-ent-admin`) | **revoke** grants (denial of service) | grants, keys | revoke volume in the ledger | step-up auth, IAM-backed admin identity (product) |
| **Keycloak** | tokens for any user → passes gateway authentication **as that user** → gets keys that user's grants allow | anything that user is not granted; KAS directly (KAS does not trust Keycloak, step 10) | IdP audit | IdP hardening, device binding (DEVICE-01) |
| **Network position** (between any two components) | nothing readable: every hop is TLS with a pinned private CA; a certificate from another CA or for another name fails (demo T3/T4); plain HTTP and plain PostgreSQL are refused (T1/T2) | — | — | in product: private CA in KMS, short-lived certs, mTLS on *every* hop including gateway → KAS (not yet: gateway → KAS is server-auth TLS only, inside a shared netns) |

## 3. Revocation: what it does and does not do
- Revocation (`db.Lifecycle.RevokeGrant`) is **ledgered**. Every gateway request after it is denied.
  - Demo steps 7 and 9: the first revoke returns `change`, the second `noop`, and the next key request gets 403.
  - Denial is immediate, with no cache in the gateway. The decision is read on every rewrap.
- It **prevents future key releases only**. It **cannot recall** anything already delivered:
  - a DEK or DEK share already returned to a client;
  - plaintext a client already decrypted;
  - copies made of either.
- A **lease** (POLICY-04, not built) only bounds how long an *honest* client keeps a key in memory. A lease does **not** revoke a copied key: a client that copied the DEK can decrypt that container forever.
  - Protection against that needs re-encryption under a new DEK, and only for future readers of the *new* container.
- When the control-plane DB is **not reconciled** with the revocation ledger (reconciler down for more than `max_staleness`, a restored DB, or a wrong ledger), `bb.access_allowed` raises BB503. The gateway then **denies** with `DEPENDENCY_UNAVAILABLE` (demo step U). This is fail-closed.
  - Residual: for up to `max_staleness` (10 s in the slice, 60 s default) after the ledger becomes unreachable, decisions use the last reconciled state.
  - Revocations are applied in the main DB in the same transaction as the ledger append, so a live revoke is never delayed by that window.
  - The window matters only for *restore* scenarios (DATA-04 §9, independent trust anchor still open).

## 4. Known gaps (open findings)
- **F-B-1 (High, design): mitigated in the dev slice by ADR-0011 (proposed, ADVERSARIAL_TESTED, not SEC-approved).** A compromised gateway no longer obtains keys (demo G0-G8, mutation M6). The control plane is now the key-release trust anchor together with KAS; residuals R1-R6 in ADR-0011.
- **F-B-2 (Medium):** gateway → KAS uses server-auth TLS without mTLS. KAS cannot authenticate the gateway at the transport layer, only through the token. Today both run in one network namespace.
- **F-B-3 (Medium):** grant *creation* is not ledgered, so `bb_app` can create grants that a DB restore would silently drop or keep. This needs a core DB change, which was **not made** here.
- **F-B-4 (Medium): mitigated (ADR-0011 rev 2).** The capability endpoint re-verifies the user token and proof itself and uses its own configured issuer. The gateway-asserted `/v1/kas/decision` is removed; the re-check (`/v1/kas/recheck`) takes subject/tenant/asset only from a capability the control plane signed (demo T5, G7). Residual: re-checks of capabilities the gateway relayed (ADR-0011 R2).
- **F-B-7 (Medium, new):** a user's own valid capability works directly at KAS (demo 10d); the gateway is a pre-filter. KAS still enforces the capability, the DPoP binding, the policy binding and ABAC; the gateway's profile pre-checks and gateway audit are skipped on that path (the control plane logs the issuance).
- **F-B-8 (Low):** DPoP replay caches (gateway, control plane) are in-memory per process; multi-instance deployments need a shared store. Rev 2: keyed by (jkt, jti), bucketed expiry, bounded (fail closed when full), per-key rate limit.
- **F-B-9 (Low, residual):** on the direct-KAS path, a container whose policy lacks an asset attribute gets no per-asset check (ADR-0011 R6). Not configurable upstream; the gateway profile check refuses such policies.
- **F-B-10 (Low, fixed rev 2):** capabilities no longer carry `opentdf-standard` (which allowed `policy.*` reads) or `preferred_username` (casbin subject collision); the gateway forwards `/policy.*` only with a control-plane admin token; `bb_clearance` is the asset's registered classification instead of a constant `restricted`.
- **F-B-5 (Low, dev only):** the OpenTDF platform connects to its DB as the Postgres superuser, and the dev CA key and leaf keys sit unencrypted in `.state/`. These are dev conveniences, not product.
- **F-B-6 (Low): fixed (ADR-0011 rev 2).** Before, the decision endpoint called `bb.resolve_subject` (SECURITY DEFINER `INSERT … ON CONFLICT`) on a gateway-asserted (issuer, subject), so a compromised gateway could grow `bb.subjects` without bound (the earlier text here wrongly said it ran only after IdP verification). `bbkasdecide` now uses the read-only `bb.lookup_subject` (migration 0008) everywhere; unknown subjects resolve to NULL and are denied. Test: `TestTenantIsolation/lookup_subject_is_read-only`.
