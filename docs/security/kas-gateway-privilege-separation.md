# KAS / gateway / control-plane privilege separation (Enterprise slice)

- **Status:** DESIGNED and IMPLEMENTED in the dev slice.
  - INTEGRATION_TESTED by `make ent-demo`: steps T, I, U, 9 and 10.
  - Not AI_REVIEWED or HUMAN_REVIEWED. Not production-ready.
- **Related documents:** ADR-0006 (rev 2), `kas-key-wrapping-evaluation.md`, `kas-ha-kms-design.md`.

## 1. Who holds what (as implemented)
| Component | Secrets / keys it holds | What it can decide | What it never holds |
|---|---|---|---|
| **Gateway** (`bbkasgw`) | ES256 **KAS-token signing key** (memory only, regenerated per start; KAS trusts its JWKS as the only issuer); ES256 **DPoP key** (memory); TLS server key; **mTLS client key `bb-ent-gateway`** (control plane) | authentication of the user (IdP token + DPoP + SRT), profile/policy shape, one tenant + one asset per request | DB credentials, grant state, KAS private key, DEK (response is wrapped to the client's ephemeral key), user passwords |
| **Control plane** (`bbkasdecide serve`) | `bb_app` DB password (RLS-bound, `db.GrantApp` privileges only), ledger **writer** password, tenant **scope key**, TLS server key | `bb.access_allowed` (membership in the policy's tenant, active asset, active unexpired unrevoked grant with the action, tenant active, **reconciled within `max_staleness`** else BB503) and `RevokeGrant` via the ledger | KAS keys, token-signing keys, ledger MAC key, owner role |
| **Reconciler** (`bbkasdecide reconcile`) | schema **owner** DB password, ledger MAC **key** (verify), scope key | marks authz state ready only after verifying and replaying the ledger | KAS / gateway keys; it serves no network endpoint |
| **KAS** (OpenTDF platform, unmodified) | **KAS RSA private key `r1`** (dev: PEM baked into a local image); TLS server key; OpenTDF DB password (dev: the Postgres superuser, see §4) | verifies the gateway token (iss, aud, exp, DPoP `cnf`), SRT, **policy binding** (HMAC-SHA256 with the DEK share), and ABAC on `bb_tenant`, `bb_asset`, `bb_clearance` | user IdP trust, BLACKBOX grants or revocation |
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
| **Gateway process or its signing key** | it can mint KAS tokens for **any** subject, tenant or asset, and it re-signs the SRT, so it can replace the client's ephemeral public key with its own. The gateway is therefore a **full key-release oracle for every container whose KAO and policy it is shown**. It bypasses the control-plane decision and revocation. KAS still enforces the policy binding and the tenant/asset/classification ABAC, but on claims the gateway chooses. | containers it has never seen (it needs the KAO and policy, which are in every container); offline decryption (it needs KAS online); creating or revoking grants; the ledger | KAS audit (gateway-issued tokens without a matching gateway `key.release` allow event); control-plane decision log vs KAS releases | signing key in an HSM/KMS (stops *exfiltration*, not online abuse); a KAS-side independent decision check, i.e. the `authorization.v2` PDP seam of ADR-0006 alternatives, so KAS asks the control plane itself; short token TTL (60 s); reviewed minimal code (SEC-Q11) |
| **Gateway mTLS client key** (`bb-ent-gateway`) | can ask the control plane allow/deny questions: a **membership/grant oracle** for chosen (issuer, subject, tenant, asset); demo T5 shows a 200 answer | any key, any token KAS accepts, revocation | control-plane decision log (decisions without a gateway rewrap) | bind decisions to the verified user token (send it, control plane re-verifies); per-caller rate limit |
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
- **F-B-1 (High, design):** the gateway is a single crypto-relevant trust anchor: a compromised gateway releases any key. Mitigation path: the PDP seam (KAS asks the control plane) or a second, independent check in KAS. Needs SEC review (SEC-Q11).
- **F-B-2 (Medium):** gateway → KAS uses server-auth TLS without mTLS. KAS cannot authenticate the gateway at the transport layer, only through the token. Today both run in one network namespace.
- **F-B-3 (Medium):** grant *creation* is not ledgered, so `bb_app` can create grants that a DB restore would silently drop or keep. This needs a core DB change, which was **not made** here.
- **F-B-4 (Medium):** the control-plane decision accepts the gateway's word for (issuer, subject). It does not re-verify the user token. A stolen gateway client cert is therefore a decision oracle.
- **F-B-5 (Low, dev only):** the OpenTDF platform connects to its DB as the Postgres superuser, and the dev CA key and leaf keys sit unencrypted in `.state/`. These are dev conveniences, not product.
- **F-B-6 (Low):** `bb.resolve_subject` inserts a `bb.subjects` row for any unknown (issuer, subject) the gateway asks about. Only the gateway can call it, and it does so after IdP signature verification, so the row count is bounded by real IdP users.
