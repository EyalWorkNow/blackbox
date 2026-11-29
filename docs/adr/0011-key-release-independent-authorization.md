# ADR-0011: Key release needs an end-user-bound capability verified outside the gateway

- Status: **proposed: requires human SEC approval** (F-B-1, SEC-Q11). Must not be marked accepted by an agent.
- Date: 2026-11-29; rev 2 2026-11-30 (independent review of PR #24: decision endpoint, claims, replay cache, policy API); rev 3 2026-11-30 (re-review: replay-cache availability, allow-list parsing)
- Deciders: SEC (approver), ARCH, BE. Drafted by a Claude agent (workstream B, track TDF-GW).
- Tasks: F-B-1 (High), F-B-4 (Medium); amends ADR-0006 rev 2 (§Decision 2, 3, 5).
- Evidence: `docs/work/evidence/TDF-GW.md`; code: `services/control/internal/kascap`, `services/control/cmd/bbkasdecide`, `services/bbhelper/internal/gateway`, `services/bbhelper/enttest/capability_test.go`.

## Context
- ADR-0006 rev 2 made the gateway KAS's only trusted token issuer. The gateway minted the KAS token
  (`cnf.jkt` = the gateway's own DPoP key) and re-signed the client's Signed Request Token (SRT).
- **F-B-1:** a compromised gateway (process, signing key, or host) could therefore mint a KAS token for
  any subject, tenant and asset and substitute its own ephemeral key in the SRT: a key-release oracle
  for every container it is shown, bypassing the control-plane decision and revocation.
- **F-B-4:** the control-plane decision took the gateway's word for `(issuer, subject)`.
- Constraints: upstream OpenTDF platform v0.31.0 / SDK v0.36.0 stay unmodified; standard mechanisms only;
  no change to OpenTDF crypto. Upstream KAS trusts exactly one OIDC issuer (`server.auth.issuer`) and
  verifies, per rewrap: token signature/iss/aud/exp, DPoP proof (RFC 9449: `htm`, `htu` against the
  request `Host`, `ath`, `jti` replay cache) with the key in `cnf.jkt`, the SRT signature with that same
  DPoP key, the policy binding, and ABAC on the token's claims
  (`service@v0.31.0/internal/auth/authn.go` 1366-1480, `kas/access/rewrap.go`).

### Research (sources)
- **RFC 9449 (DPoP)**: proof binds method, target URI (`htu`, without query/fragment), access token hash
  (`ath`), freshness (`iat`) and a unique `jti`; servers SHOULD keep a `jti` cache (§11.1). A
  DPoP-bound token (`cnf.jkt`, §6) is useless without the private key.
- **RFC 7638** (JWK thumbprint), **RFC 7515/7519** (JWS/JWT), **RFC 9068** (JWT access-token profile,
  `typ: at+jwt`), **RFC 8725** (JWT BCP: explicit algorithm allow-list, issuer/audience checks).
- **RFC 9700** (OAuth 2.0 Security BCP): sender-constrained tokens (DPoP or mTLS) against replay by an
  intermediary; audience-restricted tokens.
- **RFC 8705** (mTLS client authentication / certificate-bound tokens): alternative to DPoP for binding;
  needs end-user client certificates end to end, which the SDK path does not provide.
- **RFC 7662** (introspection) and **RFC 8693** (token exchange): introspection only tells the
  resource server that a token is active; it does not prevent an intermediary that holds a bearer
  token from using it. Token exchange in the IdP would make KAS trust the IdP (rejected in ADR-0006).
- **NIST SP 800-207** (zero trust): every access decision by a policy decision point on an
  authenticated subject, not on network position or an intermediary's assertion.
- OpenTDF source at the pinned versions (module cache): `sdk@v0.36.0` accepts any `oauth2.TokenSource`
  plus a DPoP key (`options.go:135`), signs the SRT and each DPoP proof with that key; the platform's
  ERS `claims` mode resolves the entity from the presented token's claims.

## Options
| | Option | Gateway-compromise effect | Cost / fit |
|---|---|---|---|
| (a) | Control plane verifies the end user's own IdP token + DPoP proof (bound to tenant+asset by `htu`) and mints the KAS token itself, **bound to the user's DPoP key** | gateway cannot mint, cannot use relayed capabilities, cannot redirect the wrapped key | needs a capability round trip by the client; no upstream change |
| (b) | Per-request signed capability from the control plane bound to (subject, asset, action, device key, nonce, expiry), verified at the key-release boundary | same as (a) if the boundary is KAS and the device key is the DPoP key | (a) *is* this, with the DPoP key as the device key and KAS as the verifier |
| (c) | Replay prevention (jti store, expiry) | needed in every option | in-memory per verifier in the slice |
| (d) | Resource-specific authorization (capability asset must match the rewrap policy) | enforced by KAS ABAC on `bb_tenant`/`bb_asset` + policy binding; pre-checked by the gateway | config only |
| (e) | Separate trust domains | gateway: no signing key; control plane: capability key + mTLS server; KAS: KAS key | process/identity separation exists; keys are still dev keys in memory/images |
| — | Keep gateway minting, add a KAS-side PDP (`authorization.v2`) that re-verifies the user | possible, but KAS's PDP sees only the entity token the gateway minted unless the user token is forwarded and re-verified | more upstream surface; deferred |
| — | Gateway forwards decision, control plane signs the KAS token bound to the *gateway's* DPoP key | gateway can still re-sign the SRT and swap the ephemeral key for any request a user sends | weaker than (a) |

## Decision (proposed)
Implement (a)+(b)+(c)+(d)+(e) together:
1. **KAS trusts only the control-plane capability authority** (`bbkasdecide`), `server.auth.issuer =
   https://control:<port>`; discovery and JWKS are served by `bbkasdecide` on a separate public TLS
   listener (no client certificate). The gateway holds **no token-signing key** (the issuer code was
   removed from the gateway binary).
2. `POST /v1/kas/capability` on the control plane requires **both** the gateway's mTLS identity
   (`bb-ent-gateway`, CN = DNS SAN, dev CA) **and** an end-user proof the control plane verifies itself:
   IdP token (Keycloak JWKS fetched by the control plane over TLS pinned to the dev CA; iss, aud
   `bb-gateway`, exp, sub; RS256/ES256/PS256 only; `cnf.jkt` required; `azp` in an end-user client
   allow-list `BBKD_IDP_CLIENTS`, so the admin service account cannot obtain capabilities) and a DPoP proof for
   `POST {gateway}/bb/v1/kas-capability/{tenant}/{asset}` (typ, asymmetric alg, embedded public JWK,
   `htu` naming the tenant and asset, `ath`, `iat` within 60 s / 5 s future skew, thumbprint = `cnf.jkt`,
   `(jkt, jti)` unseen by the control plane). Then `bb.access_allowed(issuer-from-control-config, sub,
   tenant, asset, view)`; `AUTHZ_PENDING` fails closed (503). The subject is looked up read-only
   (`bb.lookup_subject`, migration 0008); the decision service never creates `bb.subjects` rows.
3. The capability is an ES256 `at+jwt`: `iss` = control issuer, `aud bb-kas`, `sub` (the IdP's opaque
   subject id), `bb_tenant`, `bb_asset`, `bb_clearance` = **the asset's registered classification** from
   the control-plane DB (so KAS's hierarchy ABAC compares it with the container's classification
   **when the container's policy carries a classification attribute**: bbhelper always writes one,
   but neither the gateway profile check nor KAS requires it, so a policy without one gets no
   classification check), `jti`, `exp = iat + 60 s`, **`cnf.jkt` = the user's DPoP key**. It carries **no roles and no
   `preferred_username`**: upstream casbin allows `kas.AccessService/Rewrap` to role-less tokens
   (`role:unknown`, `casbin/v1/casbin_policy.csv:34`), and nothing else, so a capability cannot read the
   policy API and no user-chosen name can collide with a casbin subject.
4. The client (bbhelper) requests the capability via the gateway, then calls Rewrap with it, its own
   DPoP proof and its own SRT. The gateway pre-checks (capability against the control JWKS, DPoP,
   SRT signature, `profile.CheckPolicy`, policy tenant/asset == capability claims, execution-time
   re-check) and forwards the request **unchanged**, preserving `Host`. The re-check is
   `POST /v1/kas/recheck {"capability"}`: the control plane verifies its own signature and takes
   subject, tenant and asset from the capability. The former gateway-asserted `POST /v1/kas/decision`
   is **removed**.
4a. The gateway forwards the upstream policy API (`/policy.*`) only with a control-plane admin token
   (role `opentdf-admin`) and a valid DPoP proof; end-user capabilities and IdP tokens get 403.
4b. DPoP replay caches (control plane and gateway) are keyed by `(key thumbprint, jti)` and expire by
   10 s buckets (no full walk). Limits: **2 000 live entries per verified subject** (excess refused for
   that subject only), 60 new proofs per key per 10 s, and a global hard cap of 1 000 000 live
   entries that fails closed for everyone. The control plane **records a proof only after the
   grant decision passed** (`Authority.Commit`, before minting), so denied requests never occupy
   the cache; a concurrent second use of the same proof fails at `Commit`.
4c. `BBKD_IDP_CLIENTS` entries are trimmed; an empty entry (`a,,b`, trailing comma) is refused at start
   and by `kascap.New`, so a token without `azp` can never match.
5. The admin policy-API token is minted by the control plane the same way (admin service account's
   own token + DPoP proof; client `bb-ent-admin` + role `bb-grant-admin`).

## Guarantees (exact) and residual risk
With the gateway fully compromised (it holds the gateway mTLS key, sees all user traffic, reaches
KAS directly) but **without** any user's DPoP private key, the control-plane capability key, the KAS
key or IdP keys, it **cannot**: obtain a capability for a user who did not send a fresh proof for that
tenant and asset; forge a user (IdP signature); reuse a proof for another asset (`htu`); replay a proof
(control-plane `jti` cache) or a captured rewrap (KAS `jti` cache); use an expired proof or token; get a
capability for a revoked grant; use any capability it obtains (KAS requires a DPoP proof and SRT by the
user's key); or redirect a wrapped key (the SRT carrying the ephemeral public key is user-signed).
Demo step G, G0-G8. It **can**:
- **R1** deny, delay or drop any user's requests (availability). Replay-cache exhaustion is no longer
  a cheap global denial: one authenticated subject is capped at 2 000 live entries (unit test
  `TestReplayFloodIsolatedPerSubject`); reaching the global fail-closed cap (1 000 000) needs about
  500 distinct authenticated subjects flooding at once. The gateway records proofs at verification
  (it has no decision of its own first) under the same per-subject quota;
- **R2** ask the re-check endpoint about capabilities it **relayed** (users who sent it a fresh
  proof); it can no longer ask about chosen subjects (the gateway-asserted endpoint is removed,
  demo G7, T5);
- **R3** see request metadata (who opens which asset when), the user's DPoP-bound IdP tokens (unusable
  without the user key), ciphertext containers, and wrapped key responses (encrypted to the client's
  ephemeral key);
- **R4** forward or withhold a user's genuine in-flight capability request (it cannot replay it: the
  control-plane `(jkt, jti)` cache refuses a second use, demo G2); a forwarded request yields the
  capability the user would get, usable only with the user's key;
- **R5** skip the execution-time re-check, so a capability obtained before a revocation stays usable
  **by its user** at KAS until it expires (≤ 60 s). An honest gateway denies it (demo step 9).
- **R6** (direct-KAS path, F-B-9) a container whose policy has **no asset attribute** (bbhelper never
  writes one; the gateway's profile check refuses it) is released by KAS ABAC to any capability for
  that tenant with sufficient clearance, because OpenTDF ABAC evaluates only attributes present in
  the policy. Requiring an attribute upstream is not configurable at these versions. The
  creator of such a container is the only party who could have made it.
Outside this ADR: a compromised **client device** (user DPoP key) acts as that user within their
grants; a compromised **control plane** mints any capability (it is now the key-release trust anchor
together with KAS); a compromised **IdP** issues tokens for any user; the KAS private key decrypts
offline. Property change vs ADR-0006: a user's own valid capability works **directly at KAS** (demo
10d), so the gateway is a pre-filter and audit point, not the enforcement point; the control plane
logs every issued capability (`capability issued` with subject, tenant, asset, jti, cnf).

## Alternatives considered
See the table. ADR-0006 rejected "client presents a lease token to KAS" because the client would hold a
KAS-valid credential. That trade-off is re-decided here: the credential is DPoP-bound to the user's own
key, covers one tenant+asset the control plane approved, lives 60 s, and is exactly what the user may
do anyway; in exchange the gateway stops being a key-release oracle.

## Consequences
- + F-B-1: a compromised gateway no longer obtains keys (proved by G1-G6 and mutation M6).
- + F-B-4: the capability decision no longer accepts a gateway-asserted subject.
- − One extra round trip per open. The capability signing key is in control-plane memory and is
  **regenerated at every start**: capabilities in flight die on restart, KAS must re-fetch the JWKS
  (unknown `kid`), and several control-plane instances cannot share it. HA needs a managed key in an
  HSM/KMS with JWKS rotation (CRYPTO-03); open item.
- − Replay caches are in-memory per process; multi-instance needs a shared `jti` store.
- − The control plane is now the crypto-relevant trust anchor for key release (with KAS); it must not
  share a host or identity with the gateway, and its key belongs in an HSM/KMS in product.
- Revisit if upstream KAS gains a supported external-PDP seam that verifies end-user proofs, or if
  device-bound keys (DEVICE-01) replace in-memory DPoP keys.

## Verification
- Unit: `go test ./services/control/internal/kascap/ ./services/control/cmd/bbkasdecide/` (every check in
  `verifyProof`/`verifyToken`, azp allow-list, admin client/role, replay keying/bound/rate, capability
  claims, re-check verification, both factors on the endpoints); 13 of 14 unit mutants killed, the 14th
  (`iat.IsZero`) is equivalent (a zero `iat` always fails the age bound). Gateway:
  `go test ./internal/gateway/` in `services/bbhelper`. DB: `TestTenantIsolation/lookup_subject...`.
- Integration + adversarial: `make ent-demo` steps G0-G8, I6, U, 9, 10a-10d.
- Mutation: `MUTANTS=M6,M7,M8,M9,M10,M1,M2 make ent-mutation`; M6 (skip IdP signature verification) lets the
  compromised gateway release a key, and the demo fails at G5. M8 is caught by the layer assertion only
  (the grant check still denies); results and the masked gateway asset-match mutant are in
  `docs/work/evidence/TDF-GW.md`.
