# ADR-0006: KAS enforcement path — the gateway is KAS's only trusted token issuer

- Status: **proposed: requires human SEC approval** (OPEN-003, OPEN-009). Must not be marked accepted by an agent.
- Date: 2026-11-29 (rev 1); rev 2 same day (TLS, PKCE, control-plane decision, asset binding)
- Deciders: SEC (approver), ARCH, BE. Drafted by a Claude agent (workstream B).
- Tasks: OSS-02, POLICY-03, POLICY-04 (parts), CRYPTO-01

## Context
- Shared contracts v1 §4: "Key release only through the BLACKBOX enforcement path (ADR-0006); no direct KAS route."
- Upstream KAS (`service/v0.31.0`) trusts one OIDC issuer and decides only from the token's claims and the policy's attribute FQNs (G-OTDF-3). It has no grant store, no lease and permits attribute-less policies (G-OTDF-1).
- If KAS trusted the user IdP directly, any user with a valid IdP token who reaches KAS could bypass BLACKBOX revocation; network isolation alone would be the only control.
- The desk qualification proposed a PDP seam (our `authorization.v2` service). That remains the long-term option; this ADR records the slice design that was built and tested first.

## Decision (proposed)
1. Upstream KAS runs **unmodified** with `server.auth.issuer` = the BLACKBOX gateway URL, `audience: bb-kas`, `dpop.enforce: true`, ERS `claims` mode, entitlement cache off.
2. The gateway (`services/bbhelper/cmd/bbkasgw`) holds an ES256 token-signing key and an ES256 DPoP key **in memory only** (regenerated each start; KAS fetches the public JWKS from the gateway's discovery document).
3. *(rev 2: see below — the grant check is now the control-plane decision.)* Clients present a Keycloak access token (audience `bb-gateway`, DPoP-bound) plus a DPoP proof and a Signed Request Token signed by the same key. The gateway verifies all three, applies the profile policy check and the **revocation-aware grant check**, then mints a 60 s KAS token (`sub`, `bb_tenant`, `bb_clearance`, `cnf.jkt` = gateway DPoP key), re-signs the SRT and forwards. The v2 request content (KAO, policy, client ephemeral public key) is unchanged, so the wrapped key is returned encrypted to the client; the gateway never sees the DEK.
4. OpenTDF subject mappings are **static and claim-based** (`.bb_tenant IN [t]`, `.bb_clearance IN [restricted]`): OpenTDF still enforces tenant/classification ABAC and the policy binding; the per-user decision (grant, revocation) is BLACKBOX's.
5. Admin access to the OpenTDF policy API uses a gateway-minted admin token issued only to the `bb-ent-admin` service account (realm role `bb-grant-admin`).

## Alternatives considered
- **KAS trusts Keycloak, KAS network-isolated behind a filtering proxy** (the earlier unverified draft): revocation would have to live in OpenTDF subject mappings and bypass protection would rest only on network isolation. Rejected.
- **Our PDP implementing `authorization.v2` (KAS `mode: kas`)**: cleanest long-term seam, but the PDP would receive the raw entity token and still need a trust anchor; more upstream surface to qualify. Deferred, not rejected.
- **Token exchange in Keycloak** (gateway exchanges user token for a `bb-kas` token): KAS would still trust Keycloak, so anyone able to obtain a `bb-kas`-audience token from Keycloak could bypass. Rejected.
- **Client obtains a short lease token and presents it to KAS**: needs DPoP `ath` over the lease, so the client would hold a KAS-valid credential for its lifetime. Rejected in favour of the gateway being the DPoP holder.

## Consequences
- + A direct request to KAS with anything a client holds is rejected at authentication (proved in the demo, step 10). Revocation takes effect on the next rewrap (step 9).
- + Upstream unchanged; upgrade path is config-only.
- − The gateway is now a crypto-relevant trust anchor: its keys must move to an HSM/KMS (CRYPTO-03), it must be HA without sharing the in-memory key (needs a managed key + JWKS rotation), and its code needs independent review (SEC-Q11).
- − Gateway restart rotates its key; KAS caches JWKS (up to 15 min refresh) so the platform must be restarted or the JWKS kept stable. The slice restarts both.
- − DPoP `jti` replay cache is per-process (gateway and KAS).
- Revisit if the `authorization.v2` PDP seam is qualified (OSS-02) or upstream adds external-authorizer hooks.

## Verification
`make ent-demo` (evidence `docs/work/evidence/OSS-01.md`), `make ent-mutation` (revocation check mutant killed at step 9).

## Revision 2 (2026-11-29): control-plane decision, asset binding, TLS, PKCE

Status of this revision: **proposed: requires human SEC approval**. It does not change the rev-1 trust decision (KAS trusts only the gateway).

### Decisions (proposed)
1. **The demo JSON grant store is removed.** On every rewrap, the gateway asks the control plane:
   - **Request:** `POST /v1/kas/decision {issuer, subject, tenant, asset, action:"view"}` to `services/control/cmd/bbkasdecide` (new, minimal).
   - **Evaluation:** the endpoint resolves the subject's membership **inside the policy's tenant** (`bb.resolve_subject` plus `bb.memberships`), then evaluates `db.Lifecycle.AccessAllowed`, which is `bb.access_allowed` (DATA-04).
   - **Fail closed:** `bb.access_allowed` raises BB503 (`ErrAuthzPending`) unless the DB has been reconciled with the revocation ledger within `max_staleness`. The gateway turns any error into a deny: BB503 becomes 503 `DEPENDENCY_UNAVAILABLE`, a non-allow becomes 403.
   - **No caching:** decisions are not cached in the gateway.
2. **Revocation** is `db.Lifecycle.RevokeGrant`, which is ledgered (`POST /v1/admin/grants/revoke`). The gateway no longer exposes any grant endpoint.
3. **The gateway holds no database credentials.** Rejected alternative: the gateway connects to Postgres as `bb_app`. Reasons:
   - it would put tenant-scoped DB credentials *and* the scope-signing key into the component that is already the crypto trust anchor for KAS (F-B-1);
   - a gateway compromise would then also be a DB compromise (read every tenant's metadata, insert grants);
   - the decision would be duplicated outside the control plane, against shared contract §2.

   With the endpoint, a stolen gateway client certificate yields only a decision oracle (F-B-4), never DB access.
   - **Cost:** one extra mTLS hop per rewrap, and the control plane must be HA (`kas-ha-kms-design.md` §3.3).
4. **Asset binding.**
   - **Profile:** the policy now must carry exactly one `https://blackbox.local/attr/asset/value/<asset-uuid>` attribute.
   - **Tamper detection:** the attribute is covered by the policy binding (HMAC-SHA256 with the DEK share), so a change is detected by KAS.
   - **Gateway token:** the gateway asserts `bb_asset` in the KAS token only after the decision.
   - **KAS ABAC:** a claim-based subject mapping `.bb_asset IN [asset]` exists per registered asset. KAS therefore re-checks that the gateway-issued token names the same asset as the bound policy.
   - **Why a per-asset value:** the SDK cannot set the policy UUID, and every other carrier (KAO fields, assertions, metadata) is either not bound by the policy binding or not visible to the gateway.
   - **Cost:** one OpenTDF attribute value plus one subject mapping per protected asset, registered by `bbent-admin provision --assets`.
5. **TLS on every hop**, with a runtime-generated dev CA as the only trust anchor (system roots are not trusted):
   - **Hops:** client→gateway, gateway→KAS, gateway→Keycloak JWKS, KAS→gateway (issuer discovery), gateway→control (mTLS, CN = DNS SAN pinned per route), control/reconciler/KAS→Postgres (`verify-full`; `pg_hba` rejects non-TLS).
   - **Plain transports:** Keycloak HTTP is disabled.
6. **User login is Authorization Code + PKCE S256** (required by the client) with a loopback redirect (RFC 8252). The token is DPoP-bound through the token request.
   - The password grant is disabled on every client.
   - bbhelper never sees the user's password, and the login agent never sees the verifier.

### Alternatives re-considered
- **KAS calls the control plane itself (PDP seam, `authorization.v2`):** still the preferred long-term design.
  - It would remove the gateway as the sole decision point (F-B-1).
  - Still deferred: it needs upstream qualification.

### Consequences
- **Positive:**
  - Revocation is ledgered and survives DB restore within the DATA-04 threat model.
  - An unreconciled DB denies key release. This is proven in demo step U, and mutant M1 is killed.
  - Cross-tenant policy tampering is stopped at the gateway (I1, I2, I4) or by the KAS policy binding (I3).
- **Negative:**
  - The control plane is on the key-release critical path, so availability now depends on Postgres, the reconciler and the ledger.
  - The per-asset OpenTDF objects must be cleaned up on purge. Not implemented.

### Verification (rev 2)
- `make ent-demo`: 64 checks (0, T1–T5, P0–P5, 1–10, E1–E6, I1–I5, U).
- `make ent-mutation`: M1–M5, each killed at its guarding step.
- Evidence: `docs/work/evidence/OSS-01.md`.
