# ADR-0006: KAS enforcement path — the gateway is KAS's only trusted token issuer

- Status: **proposed: requires human SEC approval** (OPEN-003, OPEN-009). Must not be marked accepted by an agent.
- Date: 2026-11-29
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
3. Clients present a Keycloak access token (audience `bb-gateway`, DPoP-bound) plus a DPoP proof and a Signed Request Token signed by the same key. The gateway verifies all three, applies the profile policy check and the **revocation-aware grant check**, then mints a 60 s KAS token (`sub`, `bb_tenant`, `bb_clearance`, `cnf.jkt` = gateway DPoP key), re-signs the SRT and forwards. The v2 request content (KAO, policy, client ephemeral public key) is unchanged, so the wrapped key is returned encrypted to the client; the gateway never sees the DEK.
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
