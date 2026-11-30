# ROOM-02 evidence: invitations

- Date: 2026-11-29 · Author: Claude (BE, workstream D)
- Evidence level: **INTEGRATION_TESTED** for single-use, identity, room and expiry binding and NDA acknowledgment (real PostgreSQL 18.7 + real Keycloak 26.8.2 with a second real user, local). MFA requirement: implemented 2026-11-29 as step-up (amr/acr + auth_time), see [POOL-SEC-01](POOL-SEC-01.md). **AI_REVIEWED** (round 1, shared with POOL-01; findings and fixes listed there). Not HUMAN_REVIEWED, not VERIFIED.
- Acceptance (scenario E09): *A forwarded link alone grants no access.*

## Starting state
`bb.invitations` (token_sha256 UNIQUE, expires_at, redeemed_by/at) existed; no create or redeem path.

## Design
| Concern | Mechanism |
|---|---|
| Token | `bbi1_` + 32 random bytes base64url; returned once in the 201 response; only SHA-256 stored; never in outbox payloads |
| Binding | invitation row = (tenant, room, lower-cased invited email, expiry). Redemption requires an authenticated subject whose token has `email_verified=true` and `email` equal to the invited address |
| No tenant at redemption | `pool.redeem_invitation` (SECURITY DEFINER, `search_path = pg_catalog, pg_temp`) finds (tenant, invitation) in `pool.invitation_tokens` (no app privileges), signs a scope bound to this backend + transaction for that tenant, restores the caller's scope afterwards |
| No oracle | unknown, expired, already used, wrong identity, unverified email, suspended membership: all zero rows → NOT_FOUND, invitation untouched |
| Single use | `redeemed_at IS NULL` under `FOR UPDATE`, plus `pool.guard_invitation` trigger (identity/expiry immutable, no second redemption) for every role |
| NDA | if the room requires it and `accept_nda` is false: `nda_required`, invitation not consumed; on success a `pool.nda_acceptances` row |
| Atomic effects | one transaction: invitation redeemed, guest membership (if none), room grant {metadata, view}, NDA acceptance, `membership.create` + `invitation.redeem` audit events |

## Tests (`TestDataPoolE2E`, commands as in POOL-01)
- `ROOM-02 a forwarded link alone grants no access`: anonymous → 401; **investor-two (second real Keycloak user, verified email)** → 404; outsider → 404; globex admin → 404; none of them gains a membership (`/v1/me` empty) or can open the room with `X-BB-Tenant: acme` (404); local-issuer mode also: the invitee's own identity with `email_verified=false` → 404; altered token → 404; malformed → 400.
- `ROOM-02 NDA acknowledgment, single use, invitee only`: invitee without NDA → `nda_required`; then redeems (link was not consumed by the forwarded attempts or the NDA prompt) → `redeemed`, tenant acme, role guest; replay by invitee and by investor-two → 404.
- `ROOM-02 token stored only as SHA-256; expired invitation refused`: exactly one row has `token_sha256 = sha256(token)`; no invitation or outbox row contains the token text; an expired invitation → 404.
- `ROOM-02 multi-tenant guest must select, and sees one tenant at a time`.
- Admin-only creation (guest → 403), foreign-tenant creation → 404 (`ROOM-01/02 two tenants`).

## Mutation checks
```
== M5 ROOM-02 identity binding removed (email check): KILLED
    ROOM-02_a_forwarded_link_alone_grants_no_access: got 200 {"status":"redeemed",...}  (investor-two redeemed it)
== M6 ROOM-02 single-use removed: KILLED
    ROOM-02_NDA_acknowledgment,_single_use,_invitee_only: got 500 — the second redemption is still refused by the
    pool.guard_invitation trigger (defence in depth), surfacing as INTERNAL instead of NOT_FOUND
== M7 ROOM-02 email_verified not required: KILLED
    ROOM-02_a_forwarded_link_alone_grants_no_access: got 200 {"status":"redeemed",...}  (unverified token redeemed)
```

## Residual risk / open
- MFA: done as step-up in POOL-SEC-01 (real Keycloak TOTP). Open: production enrolment policy for guests (D-pool-rooms.md item 10).
- No invitation revocation API; no rate limiting on the redeem endpoint.
- If the IdP lets a user set an unverified email and later mark it verified without proof, the binding is only as strong as the IdP's verification (Keycloak dev realm: users created with emailVerified=true by script).
