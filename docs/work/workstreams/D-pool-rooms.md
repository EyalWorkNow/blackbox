# Workstream D: Startup Data Pool and investor data rooms

Owner: Claude (BE). Branch `pool/vertical-slice`, stacked on `data-03-tx-boundaries` (PR #5).
Scope: a real HTTP API vertical slice in the control service (POOL-01, ROOM-01, ROOM-02, ROOM-04), exercised end to end against real PostgreSQL and real OIDC.

## Dependency graph

```mermaid
graph LR
  DATA01[DATA-01/02 schema + RLS] --> D0100[0100_datapool.sql schema pool]
  DATA03[DATA-03 tx boundaries, outbox] --> D0100
  IAM01[IAM-01 OIDC verifier, membership resolver<br/>built here, slice only] --> API
  D0100 --> POOL01[POOL-01 catalog]
  POOL01 --> ROOM01[ROOM-01 rooms + versions]
  ROOM01 --> ROOM02[ROOM-02 invitations]
  ROOM02 --> ROOM04[ROOM-04 Q&A]
  POOL01 --> API[pool HTTP API + openapi.yaml]
  ROOM01 --> API
  ROOM02 --> API
  ROOM04 --> API
  STORAGE[STORAGE / INGEST not built] -.-> POOL02[POOL-02 upload UX]
  VIEW[VIEW / WATER not built] -.-> ROOM03[ROOM-03 guest viewing]
  POLICY[POLICY not built] -.-> POOL01
```

Upstream items this slice had to stand in for (and must be replaced when their owners land): IAM provisioning (tenants and members are created by `infra/dev/datapool/provision.sh` or test fixtures as the schema owner), POLICY (authorization is grant/role based in SQL, no policy engine), STORAGE/INGEST (assets are metadata only, no bytes).

## Backlog

| Task | State | Evidence |
|---|---|---|
| POOL-01 workspace + catalog (datasets, folders, assets, tags, provenance, owner, classification, retention; authorized metadata and counts) | INTEGRATION_TESTED | [POOL-01](../evidence/POOL-01.md) |
| ROOM-01 templates (company/financial/legal/IP/product/team) + draft/published versions | INTEGRATION_TESTED | [ROOM-01](../evidence/ROOM-01.md) |
| ROOM-02 single-use, identity-bound invitations, NDA acknowledgment | INTEGRATION_TESTED (MFA requirement **not** implemented) | [ROOM-02](../evidence/ROOM-02.md) |
| ROOM-04 private Q&A with approved answers | INTEGRATION_TESTED | [ROOM-04](../evidence/ROOM-04.md) |
| IAM-01 subset: OIDC access-token verifier + membership-derived tenant | INTEGRATION_TESTED (as part of the slice) | POOL-01 evidence |
| POOL-02 upload/version UX | NOT STARTED (needs STORAGE/INGEST) | - |
| POOL-03 search | NOT STARTED (metadata filters only: dataset, folder, tag) | - |
| POOL-04 lifecycle controls (archive/restore/legal hold/export) | NOT STARTED (lifecycle column honoured in reads only) | - |
| ROOM-03 guest viewing (watermarked view) | NOT STARTED (needs VIEW/WATER) | - |

Evidence level of every task above: INTEGRATION_TESTED (local, real PostgreSQL 18.7 and real Keycloak 26.8.2) and AI_REVIEWED round 1 (6 findings: 3 fixed, 1 open, 2 accepted; see POOL-01 evidence). Nothing is HUMAN_REVIEWED or VERIFIED.

## Demonstrated capabilities

All through `Routes()` (the production handler chain: correlation id, NOT_FOUND for unknown routes, panic guard) with `pool.Service`, a NOSUPERUSER NOBYPASSRLS runtime role, and every response validated against `packages/contracts/openapi.yaml`:

- A verified OIDC access token (signature via JWKS, `iss`, `aud ∋ bb-control`, `azp`, `typ=Bearer`, `exp`) maps to a subject; the tenant is chosen only among that subject's memberships (`X-BB-Tenant` can select, never add). No membership: ACCESS_DENIED; a header naming a tenant without membership: NOT_FOUND.
- Catalog: an admin sees 4 assets / count 4; a member sees only own + granted assets (count 2) and no dataset or folder without a visible asset, and after revocation count 1; a foreign tenant sees 0 and cannot reference acme datasets, folders, assets, grants or workspaces (NOT_FOUND).
- Cursor pagination with cursors bound to tenant, membership and filter (HMAC).
- Rooms from the investor template; guests see nothing until publication, then only the latest published version; edits go to a new draft that guests never see; published versions are immutable in the database for every role.
- Invitations: token returned once, stored as SHA-256 only; redemption requires an authenticated subject whose IdP-verified email equals the invited one. A forwarded link redeemed by a second real Keycloak user, by an outsider, or by another tenant's admin fails with the same NOT_FOUND as an unknown token and is not consumed; the rightful invitee can still redeem it once; NDA acceptance is enforced and recorded; expired tokens fail.
- A guest invited by two tenants must select a tenant and sees one tenant's rooms at a time.
- Q&A: each guest sees only its own questions and only approved answers; admins see all.
- Every mutation writes a contract-valid `audit.event` to `bb.outbox` in the same transaction.
- `control migrate` plus `BLACKBOX_DATAPOOL=enabled` start the real binary against the compose stack (`infra/dev/datapool/up.sh`); `/v1/me`, dataset and room creation were exercised with a Keycloak token obtained via Authorization Code + PKCE.

## Design decisions

- **Schema `pool`, not `bb`.** The core catalog test pins the table set of schema `bb` (`seen != len(tenantTables)+4`), and DATA tests must not be edited. All pool tables follow the 0001 pattern exactly and have their own catalog test (`schema pool catalog`).
- **No FOREIGN KEY onto `bb.assets`.** A pool FK onto `bb.assets` made `TRUNCATE bb.assets` fail with 0A000 before the core TRUNCATE guard (42501) runs, breaking `TestReview2OwnerTruncate`. References to assets are enforced by the `pool.require_asset` trigger (runs as the caller under RLS, `FOR KEY SHARE`). Coordination item for workstream A: consider asserting "TRUNCATE refused" rather than the exact SQLSTATE, then these can become real FKs.
- **Grants:** additive hook `extraAppGrants` in `db.GrantApp` (3 lines); the pool grants live in `privileges_datapool.go` and revoke-then-grant on schema `pool`.
- **Redemption without a tenant:** `pool.redeem_invitation` (SECURITY DEFINER, pinned search_path) looks the token hash up in an index table the runtime cannot read, signs a scope bound to the current backend and transaction for exactly that tenant, and restores the caller's scope on return (a sub-block reverts it on error). A `SET bb.scope` function clause would be cleaner but requires superuser for a placeholder GUC.
- **Response buffering:** handlers write into a buffer flushed only after COMMIT, so a failed commit never returns a success body.

## Limitations

- Assets are metadata only. No upload, no bytes, no versions of content, no download or view (POOL-02, ROOM-03).
- Provisioning of tenants and members is a dev script / test fixture, not an API (IAM).
- Authorization is role + grant SQL, not a policy engine; classification does not yet restrict members beyond grants (POLICY).
- `pool.subject_tenant_ids` returns at most 64 tenants per subject.
- Room grants created by redemption do not expire and there is no API to revoke a guest or an invitation, or to close a room.
- No idempotency keys on POST endpoints (cross-cutting contract item; the schema in the earlier draft was dropped as unused).
- Denials are not audited (only successful mutations); failed redemptions have no tenant to audit into.
- Q&A answers are private replies only; there is no "publish answer to all guests" option.
- Keycloak dev stack runs `start-dev` (HTTP, dev-file DB).

## Remaining security requirements (open)

1. ROOM-02 "require configured MFA": not implemented. Needs an `acr`/`amr` requirement per room or tenant, Keycloak step-up/LoA configuration, and a test with a non-MFA token.
2. Rate limiting and lockout for `/v1/invitations/redeem` (256-bit tokens make guessing infeasible, but the endpoint is an unauthenticated-tenant path and should be throttled per subject/IP).
3. Guest revocation (AI review R3) (room grant revoke, membership suspend via API) and invitation revocation, with tests that a revoked guest loses access immediately.
4. Audit of denials (`decision: deny`, `reason_code`) per SHARED-CONTRACTS 7.
5. Human SEC review of `pool.redeem_invitation` (self-signed scope inside a SECURITY DEFINER function) and of the two global index tables (`pool.invitation_tokens`, `pool.subject_tenants`). With SQL injection in the app, `pool.subject_tenant_ids` reveals the tenant ids (only ids) of any subject.
6. Classification-aware guest exposure (e.g. `restricted` never in browser view) belongs to ROOM-03 and is not enforced yet.
7. Replace dev provisioning with the IAM path; make `X-BB-Tenant` selection part of the IAM contract tests.
