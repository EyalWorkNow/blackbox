# Workstream D: Startup Data Pool and investor data rooms

Owner: Claude (BE, POOL track). Branch `pool/vertical-slice` (draft PR #8), **based on `data-04-deletion-lifecycle` (PR #7)**, which itself is stacked on #5. Integration order: #5 → #7 → #8.
Scope: a real HTTP API vertical slice in the control service (POOL-01, ROOM-01, ROOM-02, ROOM-04), exercised end to end against real PostgreSQL and real OIDC.

## Dependency graph

```mermaid
graph LR
  DATA01[DATA-01/02 schema + RLS] --> D0100[0100 schema pool]
  DATA03[DATA-03 tx boundaries, outbox] --> D0100
  DATA04[DATA-04 lifecycle, ledger receipts, reconciler<br/>PR #7] --> D0101[0101 authz_ready, redeem v2, deny audit]
  D0100 --> D0101
  IAM01[IAM-01 OIDC verifier + StepUp<br/>slice only] --> API
  KC[Keycloak realm: TOTP + AMR mapper<br/>dev only] -.-> IAM01
  D0101 --> POOL01[POOL-01 catalog + retention/tombstone]
  POOL01 --> ROOM01[ROOM-01 rooms + versions]
  ROOM01 --> ROOM02[ROOM-02 invitations: single-use, expiring, step-up, rate-limited]
  ROOM02 --> REV[guest revocation + member removal, ledgered]
  ROOM02 --> ROOM04[ROOM-04 Q&A]
  POOL01 & ROOM01 & ROOM02 & REV & ROOM04 --> API[pool HTTP API + openapi.yaml]
  STORAGE[STORAGE / INGEST] -.blocked.-> POOL02[POOL-02 upload]
  TDF[TDF #9 + POLICY-02: access_allowed for room grants] -.blocked.-> ROOM03[ROOM-03 secure viewing]
  VIEW[VIEW / DESKTOP #6] -.blocked.-> ROOM03
  POOL02 -.-> ROOM03
```

Upstream items this slice had to stand in for (and must be replaced when their owners land): IAM provisioning (tenants and members are created by `infra/dev/datapool/provision.sh` or test fixtures as the schema owner), POLICY (authorization is grant/role based in SQL, no policy engine), STORAGE/INGEST (assets are metadata only, no bytes).

## Backlog (statuses: master directive §16)

| Task | Status | Evidence |
|---|---|---|
| Rebase onto DATA-04 with no path around the ledger | INTEGRATION_TESTED, AI_REVIEWED | [POOL-SEC-01](../evidence/POOL-SEC-01.md) |
| POOL-01 catalog (datasets, folders, assets, tags, provenance, classification; authorized metadata and counts) | INTEGRATION_TESTED, AI_REVIEWED | [POOL-01](../evidence/POOL-01.md) |
| POOL-04 subset: retention floor + tombstone/restore via `db.Lifecycle` | INTEGRATION_TESTED, ADVERSARIAL_TESTED | POOL-SEC-01 |
| POOL-04 rest (archive, legal hold, export, purge scheduling from the pool UI) | NOT_STARTED (DATA-04 primitives exist) | - |
| ROOM-01 templates + draft/published versions | INTEGRATION_TESTED, AI_REVIEWED | [ROOM-01](../evidence/ROOM-01.md) |
| ROOM-02 single-use, expiring, identity-bound invitations, NDA | INTEGRATION_TESTED, ADVERSARIAL_TESTED (concurrency) | [ROOM-02](../evidence/ROOM-02.md), POOL-SEC-01 |
| ROOM-02 step-up MFA (amr/acr + auth_time, RFC 9470), Keycloak TOTP | INTEGRATION_TESTED (real Keycloak) | POOL-SEC-01 |
| Rate limiting (redemption, guest access, failed auth): shared PostgreSQL token bucket, explicit fail-closed | INTEGRATION_TESTED (two OS processes + two in-process instances on one key) | [POOL](../evidence/POOL.md) |
| R1: redemption / tenant lookup take no caller identity (signed, transaction-bound principal assertion) | INTEGRATION_TESTED, ADVERSARIAL_TESTED | POOL |
| Invitation revocation (`POST /v1/invitations/{id}/revoke`), closed rooms refuse redemption | INTEGRATION_TESTED, ADVERSARIAL_TESTED (race with redemption) | POOL |
| Tracked changes in the request transaction (`Lifecycle.CheckTx` + `OpTx`), actor membership share-locked | INTEGRATION_TESTED, ADVERSARIAL_TESTED (removal ordering) | POOL |
| Guest revocation API + permanent member removal (ledgered) | INTEGRATION_TESTED, ADVERSARIAL_TESTED (restore replay) | POOL-SEC-01 |
| Denial audit events (`decision: deny`, `reason_code`) | INTEGRATION_TESTED | POOL-SEC-01 |
| Fail closed when authorization state is not reconciled | INTEGRATION_TESTED, ADVERSARIAL_TESTED | POOL-SEC-01 |
| Catalog tripwires for schema `pool` | INTEGRATION_TESTED (+18 self-mutations) | `TestPoolCatalog` |
| Review of privileged functions | AI_REVIEWED, **HUMAN_REVIEWED pending** | [pool-privileged-functions.md](../../security/pool-privileged-functions.md) |
| ROOM-04 private Q&A | INTEGRATION_TESTED, AI_REVIEWED | [ROOM-04](../evidence/ROOM-04.md) |
| POOL-02 upload / ROOM-03 secure viewing | DESIGNED, BLOCKED (STORAGE, INGEST, TDF, VIEW) | [pool-upload-viewing-design.md](../../security/pool-upload-viewing-design.md) |
| POOL-03 search | name search (`q`, tenant-scoped, escaped) INTEGRATION_TESTED; full-text NOT_STARTED | [DATAPOOL-UI](../evidence/DATAPOOL-UI.md) |
| POOL-04 rest from the UI: legal hold (place), retention extension, purge, audit export | INTEGRATION_TESTED, ADVERSARIAL_TESTED | DATAPOOL-UI |
| Web app `apps/datapool-web` (admin, employee, auditor, investor; security console) | UNIT_TESTED, INTEGRATION_TESTED (Playwright on the real stack) | DATAPOOL-UI |
| ADV-6 DPoP sender-constrained tokens for the pool API + web app | INTEGRATION_TESTED, ADVERSARIAL_TESTED | DATAPOOL-UI |

Nothing is HUMAN_REVIEWED, SECURITY_APPROVED or PRODUCTION_READY. CI has not run this branch since the rebase.

## Demonstrated capabilities

All through `Routes()` (the production handler chain: correlation id, NOT_FOUND for unknown routes, panic guard) with `pool.Service`, a NOSUPERUSER NOBYPASSRLS runtime role, and every response validated against `packages/contracts/openapi.yaml`:

- A verified OIDC access token (signature via JWKS, `iss`, `aud ∋ bb-control`, `azp`, `typ=Bearer`, `exp`) maps to a subject; the tenant is chosen only among that subject's memberships (`X-BB-Tenant` can select, never add). No membership: ACCESS_DENIED; a header naming a tenant without membership: NOT_FOUND.
- Catalog: an admin sees 4 assets / count 4; a member sees only own + granted assets (count 2) and no dataset or folder without a visible asset, and after revocation count 1; a foreign tenant sees 0 and cannot reference acme datasets, folders, assets, grants or workspaces (NOT_FOUND).
- Cursor pagination with cursors bound to tenant, membership and filter (HMAC).
- Rooms from the investor template; guests see nothing until publication, then only the latest published version; edits go to a new draft that guests never see; published versions are immutable in the database for every role.
- Invitations: token returned once, stored as SHA-256 only; redemption requires an authenticated subject whose IdP-verified email equals the invited one. A forwarded link redeemed by a second real Keycloak user, by an outsider, or by another tenant's admin fails with the same NOT_FOUND as an unknown token and is not consumed; the rightful invitee can still redeem it once; NDA acceptance is enforced and recorded; expired tokens fail.
- A guest invited by two tenants must select a tenant and sees one tenant's rooms at a time.
- Q&A: each guest sees only its own questions and only approved answers; admins see all.
- Every mutating route writes a contract-valid allow `audit.event` to `bb.outbox` in the same transaction. The test derives the list from the router (`pool.Service.MutatingActions`), and a unit test requires an audit action on every POST route. `folder.create` uses target type `tenant` (the audit contract has no folder type).
- `control migrate` plus `BLACKBOX_DATAPOOL=enabled` start the real binary against the compose stack (`infra/dev/datapool/up.sh`); `/v1/me`, dataset and room creation were exercised with a Keycloak token obtained via Authorization Code + PKCE.

- Every tracked change (asset-grant revoke, guest revoke, member removal, tombstone/restore, retention) runs through `db.Lifecycle` with a ledger receipt. The ledger entries are asserted. After a restore to a pre-revocation backup the API fails closed (503), and reconciliation re-applies the revocation.
- Redemption needs step-up: real Keycloak TOTP users pass, and password-only users get `401` + `WWW-Authenticate: Bearer error="insufficient_user_authentication"` without consuming the invitation.
- Denials of mutations and refused redemptions of known tokens are audited (`decision: deny`, `reason_code`). No token, email or credential appears in any payload.

## Design decisions

- **Schema `pool`, not `bb`.** The core catalog test pins the table set of schema `bb` (`seen != len(tenantTables)+4`), and DATA tests must not be edited. All pool tables follow the 0001 pattern exactly and have their own catalog test (`schema pool catalog`).
- **No FOREIGN KEY onto `bb.assets`.** A pool FK onto `bb.assets` made `TRUNCATE bb.assets` fail with 0A000 before the core TRUNCATE guard (42501) runs, breaking `TestReview2OwnerTruncate`. References to assets are enforced by the `pool.require_asset` trigger (runs as the caller under RLS, `FOR KEY SHARE`). Coordination item for workstream A: consider asserting "TRUNCATE refused" rather than the exact SQLSTATE, then these can become real FKs.
- **Grants:** additive hook `extraAppGrants` in `db.GrantApp` (3 lines); the pool grants live in `privileges_datapool.go` and revoke-then-grant on schema `pool`.
- **Redemption without a tenant:** `pool.redeem_invitation` (SECURITY DEFINER, pinned search_path) looks the token hash up in an index table the runtime cannot read, signs a scope bound to the current backend and transaction for exactly that tenant, and restores the caller's scope on return (a sub-block reverts it on error). A `SET bb.scope` function clause would be cleaner but requires superuser for a placeholder GUC.
- **Tracked changes inside the request transaction.** Handlers authorize, write their audit event and queue the change (`actor.track`). The wrapper then pre-checks every queued change (`Lifecycle.CheckTx`, row locks taken), applies each with `Lifecycle.OpTx` (ledger receipt), and runs the read-only continuation for the response. Anything that fails after the first append is reported as outcome unknown (503): the ledger entry still takes effect through reconciliation. The actor's membership row is read `FOR SHARE` (`auth.Load`), so a concurrent removal of the actor waits and is ordered after the actor's changes in the ledger.
- **Identity reaches the database only signed.** `db.Scoper.BindPrincipal` sets `bb.principal` (subject, verified email, step-up, expiry, backend pid, transaction start, HMAC with the scope key, domain `bb-principal-v1`). `pool.redeem_invitation(bytea, boolean, text)` and `pool.subject_tenant_ids()` read nothing else.
- **Shared rate limiter.** `pool.rate_take` is one atomic `INSERT … ON CONFLICT DO UPDATE … WHERE tokens >= 1` on `pool.rate_buckets` (SHA-256 keys, no RLS, no runtime privileges). Redemption and guest limits fail closed (503), the failed-auth limit fails open (the token is still verified).
- **Fail closed.** `pool.authz_ready()` (SECURITY DEFINER wrapper) is checked in every scoped request, and `pool.redeem_invitation` raises BB503. The process running the API never holds owner credentials. The reconciler is a separate `control reconcile` worker.
- **Step-up = RFC 9470.** There is no new error code: AUTH_REQUIRED plus the standard challenge header. AMR values come from the Keycloak AMR mapper with per-execution references (`pwd`, `otp`, maxAge 900 s).
- **Response buffering:** handlers write into a buffer flushed only after COMMIT, so a failed commit never returns a success body.

## Limitations

- Assets are metadata only: no upload, bytes, download or view (POOL-02, ROOM-03, design only).
- Provisioning of tenants and members is a dev script / test fixture, not an API (IAM).
- Authorization is role + grant SQL, not a policy engine (POLICY).
- Rate limits are global (shared in PostgreSQL). Address keys use the TCP peer, unless the peer is in `BLACKBOX_TRUSTED_PROXY_CIDRS` (explicit CIDR list, default empty): then the right-most `X-Forwarded-For` entry that is not itself a trusted proxy (entries further left are client-controlled and ignored). Untrusted peers' `X-Forwarded-For` is ignored. IPv6 is bucketed per /64. Clients behind one NAT share a bucket.
- The auth-failure bucket is touched only by FAILED verifications: a valid token is never throttled by it (failures from a shared NAT/proxy cannot lock out its valid users). Once empty, further failures get 429 instead of 401.
- The guest limit is checked before the request transaction (after a short role read), so it never needs a second connection while the request holds one.
- `pool.subject_tenant_ids` returns at most 64 tenants per subject.
- Room grants created by redemption do not expire. Invitation revocation is a pool table, not a ledger kind: a database restore to before the revocation brings the invitation back until it expires (≤ 720 h).
- The limiter adds one database round trip per redemption, guest request and failed authentication. Under a database outage the API is down anyway; the limiter's fail-closed answer is the same 503.
- Unknown-token redemptions and requests without a membership have no tenant to audit into: they are logged (slog) only.
- Keycloak dev stack runs `start-dev` (HTTP, dev-file DB). The OTP secrets of the dev users are generated into the git-ignored `secrets/`.

## Remaining security requirements (open)

1. **Human SEC review** of `pool.redeem_invitation`, `pool.subject_tenant_ids`, `pool.authz_ready`, the index triggers and the two global index tables (directive §9; OPEN-003). Input: `docs/security/pool-privileged-functions.md`.
2. **R1' (decision needed):** R1 is fixed for SQL execution as `bb_app` WITHOUT the scope key (signed, transaction-bound assertion). The API process holds the scope key, so a compromised API process can still assert any identity and step-up. Closing that needs the database (or a separate signer) to verify the IdP token itself, with a key the API does not hold: a SEC/IAM decision.
3. Configure `BLACKBOX_TRUSTED_PROXY_CIDRS` when a reverse proxy is deployed (it must append the peer to `X-Forwarded-For`). A SQL caller as `bb_app` can call `pool.rate_take` and exhaust another key's bucket (denial of service, not access).
4. Room-grant expiry, and a ledgered invitation revocation (`invitation.revoke`) so a restore cannot resurrect a revoked invitation (core change, workstream A).
4a. Grant creation is ledgered (DATA-05): asset grants and redemption room grants go through `Lifecycle.CreateGrantTx` in the request transaction, and a grant created in a transaction that does not commit is abandoned (`AbandonGrant`). Pool visibility requires `created_seq IS NOT NULL`. Residual: pool metadata reads check the database column, not the ledger; a schema-owner write of `created_seq` on a pending row would be honoured by pool reads (key access still goes through `Lifecycle.AccessAllowed`, which checks the ledger).
5. `bb.access_allowed` ignores room grants: guests can never obtain a key through it. ROOM-03 depends on POLICY-02 extending it (core change).
6. Classification-aware guest exposure (`restricted` never in browser view): ROOM-03.
7. Replace dev provisioning with the IAM path. Make `X-BB-Tenant` selection part of the IAM contract tests.
8. Audit-event contract: `actor.id` for callers without a membership (here the `bb.subjects` id) needs an ARCH decision.
9. Done with DATA-04 `OpTx` (see design decisions). Residual: a failure after the ledger append (response read, COMMIT) is "outcome unknown" (503); for a new asset with a retention floor the ledger entry then refers to an asset that was rolled back (the reconciler records a conflict).
11. MFA: step-up is required only for redemption; guest reads after redemption rely on the session token (no re-step-up, no device binding). Guest access ends only by explicit guest revocation or membership removal; room grants do not expire.
10. Keycloak production profile: TLS, persistent DB, required OTP/WebAuthn enrolment for guests (here only the two dev investors are enrolled), brute-force settings review.
