# POOL evidence: DATA-04/DATA-05 integration, R1 fix, shared rate limiting, concurrency

- Date: 2026-11-30. Author: Claude (POOL track, workstream D). Branch `pool/integrate-data-04` (fast-forward of `pool/vertical-slice`, PR #8).
- Integrated by merge (no rebase): `origin/data-04-deletion-lifecycle` 7851fb8, `origin/main` (DATA-04 squash 3ae5533, TDF ccc6dcf, docs #6/#10-#13), `origin/data/grant-lifecycle` baceb15 (DATA-05, PR #21, not yet on main).
- Evidence level: **INTEGRATION_TESTED + ADVERSARIAL_TESTED** locally (PostgreSQL 18.7, RustFS 1.0.6, local in-process OIDC issuer). **AI_REVIEWED** (author only). Not HUMAN_REVIEWED, not SECURITY_APPROVED. Keycloak mode was NOT re-run for this change set.
- Personal-data pre-commit check: clean (run before every commit, blocking).

## Reproduce
```
make integration IT=bb-p-it IT_PG_PORT=56132 IT_S3_PORT=56134
# mutations (needs the same PG/S3 env as the integration target; see the Makefile):
python3 -I infra/dev/datapool/mutations.py "$PWD"
```

## Runs (actual output)
`make integration IT=bb-p-it IT_PG_PORT=56132 IT_S3_PORT=56134`:
```
ok  	github.com/EyalWorkNow/blackbox/packages/contracts	0.030s
ok  	github.com/EyalWorkNow/blackbox/prototypes/vault	0.024s
ok  	github.com/EyalWorkNow/blackbox/services/control/cmd/bbkasdecide	0.020s
ok  	github.com/EyalWorkNow/blackbox/services/control/cmd/control	17.851s
ok  	github.com/EyalWorkNow/blackbox/services/control/internal/apierr	0.031s
ok  	github.com/EyalWorkNow/blackbox/services/control/internal/auth	0.016s
ok  	github.com/EyalWorkNow/blackbox/services/control/internal/config	0.014s
ok  	github.com/EyalWorkNow/blackbox/services/control/internal/db	30.960s
ok  	github.com/EyalWorkNow/blackbox/services/control/internal/pool	0.013s
```
`make lint` (gofmt, vet, staticcheck), `go vet -tags integration`, `go tool staticcheck -tags integration` and `make test` (-race): clean.
Note: under heavy parallel load (other suites on the same machine) `TestPoolRateLimiterDistributed` once reported limiter timeouts with the 2 s default; the test now uses `PGLimiter.Timeout = 20s` because it checks the global limit, not latency. In production a timeout is an error and the fail-open/closed rule applies.

## What changed
| Item | Status | Tests |
|---|---|---|
| Merge latest DATA-04 and DATA-05; every tracked change through the ledger | INTEGRATION_TESTED | whole suite; `internal/db` suites unchanged and green with pool migrations |
| Tracked changes (grant/guest revoke, member removal, tombstone/restore, retention) run via `Lifecycle.CheckTx` + `OpTx` in the request transaction; audit before the change; failure after the first append = outcome unknown (503) | INTEGRATION_TESTED, mutation M24 | `TestDataPoolE2E` (ledger kinds asserted) |
| Actor membership share-locked for the request (`auth.Load … FOR SHARE OF m`): a removal waits for the acting admin's request and is ordered after its changes in the ledger | ADVERSARIAL_TESTED, M19 | `TestPoolRemovalOrderedAfterInFlightChange` (grant.revoke seq 1 < removal seq 2) |
| Grant creation via DATA-05 `CreateGrantTx` (asset grants; redemption room grants in the same transaction after `Scoper.BindTenant`); abandoned on rollback; pool visibility requires `created_seq IS NOT NULL` | INTEGRATION_TESTED, ADVERSARIAL_TESTED, M25/M26 | `TestPoolGrantWithoutLedgerEntryDenies` |
| **R1**: `pool.redeem_invitation(bytea, boolean, text)` and `pool.subject_tenant_ids()` take no identity; they read a signed, transaction-bound principal assertion (`bb.principal`, `db.Scoper.BindPrincipal`) | ADVERSARIAL_TESTED, M16/M17 | `TestPoolRedeemR1Adversarial` |
| Invitation revocation endpoint, closed rooms refuse redemption | ADVERSARIAL_TESTED, M20/M21 | `TestPoolRedeemR1Adversarial`, `TestPoolConcurrency` |
| Shared rate limiter (`pool.rate_take`, PostgreSQL token bucket, SHA-256 keys; redeem per subject/address, guest per tenant+subject+route, failed auth per address) | INTEGRATION_TESTED (2 processes), M3/M18 | `TestPoolRateLimiterDistributed`, `TestDataPoolE2E` "rate limits" |
| Explicit fail behaviour when the limiter DB is down: redeem and guest access 503 (fail closed), failed-auth limit fails open | INTEGRATION_TESTED, M22/M23 | `TestPoolLimiterFailsClosed` |
| Concurrency and cross-tenant isolation under load | INTEGRATION_TESTED | `TestPoolConcurrency` |

## R1 attacks tried (SQL as `bb_app`, no scope key) — `TestPoolRedeemR1Adversarial`
| Attack | Result |
|---|---|
| Old signatures with identity parameters (`redeem_invitation(…uuid,text,bool,bool…)`, `subject_tenant_ids(uuid)`) | 42883 undefined function |
| No assertion; assertion signed with another key; valid assertion replayed from another transaction; attacker's assertion with the subject swapped to the victim; with the email swapped; step-up bit flipped; expired assertion | 0 rows redeemed, `subject_tenant_ids()` returns 0 tenants, invitation not consumed |
| Authentic assertion of another verified, MFA'd subject with the victim's token | 0 rows, `IDENTITY_MISMATCH` deny event in acme only |
| Victim's assertion without step-up / with unverified email | 0 rows, `STEP_UP_REQUIRED` / `IDENTITY_MISMATCH` |
| Rightful redemption from a transaction scoped to globex | lands in acme only, globex scope restored, no globex membership |
| Used, revoked, closed-room invitation | 0 rows, `INVITATION_USED` / `INVITATION_REVOKED` / `ROOM_CLOSED` |
| Existing `member` redeems | role stays `member`, one membership, the SQL function creates no grant (the API creates exactly `{metadata, view}`); `bb_app` UPDATE of `role` → 42501 |
| Revocation by a non-admin / another tenant's admin; second revoke; revoke of a redeemed invitation | 403 / 404 / 409 / 409 |

## Concurrency (`TestPoolConcurrency`, `TestPoolRateLimiterDistributed`)
- Revoke vs redeem of one invitation, 8 rounds in parallel: always exactly one winner (`200/409` or `404/200`).
- Two invitations for one subject redeemed in parallel: one membership; a 409 loser (unique membership) succeeds on retry.
- Guest revocation while 6 goroutines read the room: no read that started after the revoke returned succeeded.
- 12 goroutines on two tenants creating and listing datasets on shared pooled connections: no foreign row ever listed; final counts match.
- Limiter: burst 40, 180 attempts on one key from two in-process instances (own pools) and a separate OS process, started at the same instant: e.g. `parent instance A allowed 13, B 15, child process 12 (errors 0/0/0)` = 40 total.

## Mutations (`infra/dev/datapool/mutations.py`, all 26 KILLED in one run)
```
M1 guest revoke not ledgered: KILLED            M14 admin check dropped on guest revoke: KILLED
M2 step-up always satisfied: KILLED             M15 redeem leaves its self-signed scope behind (SQL): KILLED
M3 rate limiter never limits: KILLED            M16 R1 principal assertion MAC not checked (SQL): KILLED
M4 no deny audit for mutations: KILLED          M17 R1 principal assertion not bound to the transaction (SQL): KILLED
M5 no deny audit for redemptions (SQL): KILLED  M18 rate limiter per process (key salted per process): KILLED
M6 invitation not single-use (SQL): KILLED      M19 actor membership not share-locked: KILLED
M7 invitation never expires (SQL): KILLED       M20 invitation revocation ignored (SQL): KILLED
M8 no fail-closed authz check: KILLED           M21 closed room not checked (SQL): KILLED
M9 tombstone/restore not applied: KILLED        M22 guest limiter fails open: KILLED
M10 retention floor not set: KILLED             M23 redeem limiter fails open: KILLED
M11 member removal not applied: KILLED          M24 tracked change not applied in the request tx (OpTx skipped): KILLED
M12 SQL ignores step-up (Go still challenges): KILLED  M25 unledgered asset grant counts: KILLED
M13 membership-inactive check dropped (SQL): KILLED    M26 unledgered room grant counts: KILLED
```
Killing tests: M16/M17 → `TestPoolRedeemR1Adversarial` (forged/replayed cases); M18 → `TestPoolRateLimiterDistributed` (manual rerun output: `global limit violated: 80 allowed across instances, burst 40`; restored → PASS); M19 → `TestPoolRemovalOrderedAfterInFlightChange`; M25/M26 → `TestPoolGrantWithoutLedgerEntryDenies`.

## Audit of caller-supplied authorization (task 3)
- `pool.redeem_invitation`, `pool.subject_tenant_ids`: identity parameters removed (R1).
- `pool.authz_ready()`: no parameters. `pool.rate_take`: takes a key (not authorization; residual R6).
- HTTP handlers: tenant only from memberships (`X-BB-Tenant` selects, never adds); actor ids (`created_by`, `asked_by`, `author_id`, `approved_by`, `owner_id`, `revoked_by`) always from the authenticated membership; body `membership_id` of `POST /v1/assets/{id}/grants` is the grantee chosen by an admin and must be an active membership of the same tenant (`bb.stage_grant`, RLS). No handler takes a role or tenant from the body (`decode` rejects unknown fields).
- Core functions with caller-supplied ids (`bb.resolve_subject(issuer, subject)`, `bb.access_allowed(asset, membership, action)`) belong to workstream A and were not changed; both need the tenant scope or are an id mapping only.

## Open / not done (honest list)
- **R1'**: the API process holds the scope key, so a compromised API process can still sign any principal assertion. Needs IdP-token verification by a component that does not share the API's key (SEC/IAM decision).
- MFA: step-up only at redemption; later guest requests need no fresh step-up; no device binding. Room grants do not expire.
- Guest access ends only by guest revocation or membership removal; invitation revocation is a pool table, not a ledger kind (a restore resurrects it until expiry, ≤ 720 h).
- Pool metadata reads trust `bb.grants.created_seq` in the database; a schema-owner write of it is not cross-checked against the ledger (key access via `AccessAllowed` is).
- Address keys: TCP peer, or the forwarded client behind `BLACKBOX_TRUSTED_PROXY_CIDRS` (see review fixes). Clients behind one NAT share a bucket. `pool.rate_take` lets a SQL caller as `bb_app` drain any key (DoS only).
- A failure after the ledger append (response read, COMMIT) is reported as 503 outcome unknown; for a new asset with a retention floor the reconciler then records a conflict for a rolled-back asset.
- Keycloak mode not re-run; CI has not run this branch yet.
