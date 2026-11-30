# DATA-06 evidence: membership creation is ledgered (fixes DATA-05 F2(a))

- Date: 2026-11-30 · Author: Claude (workstream A1) · Branch `sec/membership-binding` (based on main 42c0448)
- Evidence level: **ADVERSARIAL_TESTED** (local: PostgreSQL 18.7 + RustFS 1.0.6). Not AI_REVIEWED yet (an independent reviewer audits the PR). Not HUMAN_REVIEWED.
- Finding: DATA-05 review F2(a) (`revocation-recovery.md` §7.3 item 10, `data-guarantees.md` §3a). A grant's ledger digest bound the grantee's (issuer, subject) as read from the main DB at grant creation. A DBA who re-pointed a membership (or edited `bb.subjects`) **before** an admin created the grant got the grant bound to the attacker's identity.
- Acceptance: *A membership re-pointed, a subject edited, a membership row forged or a role escalated directly in the main database never authorizes a key release; memberships are created only through a ledger entry bound to the person.*
- Design and limits: `docs/security/revocation-recovery.md` §7.8. Guarantees: `docs/security/data-guarantees.md` §3b.

## What changed
- `migrations/0009_membership_ledger.sql`:
  - `bb.memberships.created_seq` (NULL = pending) and `staged_xact`; an INSERT trigger makes every new row pending, for every role;
  - revocation guard: `subject_id`, `role`, `staged_xact` immutable, `created_seq` write-once;
  - `bb.membership_digest` / `bb.membership_row_digest`; `bb.stage_membership(issuer, subject, role, display_name)`;
  - `bb.apply_kind` extended (0006 version renamed `apply_kind_0006`): `membership.create`, `membership.adopt`, `tenant.membership_adoption_close`;
  - `bb.membership_legacy_ids` (filled once, unwritable); `tenants.membership_adoption_closed_seq` (one-shot);
  - `bb.stage_grant` refuses a pending membership; `bb.access_allowed` requires the membership's `created_seq`.
- `db.go`: `bb_app` loses INSERT on `bb.memberships`; EXECUTE on `bb.stage_membership`.
- `lifecycle.go`: `MembershipSpec`, `CreateMembership[Tx]`, `LedgerStagedMembershipTx`, `AbandonMembership`, `AdoptMembership`, `CloseMembershipAdoption`, `membershipDigest`; `AdoptGrant` shares one `adopt` helper; `accessAllowed` computes the membership digest (token identity for `AccessAllowedAs`); `ledgerPermits` requires exactly one matching membership creation.
- `ledger.go`: kinds `membership.create`, `membership.adopt`, `tenant.membership_adoption_close`. No ledger schema or format change.
- Callers migrated: POOL invitation redemption (`pool/invitations.go`: the guest membership inserted by `pool.redeem_invitation` is ledgered with the verified token identity before the room grant; abandoned on failure); `bbkasdecide bootstrap`; `infra/dev/datapool/provision.sh` (new `control member-create`); test fixtures (`setupLifecycle` adopts the seeded memberships; pool e2e `provision`/`addMember` use `CreateMembership[Tx]`).

## Step 1: the regression test fails on vulnerable main (commit df0f70e, before the fix)
```
=== RUN   TestMembershipRepointBeforeGrant
    membership_integration_test.go:55: membership re-pointed before grant creation: DB alone ALLOW → AccessAllowedAs(attacker) allowed=true err=<nil>
    membership_integration_test.go:57: F2(a): membership re-pointed BEFORE grant creation: AccessAllowedAs(attacker) ALLOW
--- FAIL: TestMembershipRepointBeforeGrant (30.39s)
```
## With the fix (9d9810a)
```
    membership_integration_test.go:74: membership re-pointed before grant creation: DB alone ALLOW → AccessAllowedAs(attacker) allowed=false err=<nil>
--- PASS: TestMembershipRepointBeforeGrant (51.92s)
```
(The only change to the test between the two commits is its helper: on main it inserted the membership directly, after the fix it calls `CreateMembership`, because a direct insert is now refused.)

## Other tests (observed, 2026-11-30)
```
bb.subjects edited before grant creation: DB alone ALLOW → AccessAllowedAs(attacker) DENY, AccessAllowed DENY
membership row forged (created_seq set) + legit grant: DB alone ALLOW → decision DENY (no membership.create)
role escalated by the DBA: DB alone ALLOW → decision DENY
tenant-B row with tenant A's membership id: DB alone ALLOW → DENY (A's fact is foreign to B)
--- PASS: TestMembershipTampering
--- PASS: TestMembershipLifecycle (create · direct writes · refusals before the ledger · cross-tenant · stale receipt · outcome unknown · caller rollback · isolation levels · races)
create vs offboard: map[refused (tenant not active):4]
window reopened in the DB by the superuser + adoption: DB alone ALLOW → decision DENY
--- PASS: TestMembershipAdoption
0009 on a populated DB: existing membership legacy and pending, later insert not legacy; set unwritable even for the superuser (triggers on)
--- PASS: TestMembershipLegacyMigration
--- PASS: TestLedgerPermits · TestLedgerPermitsClock · TestMembershipDigest · TestGrantDigest
```

## Mutation checks (each applied in a separate worktree, diff shown, suite re-run, reverted)
| # | Mutation | Result |
|---|---|---|
| M1 | membership requirement removed from `ledgerPermits` (`if false {`) | **killed**: `TestMembershipRepointBeforeGrant`: `AccessAllowedAs(attacker) allowed=true` → FAIL; `TestMembershipTampering` 3 subtests FAIL (edited subject, forged membership, role escalation); `TestLedgerPermits` 6 cases `got true want false` |
| M2 | `bb_app` INSERT on `bb.memberships` restored | **killed**: `app INSERT into bb.memberships: want 42501, got <nil>` |
| M3 | `subject_id` updatable (removed from the 0009 guard **and** the 0100 POOL freeze trigger) | **killed**: `owner re-points subject_id: want 42501, got <nil>`. The ledger layer still holds: `TestMembershipRepointBeforeGrant` PASSES under M3 (`allowed=false`) |
| M4 | staging-transaction check removed from `apply_kind` | **killed**: `membership.create for a row staged elsewhere must be refused` |
| M5 | `stage_grant` pending-membership check removed | **killed**: `TestMembershipLifecycle/direct_writes…` FAIL |
| M6 | Go check that the staged row names the requested person removed | **survives**: `apply_kind` compares the row's digest with the Go digest of the intended person and refuses. A redundant layer, recorded as such |

First runs of M3 and M4 survived because of test weaknesses (the direct UPDATE did not bump `version`, so the version CAS trigger refused it, not the guard; the create case used a wrong digest). The tests were sharpened in 9f40369 and both mutations re-run: killed.

## Commands
```
make lint && make test
make integration IT=bb-a1-it IT_PG_PORT=57301 IT_S3_PORT=57302 IT_BAO_PORT=57303 IT_ARGS='-timeout 120m'
go test -count=1 -tags integration -timeout 40m -run 'TestMembership|TestLedgerPermits' -v ./services/control/internal/db/
BB_ENT_NAME=bb-a1 BB_ENT_PORT_BASE=573 BB_ENT_WAIT_ITER=600 make ent-demo
```

## Full runs (head ee385f3, host load average ~70 on 8 cores)
```
make lint                → gofmt/vet/staticcheck clean (also vet + staticcheck with -tags integration)
make test                → all packages ok
make integration IT=bb-a1-it IT_PG_PORT=57301 IT_S3_PORT=57302 IT_BAO_PORT=57303 IT_ARGS='-timeout 120m'
ok  …/services/control/cmd/bbkasdecide        0.029s
ok  …/services/control/cmd/control            625.187s
ok  …/services/control/internal/db            1114.957s
ok  …/packages/contracts, prototypes/vault, internal/{apierr,auth,checkpoint,config,kascap,pool}, services/secretsbroker
FAIL …/services/control/internal/supervisor   TestPGExpiryUsesDatabaseClock: register capability: supervisor: denied: capability expiry out of range
FAIL …/services/sandbox                       TestSandboxMutations: 1 mutation row(s) did not behave as expected
```
The two failures are in packages this branch does not touch (no diff under `internal/supervisor`, `services/sandbox`; neither reads memberships). The supervisor test issues a 1-second capability and is timing-sensitive under load; the sandbox row differed between two runs (8 rows wrong, then 1). Recorded as environmental, **not** re-verified on main by me.

**`make ent-demo` did NOT pass** (`BB_ENT_NAME=bb-a1 BB_ENT_PORT_BASE=573 BB_ENT_WAIT_ITER=600`), and both failures were environmental:
- Run 1 stopped in Keycloak provisioning: `keycloak admin call failed: HTTP 401 (client in bb-other)`. The master-realm admin token expired during slow provisioning.
- Run 2 came up. `bbkasdecide bootstrap` ran: it now creates the seed memberships with `CreateMembershipTx` and then the grants, and the stack proceeded past it. Steps 0 and T passed, then the run failed at `[P2] could not obtain a code … Client.Timeout exceeded while awaiting headers` (Keycloak authorization endpoint, before any membership- or grant-dependent step).
- The key-release steps of the demo were therefore not exercised on this branch. Their Go side is covered by `go test ./services/control/cmd/bbkasdecide` and by the db integration suite.

An earlier full run (before ee385f3) had BB503 staleness failures under the same load, plus three real fixture interactions fixed in ee385f3 (`TestTenantIsolation` error precedence, `TestGrantReviewR1/F1` forged-ledger control, `TestGrantReviewR1/F4` extra tenant) and the `TestDataPoolE2E` ledger-history expectation. `TestDeletionLifecycle/concurrent_legal_hold_and_purge` failed once in a partial rerun and passed in the next (the flake already recorded in DATA-05 evidence).

## Changes to existing tests
- `setupLifecycle` marks the seeded owner membership legacy and adopts it (`AdoptMembership`) before adopting the seeded grant, the same pattern DATA-05 used for grants.
- Helpers that inserted memberships directly (`newMember`, `TestGrantReviewR1.member`, `TestRevocationDeniesImmediately` second user) call `CreateMembership`.
- `TestTenantIsolation` catalog tripwire: `bb.membership_legacy_ids` added to the no-app-access tables (count +1).
- `TestLedgerPermits`: every existing case gets a matching membership creation first (otherwise all would deny for the new reason); 13 new membership cases.
- POOL e2e fixtures (`provision`, `addMember`) create memberships through the ledger; `TestDataPoolE2E` expects a removed guest's ledger history to be `membership.create:<digest>, membership.status:removed` (was only the removal).
- `TestGrantReviewR1/F1`: the attacker-controlled ledger also forges the membership's creation, so the pre-fix control still ALLOWS (the forgery must cover every fact the decision needs).
- `TestGrantReviewR1/F4 close`: the extra seeded tenant's owner membership is adopted, like `setupLifecycle`.
No case was removed or weakened.

## Personal data
personal-data pre-commit check: clean (run before each commit, blocking).

## Not done / open
- Ledger writer credential + DB write access can still append a matching `membership.create` (trust root, as DATA-05).
- `AdoptMembership` binds the identity the DB reports at adoption time; adopt a reviewed list then close the window.
- No ledgered role change exists; a role edit denies (fail closed).
- A membership created after a backup is lost on restore (fail closed), like grants.
- `display_name` is not bound.

## Independent review round 1 (PR #33 at efffb07) → fixes
The core F2(a) fix was confirmed. Each fix below has a test that fails without it.

| Finding | Fix | Test | Mutation (applied in a separate worktree, run, reverted) |
|---|---|---|---|
| 1 HIGH: a forged, pending or DBA-escalated membership still had full API authority, and what it created was ledgered as legitimate | `auth.Load` requires `created_seq`. Every pool tenant request runs `Lifecycle.VerifyActorTx` (online `TargetState` with the state key; `memberPermits` over the token identity and the current role). control needs `BLACKBOX_LEDGER_STATE_KEY_FILE`; `ledger-init` installs the state key | `TestActorMustBeLedgered` (committed **failing** first, 8759d20), `TestVerifyActor` | R1a actor check removed → forged owner and escalated member get `201`, FAIL. R1b `created_seq` filter in `auth.Load` removed → **survives** (VerifyActorTx also refuses pending rows: redundant layer). R1c `memberPermits` dropped from `ledgerPermits` → regression test + 6 unit cases FAIL |
| 2 MED: upgrade meant a total outage with no tooling | `control adopt -kind membership\|grant -tenant -list` and `control close-adoption`; new tenants close both windows at provisioning (`provision.sh`, `bbkasdecide bootstrap`); legacy guest re-redeem → `409 CONFLICT`; runbook `docs/ops/upgrade-adoption.md` | `TestLegacyAdoptionTooling` | — |
| 3 MED: abandoning after a lost reply locked a committed member out | `resolveLostMembership`: committed row → success; absent row → abandon; unclear → not abandoned | `TestVerifyActor/lost_commit…` | R3 always abandon → FAIL |
| 4 LOW: redemption did not check the staged role | `LedgerStagedMembershipTx(…, "guest")` | `TestVerifyActor/staged_guest…` | R4 → FAIL |
| 5 LOW: an existing membership was not checked against the token | `VerifyActorTx` for existing memberships in redemption | same | R5 → FAIL |
| 6 tests | regression test asserts `err == nil` and has a positive control; known-answer vector `btwf47hluid3vjc4n2lb6mytj436k7u2` (Go, SQL, and an independent Python computation) | `TestMembershipRepointBeforeGrant`, `TestMembershipDigest`, `TestMembershipLifecycle` | — |
| 7 info | 0009 refuses a non-UTF8 database | — | — |

Regression test before the fix (8759d20, raw):
```
pool_actor_integration_test.go:70: got 201 {"id":"03fa8b31-…","asset_id":"03af264b-…","membership_id":"23eed862-…","actions":["view"],…}   (forged owner grants)
pool_actor_integration_test.go:76: got 200 {"items":[…]}                                                                    (pending owner reads)
pool_actor_integration_test.go:85: got 201 {"id":"69b5d2fc-…",…}                                                              (escalated member grants)
--- FAIL: TestActorMustBeLedgered (9.88s)
```
After (e1c67d6):
```
--- PASS: TestActorMustBeLedgered (8.73s)
control adopt: adopted membership aaf13e56-… (change)
control close-adoption: membership adoption closed for tenant c348b0d4-… (change)
--- PASS: TestLegacyAdoptionTooling (5.21s)
--- PASS: TestVerifyActor (11.18s)
--- PASS: TestMembershipRepointBeforeGrant · TestMembershipTampering · TestMembershipLifecycle (create vs offboard: created first, removed by offboarding:2 refused:2) · TestMembershipAdoption · TestMembershipLegacyMigration
ok  …/cmd/control 73.214s (incl. TestDataPoolE2E) · ok …/internal/db 55.232s
```

**For D (web app):** the API shape is unchanged. Behaviour changes:
- a membership that is not ledgered gets `403 ACCESS_DENIED` on every tenant route;
- the control server needs `BLACKBOX_LEDGER_STATE_KEY_FILE`, and the ledger needs the state key (`control ledger-init` now requires it).

Full runs at 36a95d8 (review round 1):
```
make lint → clean (staticcheck also with -tags integration) · make test → 14 packages ok
make integration IT=bb-a1-it IT_PG_PORT=57301 IT_S3_PORT=57302 IT_BAO_PORT=57303 IT_ARGS='-timeout 120m'
ok cmd/bbkasdecide · ok cmd/control 326.8s · ok internal/db 540.1s · ok internal/supervisor 138.2s · ok services/sandbox 592.7s · ok (all others)
rc=0
```
`make ent-demo` (`BB_ENT_NAME=bb-a1 BB_ENT_PORT_BASE=573 BB_ENT_WAIT_ITER=600`) did **not** pass again. Keycloak never came up (`curl: (35) … SSL_ERROR_SYSCALL in connection to localhost:57380` → `ent-demo: stack failed to start`; load average 25–33). That makes three Keycloak-side failures, and no demo step has run. It still needs a run on a quieter host.

## Re-review (PR #33 at e7c9d0a) → round 2
Findings 1, 2, 4, 5, 6 and 7 were confirmed fixed. `origin/main` (#28 registry) was merged first (18c81c9; registry add/add conflict resolved on main's text with the A1 entries re-applied).

| Finding | Fix | Test | Mutation (applied, run, reverted) |
|---|---|---|---|
| 3: the redemption path abandoned on any error after appending, including a COMMIT whose reply was lost; the visibility check had an in-doubt race | The xid is captured before any append. `Lifecycle.SettleLost` uses `pg_xact_status(xid)`: committed → success; aborted → abandon; in progress → bounded wait (15 s); unknown → NOT abandoned. Used by `CreateMembership` and the redemption path | `TestVerifyActor/lost_commit…`: committed, aborted, in-flight commit (settles after waiting), unknown | R2a committed treated as aborted → `committed transaction must settle to success: … abandoned` FAIL. R2c no wait → `in-flight commit must settle to success after waiting: … still in progress after 0s` FAIL. R2d unknown → abandon → `unknown outcome must not abandon` FAIL |
| LOW: no anchor in the actor check | `VerifyActorTx` snapshots before `TargetState` and verifies after, like `accessAllowed`. The Data Pool server requires `BLACKBOX_ROLLBACK_ANCHOR=disabled-dev-only` (no anchor wiring in control yet; same rule as `control reconcile`) | `TestVerifyActor/anchor…` | R2b both anchor blocks skipped → `no anchor configured: want ErrAuthzPending/ErrAnchor, got <nil>` FAIL. (A weaker variant that only skipped the nil check survived, because the zero snapshot then fails `Verify`: still fail-closed) |
| LOW: docs | Availability coupling (ledger down → every tenant request 503) and the known-kind allowlist (a new tenant/membership-targeted kind denies until added) in revocation-recovery §7.8, data-guarantees §3b, registry §4/§5/§6 | — | — |

**Not covered by a mutation-killing test:** the redemption handler's call site of `SettleLost`. Simulating a COMMIT that succeeds with its reply lost, at the HTTP level, needs a network fault injector. The settling logic itself is covered.

Full run after round 2 (`make integration IT=bb-a1-it … IT_ARGS='-timeout 120m'`, load average ~17–23):
- **Passed:** bbkasdecide, checkpoint, config, kascap, pool, secretsbroker, contracts, vault.
- **Failed, then passed on re-run** (`ok internal/db 49.6s`, `ok cmd/control 141.6s`):
  - `internal/db` `TestGrantReviewR1/F4 close`: BB503 staleness. The subtest now reconciles (`l.fresh`) before its control decision.
  - `cmd/control` `TestDataPoolE2E/rate limits`: the time-based bucket refilled while the burst was being consumed under load (`got 404`, want 429). Not touched by this branch; passed in every earlier full run.
- **Failed, package not touched by this branch:** `internal/supervisor` `TestPGRevokeAllOrderedByLockNotTxStart` and `services/sandbox` `TestSandboxMutations`. Both passed in the full run at 36a95d8; recorded as environmental, not re-run.
- `make ent-demo` was not re-run this round: three earlier attempts failed on Keycloak start-up under load.

Anchor coordination: `VerifyActorTx` uses `l.Anchor` exactly like `accessAllowed`, and a nil Anchor without `DisableAnchor` denies. `control serve` sets `DisableAnchor` only behind `BLACKBOX_ROLLBACK_ANCHOR=disabled-dev-only`. Once #30 wires the reader Anchor into control's Lifecycle, that opt-out goes and every Data Pool request is anchored.

## Merge with main ee0cf79 (#35 env fail-safe, #30 anchor wiring), 74bd093
Conflicts were resolved by keeping both sides:
- `control serve` gets #30's `anchorwire` reader Anchor in its Lifecycle (`Anchor: an, DisableAnchor: off`) together with A1's ledger state key. A1's own `BLACKBOX_ROLLBACK_ANCHOR=disabled-dev-only` gate and config field were removed: #30's loader is now the single source.
- `control` command dispatch: A1's `adopt`, `close-adoption` and `member-create`, plus #30's `anchor-bootstrap`.
- `up.sh`: #30's `$N`/`$P` naming and anchor environment, plus A1's state key. `provision.sh` `member-create` now uses `$BB_POOL_PORT_BASE`.

Results:
```
make lint → clean (staticcheck also -tags integration) · make test → 17 packages ok
make integration IT=bb-a1-it IT_PG_PORT=57301 IT_S3_PORT=57302 IT_BAO_PORT=57303 IT_ARGS='-timeout 120m'
ok cmd/bbidissuer · ok cmd/bbkasdecide · ok cmd/control 86.6s · ok internal/anchorwire · ok internal/checkpoint · ok internal/db 175.3s
ok internal/supervisor 46.2s · ok secretsbroker · ok (all other control packages, contracts, vault)
FAIL services/sandbox TestValidateBinary
go test -tags integration ./services/sandbox/ → ok 84.4s
```
The sandbox failure was an artifact of the run setup. The host disk was full, so GOTMPDIR pointed at the external volume, and that volume's root is group-writable without the sticky bit, which the test's binary check refuses. With the system temp directory it passes: integration `ok 84.4s`, and `make test` 17 packages ok.
