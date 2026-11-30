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
