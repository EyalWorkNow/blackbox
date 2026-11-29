# DATA-04 evidence: deletion lifecycle and restore reconciliation

- Date: 2026-11-29 · Author: Claude (BE, workstream A) · Branch `data-04-deletion-lifecycle` (stacked on PR #5)
- Evidence level: **INTEGRATION_TESTED (local: PostgreSQL 18.7 + RustFS 1.0.6 versioned bucket; CI: see PR) · AI_REVIEWED round 1: 2 High + 7 Medium fixed, redesigned (ledger receipts)**. Not HUMAN_REVIEWED, so not VERIFIED (OPEN-003).
- Acceptance: *Legal hold blocks purge, and restore does not resurrect revoked access.* Design and limits: `docs/security/deletion-lifecycle.md`.

## Commands
```
make integration          # PG 18.7 + RustFS 1.0.6 on loopback; all packages
make integration IT_ARGS="-v -run 'TestRestoreReconciliation|TestDeletionLifecycle|TestTenantOffboarding'"
```
## Observed output (verbatim, 2026-11-29)
```
lifecycle_integration_test.go:311: 15 races: hold won 4, purge won 11, never both
--- PASS: TestDeletionLifecycle (3.59s)
    decisions_fail_closed_until_reconciled · soft_delete_and_restore · retention_blocks_deletion ·
    legal_hold_blocks_purge;_release_is_privileged · concurrent_legal_hold_and_purge:_never_both ·
    concurrent_delete_and_restore_converge_and_match_the_ledger ·
    purge_deletes_every_stored_version;_interrupted_purge_resumes;_idempotent   (all PASS)
--- PASS: TestTenantOffboarding (2.14s)
restored DB (its own authz_state says 'reconciled 1s ago'): decisions fail closed — fingerprint changed
ledger unreachable: reconcile refused (… database "no_such_ledger_db" does not exist …); decisions closed
different ledger: reconcile refused (reconcile: database was reconciled against a different ledger); decisions closed
tampered ledger (superuser edited an entry): reconcile refused (ledger: hash chain broken at seq 6); decisions closed
reconciled 8 ledger entries (seq 0→8), conflicts []
ledger rolled back (older than the database): reconcile refused (ledger: entry missing … seq 8); decisions closed
--- PASS: TestRestoreReconciliation (4.68s)
ok  github.com/EyalWorkNow/blackbox/services/control/internal/db  10.423s
```
How the restore is real: the backup is a full copy of the database (`CREATE DATABASE … TEMPLATE`) taken mid-test. After later revocations, deletions, a hold and a full S3 purge, the live database is renamed away and the backup renamed into its place. The running pools reconnect to it unaware.

## Mutation checks (each reverted; suite re-run per mutation)
| # | Mutation | Result |
|---|---|---|
| M14 | fingerprint check removed from `authz_ready` | `restored database answered a decision before reconciliation` |
| M15 | reconciler skips `grant.revoked` | `RESURRECTED: revoked grant allowed after restore` |
| M16 | ledger append skipped (DB-only revocation) | ledger assertions fail; tampered-ledger case not detected |
| M17 | legal-hold check removed from `begin_purge` | still blocked by the second layer (CHECK `assets_no_hold_while_purging`): wrong error type, 3 tests fail |
| M18 | S3 delete removes only the latest version | `3 versions/markers still stored after purge` |
| M19 | `purge_target` / `confirm` ignore lifecycle | still blocked by the second layer (transition trigger `active -> purged`): test fails |
| M20 | ledger hash verification removed | `tampered ledger … reconcile must fail … got <nil>` (first attempt did not compile; re-run) |
| M21 | restore allowed after purge started | still blocked by the second layer (transition trigger): test fails |
| M22 | integrity failure does not close decisions immediately | `ledger rolled back … decisions not closed` |

M17, M19 and M21 show defence in depth: removing the function check alone does not open the hole.
**Not mutation-tested:** the reconciler's `LOCK TABLE bb.assets` (it guards a race between reconcile and a concurrent lifecycle change; no deterministic test yet). That is recorded as a gap.

## Changes to existing tests
- Asset UPDATE paths: the app no longer has column privilege on `lifecycle`, so expectations accept 42501.
- The catalog tripwire now counts the new `authz_state` table, and checks that the app cannot read it.

## Residual risk
See `deletion-lifecycle.md` §4 limits and §6. Main items:
- A same-fingerprint disk-snapshot restore is bounded by `max_staleness`, not detected instantly.
- Per-object crypto-erasure is not available in the TDF profile.
- There is no cross-tenant purge scheduler.
- A compromised app can mark objects deleted that still exist (an orphan, not exposure).
- The ledger needs separate infrastructure in production (INFRA).

## AI review round 1 → redesign (ledger receipts)
| Finding | Sev | Fix | Test (TestLifecycleReviewRound1 unless named) | Mutation |
|---|---|---|---|---|
| Commit fails after append: a phantom restore or hold release is applied by the reconciler | High | `ErrOutcomeUnknown`; every request appends; per-target seq order → the next contrary request wins | `H1 phantom restore is superseded` | — |
| bb_app could change lifecycle, hold, retention, expiry, status or state without a ledger entry | High | all tracked changes only via `bb.apply_entry` + HMAC receipt; app UPDATE privileges revoked | `TestSecuritySensitiveUpdates/app_has_no_direct_path`, `H2 …` (forged, altered-seq, cross-tenant and replayed receipts) | R1 order check off → old receipt re-applied; R2 MAC off → forged accepted; R3 app UPDATE legal_hold → accepted |
| Reconciler collapse reordered offboarding after asset entries | Med | replay strictly in seq order; offboarding stamps every target it touched | `M3 offboarding is not undone…` | R4 survived alone (tenant-state check is a second layer); stamp + tenant check removed together → `offboarded tenant has a active asset` |
| Replay lost the tombstone window and the retention re-check | Med | replay = the same `apply_kind` as live, evaluated at entry time | shared code path (no separate test) | — |
| Non-canonical UUID poisons the ledger forever | Med | the ledger DB canonicalizes ids inside `ledger_append`; Go reads values back | `M5 …` | not expressible (cast enforced by the DB) |
| Versions can be inserted on non-active assets | Med | `version_insert_guard` (FOR SHARE, all roles) | `M6 …` | R6 guard off → accepted |
| LOCK TABLE could deadlock / stall | Med | table lock removed; row locks + seq order; `lock_timeout` 5 s | concurrency tests | — |
| S3 keys not namespaced per tenant | Med | storage key `<tenant>/<object_key>` from the DB under RLS | `M8 …` | not expressible (RLS hides foreign rows from the definer) |
| Unkeyed chain; writer = owner; ledger_id pinned on first use | Med | HMAC with an owner-only key; writer only EXECUTE `ledger_append` + SELECT; `LedgerID` configured | `tampered ledger`, `different ledger` | earlier M20 (verification off → tamper accepted) |
| S3 stray delete markers; verify ignored markers/pagination | Low | no version-less DELETE; paginated verify incl. markers | purge test (0 versions/markers) | earlier M18 |
| Restore test could pass vacuously | Low | asserts the restored DB still holds the grant as active before reconcile | `TestRestoreReconciliation` | R7 reconciler skips grant.revoke → `RESURRECTED: revoked grant allowed after restore` |
| Hold race test accepted any error | Low | requires `ErrWrongState` | race test | — |

Post-redesign run: `make integration` → `ok github.com/EyalWorkNow/blackbox/services/control/internal/db 11.573s` (all packages ok).

## Freshness requirement (master directive §9) → online revocation authority
Design and matrix: `docs/security/revocation-recovery.md`.
```
$ make integration IT_ARGS="-v -run 'TestRevocationAuthority'"
restored DB alone: ALLOW (fingerprint unchanged, reconciled recently) — the pre-authority 60 s gap
with the online revocation authority: DENY
306 decisions started after revocation returned: 0 released a key
KNOWN LIMITATION reproduced: joint rollback of DB+ledger resurrects the revoked grant (needs an external anchor)
--- PASS: TestRevocationAuthority (1.74s)   (6 subtests)
```
Mutations:
- **R8** (authority not consulted) → `RESURRECTED: key release allowed after same-database restore`, plus the partial-restore and phantom cases.
- **R9** (grant.revoke fact ignored) → `TestLedgerPermits: grant revoked: got true want false`.

Full suite after the change: `ok …/internal/db 25.166s`, and `make ci` green.

## Multi-tenant purge scheduler
`make integration IT_ARGS="-run TestPurgeScheduler"` → ok. The test covers:
- 2 due assets across 2 tenants are started.
- Held, not-due and live assets are untouched.
- Dry run changes nothing.
- `Max=1` caps a run.
- A second run is a no-op.
- A hold placed after listing is honoured by the database.

The listing role is refused (42501) on: other columns, other tables, UPDATE, the ledger key, and `apply_entry`.

Mutations:
- **R10** (full SELECT for the role) → `SELECT owner_id … want 42501, got ""`.
- **R11** (guard not widened) → `due=[]`.

## AI review round 2 (revocation authority + scheduler)
See `docs/security/revocation-recovery.md` §6:
- 2 High, 2 Med and 2 Low reported.
- H1 verified as a DoS, not a forgery. H2 was a real fail-open. Both are fixed, with tests and mutations.
- M1 is out of model (RR-1) and documented.

Suite: `ok …/internal/db 26.785s`. `make ci` green.
