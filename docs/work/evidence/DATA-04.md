# DATA-04 evidence: deletion lifecycle and restore reconciliation

- Date: 2026-11-29 · Author: Claude (BE, workstream A) · Branch `data-04-deletion-lifecycle` (stacked on PR #5)
- Evidence level: **INTEGRATION_TESTED (local: PostgreSQL 18.7 + RustFS 1.0.6 versioned bucket; CI: see PR)**. AI_REVIEWED: not yet. Not HUMAN_REVIEWED, so not VERIFIED (OPEN-003).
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
