# DATA-03 evidence — transaction boundaries

- Date: 2026-11-29 · Author: Claude (BE)
- Evidence level: **INTEGRATION_TESTED (real PostgreSQL 18.7, local) · AI_REVIEWED: not yet**
- Not yet: HUMAN_REVIEWED → not VERIFIED (OPEN-003). CI run: see PR.
- Acceptance: *Concurrent updates do not lose policy changes.*

## Starting state
`0001_core.sql` had `version` columns on memberships/devices/assets/policies but nothing enforced them; `bb.outbox` existed with `UNIQUE(tenant_id, kind, idem_key)` but no write path; `asset_versions.published_at` could be rewritten.

## Design
| Concern | Mechanism | File |
|---|---|---|
| Lost update | Go CAS `UPDATE … WHERE version=$expected SET version=$expected+1`; 0 rows → `ErrConflict` (stale) or `ErrNotFound` (absent / foreign tenant — indistinguishable by design) | `tx.go` `UpdatePolicy` |
| Blind / skipping writes | Trigger `version_guard`: every UPDATE must set `version = OLD.version + 1`, else SQLSTATE 40001 (retryable) | `0002_concurrency.sql` |
| State change + event atomic | Outbox row written in the same tenant-scoped transaction; tenant taken from `bb.current_tenant()`, never caller input | `tx.go` `Enqueue` |
| Retry safety | `ON CONFLICT (tenant_id, kind, idem_key) DO NOTHING`; idem key = `policy_id:version` / `version_id` | `tx.go` |
| Publication | Once only (`published_at IS NULL`), bumps asset version (serializes per asset), emits `version.published` | `tx.go` `PublishVersion` |
| Published content | Trigger `published_guard`: after publication only `scan_state` may change (late quarantine), else 55000 | `0002_concurrency.sql` |

Isolation level: READ COMMITTED (PG default). The CAS row lock makes a concurrent second writer re-evaluate `version=$expected` after the first commits → 0 rows → conflict. No SERIALIZABLE needed for single-row edits.

## Commands and results
```
$ make integration
ok  github.com/EyalWorkNow/blackbox/services/control/internal/db  1.075s
$ go test -v -count=3 -tags integration -run TestTransactionBoundaries ./services/control/internal/db
40 edits, 181 conflicts retried   # 8 writers × 5 edits on ONE policy row
40 edits, 168 conflicts retried
40 edits, 181 conflicts retried
ok
$ make ci        # gofmt, vet, staticcheck, -race unit tests, govulncheck, smoke
No vulnerabilities found. smoke OK
```
Tests (`concurrency_integration_test.go`): deterministic interleave (2 txs, same version → second `ErrConflict`, no event) · 8×5 concurrent writers, every edit present, version = start+40, exactly 40 events · rollback discards change+event · foreign policy → `ErrNotFound`, untouched · blind/+2/reset writes on all 4 versioned tables → 40001 · 4 concurrent publishers → exactly 1 win, 1 event · 4 mutations of a published version → 55000, quarantine allowed · duplicate idem key → 1 row.

## Mutation checks (each reverted)
```
== M1 CAS removed (blind version+1)
  stale writer: want ErrConflict, got <nil>
  lost edit w0-e0 / lost edit w0-e1 …
== M2 version trigger not installed
  … SET document='{"blind":true}': want 40001, got ""   (+3 more)
== M3 publish-once guard removed
  wins=1 conflicts=0, want 1/3
== M4 published-immutability trigger removed
  … SET sha256=…: want 55000, got ""   (+3 more)
== restored → ok
```
Existing DATA-01/02 tests updated: asset UPDATEs that must succeed or must reach RLS / legal-hold checks now bump `version`, so they still fail only for the reason they test.

## Review checklist
- Concurrency: covered above. Retry: callers loop on `ErrConflict` / 40001; outbox idempotent. Cancellation: `pgx.BeginFunc` rolls back on ctx cancel.
- Observability: outbox events carry ids + version only, no policy document (privacy). Upgrade: forward-only migration, additive triggers.
- Trust boundary: none new; all paths run under the signed tenant scope.

## Residual risk / downstream
- A writer that deliberately does `SET version = version + 1` without CAS still passes the trigger → lost update possible. Only `db.UpdatePolicy` is sanctioned; future generic edit helpers (memberships/devices/assets) must use the same CAS. Candidate lint rule later.
- Outbox *consumer* (lease, attempts, done_at) not built — INGEST-04 / AUDIT-02.
- Publication does not yet check scan_state / ingestion mode — INGEST-01/03. Out-of-order seq publication — STORAGE-03.
