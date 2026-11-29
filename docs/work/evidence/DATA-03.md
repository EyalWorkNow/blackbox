# DATA-03 evidence — transaction boundaries

- Date: 2026-11-29 · Author: Claude (BE)
- Evidence level: **INTEGRATION_TESTED (real PostgreSQL 18.7, local) · AI_REVIEWED round 1 (7 findings fixed)**
- Not yet: HUMAN_REVIEWED → not VERIFIED (OPEN-003). CI run: see PR.
- Acceptance: *Concurrent updates do not lose policy changes.*

## Starting state
`0001_core.sql` had `version` columns on memberships/devices/assets/policies but nothing enforced them; `bb.outbox` existed with `UNIQUE(tenant_id, kind, idem_key)` but no write path; `asset_versions.published_at` could be rewritten.

## Design (after AI review round 1)
| Concern | Mechanism | Where |
|---|---|---|
| Lost update on policies | `bb_app` has **no UPDATE on `bb.policies`**. Only write path: `bb.update_policy(id, expected, doc)` SECURITY DEFINER = CAS `WHERE version=expected`, `SET version=expected+1` | `0002_concurrency.sql`, `db.go` grants |
| Stale vs absent | BB409 → `ErrConflict`; BB404 → `ErrNotFound` (foreign row looks absent: RLS applies inside the function) | `tx.go` `mapErr` |
| Version discipline, all roles | Trigger `version_guard` on memberships/devices/assets/policies: UPDATE must set `version = OLD.version+1`, else 40001 | migration |
| Change + event atomic | Outbox row inserted inside the same function / transaction; tenant from `bb.current_tenant()` | migration |
| Event never silently dropped | Function outbox inserts are plain INSERT (unique key collision = error). Generic `Enqueue`: same key+payload = no-op, same key+different payload = `ErrIdemMismatch` | `tx.go` |
| Publication | `bb_app` may UPDATE only `asset_versions.scan_state` and cannot INSERT `published_at`. Only path: `bb.publish_version(id)`: row lock, once (BB409), only `clean`/`opaque_unscanned` (BB422 → `ErrNotPublishable`), bumps asset version, emits `version.published` | migration, `db.go` |
| Published content | Trigger `asset_version_guard`: after publication only `scan_state` may change (55000, also for the owner); quarantine is terminal except for the owner (42501) | migration |

Isolation level: READ COMMITTED. The CAS row lock makes a concurrent second writer re-check `version=expected` after the first commits → 0 rows → BB409. Publication takes `FOR UPDATE` on the version row and then the asset row, always in that order (no deadlock between publishers).

## AI review round 1 → fixes
| Finding | Sev | Fix | Test |
|---|---|---|---|
| Blind `SET version=version+1` passes the trigger → lost update | Med | app UPDATE on policies revoked; SECURITY DEFINER CAS function | `app cannot write policies around the CAS` |
| Direct `SET published_at` / INSERT pre-published skips event and asset bump | Med | column-level grants (INSERT without published_at, UPDATE scan_state only) | `app cannot publish around the function` |
| Pending/quarantined version publishable | Med | BB422 check | `pending and quarantined versions are not publishable` |
| Quarantine overwritten by late "clean" | Low/Med | quarantine terminal except owner | `app released quarantine` |
| `ON CONFLICT DO NOTHING` drops a different payload silently | Low/Med | `ErrIdemMismatch`; function inserts fail loudly | `outbox idempotency key` (+ per-tenant key) |
| Owner also hits version guard | Low | intended: backfills must bump version; owner can still DISABLE TRIGGER (privileged, not tamper-evident; AUDIT later) | `version guard holds for every role` |
| Tests: uncapped retry on any 40001, absolute counts, discarded errors, missing bypass tests | — | retry only `ErrConflict`, cap 500; deltas; `in()` fails test on error; bypass tests added | — |
Not fixed: seq ordering of publication (STORAGE-03, `ponytail:` note in migration).

## Commands and results
```
$ make integration     # postgres:18.7-bookworm, Colima, loopback, fresh DB+roles per run
ok  github.com/EyalWorkNow/blackbox/services/control/internal/db  1.034s
$ make ci              # gofmt, vet, staticcheck, -race unit, govulncheck, smoke
No vulnerabilities found. smoke OK
```
Pre-review run (3× `-count`, 8 writers × 5 edits on one row): 181 / 168 / 181 conflicts retried, 0 lost edits.

## Mutation checks, round 1 code (each reverted)
```
== M1 CAS removed in update_policy     → stale writer: want ErrConflict, got <nil>; lost edit w0-e0 …
== M2 app UPDATE on policies restored  → app … version=version+1: want 42501, got ""
== M3 publish-once check removed       → ERROR: published asset version is immutable (55000) ×3
== M4 asset_version_guard not installed→ owner … sha256: want 55000, got "" ×4
== M5 scan_state check removed         → pending/quarantined: want ErrNotPublishable, got <nil>
== M6 Enqueue payload check removed    → want ErrIdemMismatch, got <nil>
== M7 app full UPDATE on asset_versions→ app … sha256: want 42501, got "55000"
== restored → ok
```
(The first M2 attempt did not apply because of gofmt alignment, so it was re-run with a regex. Recorded so a "survived" mutation is never misread.)
DATA-01/02 tests updated: asset UPDATEs bump `version` so each still fails only for the reason it tests.

## Final review (2026-11-29, product-owner request) → fixes
Exact guarantees and limits: `docs/security/data-guarantees.md`.
| Finding | Fix | Test |
|---|---|---|
| App could un-revoke a grant (`revoked_at = NULL`), widen it, or extend expiry | `revocation_guard` (all roles) | `TestSecuritySensitiveUpdates/grants` |
| App could reinstate a removed membership or swap its subject (takeover) | same | `/memberships` |
| App could re-approve a revoked device, swap its key, or claim TPM assurance | same | `/devices` |
| App could insert or mark content `clean` (quarantine/scan bypass) | `scan_state_guard`; verdict owner-only | `/scan_state_and_opaque_mode` |
| App could classify content as opaque with no authorization | `workspaces.ingestion_mode` (owner-only column); publish rechecks the mode | same |
| Publish into a tombstoned asset; lock order vs. lifecycle | asset locked first, must be `active` | same |
| SECURITY DEFINER search_path hole (temp-schema shadowing) | merged review-2 (`0002`); my functions pinned `pg_catalog, pg_temp` | `TestReview2Catalog` |
| No delivery mechanism, so no delivery claim was testable | `Relay` (lease, SKIP LOCKED, MaxAttempts, Batch, DeadLetters) | `TestOutboxDelivery` |
Mutations M8–M13 (guard or check removed one at a time): every one fails the suite. Output is in the commit log of this PR.

## Review checklist
- Concurrency: covered above. Retry: callers loop on `ErrConflict` / 40001; outbox idempotent. Cancellation: `pgx.BeginFunc` rolls back on ctx cancel.
- Observability: outbox events carry ids + version only, no policy document (privacy). Upgrade: forward-only migration, additive triggers.
- Trust boundary: none new; all paths run under the signed tenant scope.

## Residual risk / downstream
- memberships/devices/assets: `bb_app` still has UPDATE, so a blind `version = version + 1` is possible there. The policy pattern (revoke + SECURITY DEFINER CAS) must be applied when IAM-03/DEVICE-02 build their write paths.
- SECURITY DEFINER functions run as the owner, which is still bound by FORCE RLS + signed scope. A bug in them affects every tenant's writes of that kind, so they need human SEC review.
- Outbox *consumer* (lease, attempts, done_at) not built — INGEST-04 / AUDIT-02.
- Ingestion-mode policy (which tenants may publish `opaque_unscanned`): INGEST-01. Out-of-order seq publication: STORAGE-03.
