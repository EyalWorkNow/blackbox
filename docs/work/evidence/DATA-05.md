# DATA-05 evidence: grant lifecycle through the revocation ledger

- Date: 2026-11-29 · Author: Claude (BE, workstream A) · Branch `data/grant-lifecycle` (based on main 3ae5533 = DATA-04 squash)
- Evidence level: **ADVERSARIAL_TESTED** (local: PostgreSQL 18.7 + RustFS 1.0.6). Not AI-reviewed by a second agent. Not HUMAN_REVIEWED (OPEN-003).
- Acceptance: *A grant inserted or edited directly in the main database does not authorize a key release; expiry uses the DB clock; restore replays creation in seq order.*
- Design and limits: `docs/security/revocation-recovery.md` §7. Guarantees: `docs/security/data-guarantees.md` §3a.

## What changed
- `migrations/0006_grant_ledger.sql`:
  - `bb.stage_grant` (pending row) and `bb.grant_digest`;
  - `bb.apply_kind` extended with `grant.create` (the 0004 function is renamed to `apply_kind_0004` and delegated to);
  - an INSERT trigger forces new rows pending;
  - the revocation guard covers `expires_at_initial` and a write-once `created_seq`;
  - `bb.access_allowed` requires `created_seq`.
- `db.go`: `bb_app` has `SELECT` only on grants, plus EXECUTE on `stage_grant`. `hostClock` is the single host-clock source (scope tokens only).
- `lifecycle.go`: `GrantSpec`, `CreateGrant`, `CreateGrantTx`, `AbandonGrant`, `AdoptGrant`, `grantDigest`. `AccessAllowed` computes the digest in Go and re-checks the row against the request. `ledgerPermits` requires exactly one matching `grant.create`.
- `ledger.go`: kind `grant.create`. No schema or format change: the digest fits the existing detail alphabet.

## Commands
```
make lint && make test
make integration IT=bb-a-it IT_PG_PORT=56032 IT_S3_PORT=56034 IT_ARGS='-race'
make integration IT=bb-a-it IT_PG_PORT=56032 IT_S3_PORT=56034 IT_ARGS="-race -run 'TestGrant|TestLedgerPermits|TestGrantDigest' -v"
```

## Observed output (verbatim excerpts, 2026-11-29)
```
forged row: DB alone ALLOW → with the ledger DENY
owner-adopted row: DB alone ALLOW → with the ledger DENY
asset changed: DB alone ALLOW → with the ledger DENY
membership changed: DB alone ALLOW → with the ledger DENY
actions widened: DB alone ALLOW → with the ledger DENY
expiry removed: DB alone ALLOW → with the ledger DENY
un-revoked: DB alone ALLOW → with the ledger DENY
forged row reusing tenant A's grant id in tenant B: DENY (facts belong to another tenant)
forged row + create entry appended with the app's ledger writer credential: ALLOW — the writer credential is a trust root
--- PASS: TestGrantTampering
host 2h BEHIND, ledger expiry passed 1s ago: allowed=false (DB clock)
host 2h AHEAD, ledger expiry in 1h: allowed=true (DB clock)
replayed revocation dated by the skewed ledger clock: revoked_at=2025-11-29T21:43:56Z (still revoked)
--- PASS: TestGrantClockSkew
10 races: map[create first:6 refused (removal first):4]; never effective afterwards
18 decisions after RevokeGrant returned: 0 allowed
--- PASS: TestGrantConcurrency
replay after restore: 5 entries, 3 applied, conflicts [seq 6 grant.create …: conflict: grant not found]
--- PASS: TestGrantReplay
device revoked, membership grant still decides ALLOW: device binding belongs to POLICY-02
KNOWN_LIMITATION: caller rolled back after CreateGrantTx and did not call AbandonGrant → a DBA who rebuilds the exact row gets access
--- PASS: TestGrantLifecycle
--- PASS: TestLedgerPermits · TestLedgerPermitsClock · TestGrantDigest
```
Full run (all packages, `-race`, no `DATA RACE` reported):
```
ok  github.com/EyalWorkNow/blackbox/services/control/internal/db 230.423s   (all other packages ok)
make lint → gofmt/vet/staticcheck clean · make test → all ok
```

## Mutation checks (each applied with a one-line `git diff`, the suite re-run, then reverted)
| # | Mutation | Result |
|---|---|---|
| G1 | create-fact requirement removed from `ledgerPermits` | `TestLedgerPermits: no create fact (row written outside the ledger): got true want false` (+3 cases). `TestGrantTampering`: 6 subtests `TAMPERED grant authorized a key release` |
| G2 | `bb_app` INSERT on grants restored | `app INSERT into bb.grants: want 42501, got <nil>`; `TestTenantIsolation/…/direct_grant_insert` fails |
| G3 | decision uses the host clock instead of the DB clock | `host 2h BEHIND, ledger expiry passed 1s ago: allowed=true err=<nil>, want false` |
| G4 | digest comparison removed (any create fact for the id) | asset / membership / actions / expiry edits: `TAMPERED grant authorized a key release` |
| G5 | abandon skipped on unknown outcome | `TestGrantLifecycle/outcome_unknown_on_create…` fails |
| G6 | Go re-check of row fields against the request removed | **survives**. The SQL candidate filter and the digest still bind asset, membership and action. A redundant third layer, recorded as such |

## Changes to existing tests
- The fixture seeds grants as the owner (now pending rows). `setupLifecycle` adopts them (`AdoptGrant`). `newAsset` and `TestRestoreReconciliation` create grants through `CreateGrant`.
- In `TestRestoreReconciliation` the positive-control grant is now created after the "second reconcile is a no-op" assertion. Otherwise its own ledger entry would make that reconcile non-empty. Both assertions are unchanged.
- `TestTenantIsolation` cross-tenant grant cases now go through `bb.stage_grant` (BB404 / 23503). A new case asserts direct INSERT → 42501. No case was removed.

## Personal data
personal-data pre-commit check: clean (run before each commit, blocking).

## Not done / open
- Device binding in the decision (POLICY-02); asserted as KNOWN_GAP.
- Ledger carries a digest, not the material: grants created after a backup are lost on restore (fail closed). Carrying material needs a ledger schema decision.
- RR-1 lives in `docs/security/residual-risks.md` on the unmerged plan branch; proposed text in `revocation-recovery.md` §7.7.
- The ledger writer credential is now a trust root for grant creation: it must not be held by a DBA (INFRA/OPS).
- POOL (`pool/vertical-slice`) inserts asset grants directly as `bb_app` (`internal/pool/catalog.go`). After this merges that path gets 42501 and must use `CreateGrantTx`. Its room grants inserted by owner SQL functions become pending rows and need `AdoptGrant` if they ever enter a decision.
