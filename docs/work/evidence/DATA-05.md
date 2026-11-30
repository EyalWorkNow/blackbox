# DATA-05 evidence: grant lifecycle through the revocation ledger

- Date: 2026-11-29 · Author: Claude (BE, workstream A) · Branch `data/grant-lifecycle` (based on main 3ae5533 = DATA-04 squash)
- Evidence level: **ADVERSARIAL_TESTED** (local: PostgreSQL 18.7 + RustFS 1.0.6). Not AI-reviewed by a second agent. Not HUMAN_REVIEWED (OPEN-003).
- Acceptance: *A grant inserted or edited directly in the main database does not authorize a key release; a grant expired by either the DB or the host clock is denied (revised in review R1; originally DB clock only); restore replays creation in seq order.*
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

## Independent review round 1 (PR #21 at baceb15) → fixes
Branch merged with `origin/main` first (e8e88c2, no rebase). Every fix has a test that fails without it.

| Finding | Fix | Test | Mutation (applied, run, reverted) |
|---|---|---|---|
| F1 HIGH (pre-existing since DATA-04): the main DB held the key that authenticates the ledger's decision answers | Split keys: **receipt** key (entries; main DB and reconciler) and **state** key (`ledger_target_state`; ledger DB and decision process only; `ledger.SetStateKey`, `Store.StateKey`, `BBKD_LEDGER_STATE_KEY`). Equal keys are refused by the ledger and by `TargetState` | `TestGrantReviewR1/F1`: an answer forged with the main DB's key is accepted by a verifier keyed like before the fix (control), and rejected now (`target-state answer not authentic`) | R1: verify answers with `Key` → F1 fails |
| F2 MED-HIGH: a grant bound the membership id, not the person | Digest v2 includes the grantee's (issuer, subject), length-framed, in SQL and Go. `bb.grantee`; `AccessAllowedAs` binds the token identity (bbkasdecide) | F2: `memberships.subject_id` re-pointed and `bb.subjects.subject` edited → DB alone ALLOW → AccessAllowed DENY, AccessAllowedAs(attacker) DENY | R2: identity removed from both digests → F2 fails. R2b: `AccessAllowedAs` ignores the token identity → F2 fails |
| F3 MED: expiry judged by a DB clock the DBA controls; unqualified `now()` | Expired by **either** clock denies (max of DB and host clock). `pg_catalog.now()`; `search_path` pinned in the decision transaction | `TestGrantClockSkew`: 4 host/expiry cases + role `search_path` with a shadowing `evil.now()` | R3a: DB clock only → `host 2h AHEAD, expiry in 1h…: allowed=true, want false`. R3b: host clock only → `host 2h BEHIND…: allowed=true` and the `shadowed now()` case. R3c: pin + qualification removed → `shadowed now(): allowed=true` |
| F4 MED: `AdoptGrant` could bless forged rows | `legacy` flag set only by 0006, immutable; non-legacy rows can be created only in the transaction that inserted them (`staged_xact` from the trigger); legacy adoption requires active targets and an unexpired grant | F4 (forged pending row: owner and app adoption refused, 0 ledger entries); `TestGrantLegacyMigration` (real 0001-0005 → rows → 0006: existing row legacy, later insert not, flag immutable even for the superuser with triggers on) | R4a: staged-xact check removed → F4 fails. R4b: legacy preconditions removed → `legacy row of a removed member: want ErrWrongState, got <nil>` |
| F5 LOW-MED: an append error with a server-side commit was not abandoned | An append error on a creation is an unknown outcome → abandon | F5 | R5 → `append error on create must be an unknown outcome…` |
| F6 LOW: the Go digest was not compared at creation | `createGrantTx` recomputes in Go and refuses a mismatch before the ledger | F6 (owner replaces `bb.grant_row_digest`: refused, 0 new ledger entries) | R6 → F6 fails |
| F7 info | Documented: room state not checked, room grants not decided, policy content not in the digest (POLICY-02) | — | — |

Migration 0006 was **edited in place** (not 0007): it is not on main yet, and every test builds a fresh database. Any database that already applied the earlier 0006 (POOL's local runs) must be recreated. `Migrate` refuses a changed checksum, so this fails loudly, not silently.

Also changed:
- `bbkasdecide bootstrap` creates its seed grants through `CreateGrantTx`; the earlier direct INSERT left them pending, which would have broken `make ent-demo`.
- `serve` needs `BBKD_LEDGER_STATE_KEY`, no longer the receipt key.
- `up.sh` generates `BB_LEDGER_STATE_KEY`; `compose.yaml` and `down.sh` were updated.

**`make ent-demo` was NOT run.** On main its ports (18100-18199) and container names (`bb-ent-*`) are hard-coded, with no `BB_ENT_NAME`/`BB_ENT_PORT_BASE` overrides, so a run could collide with other agents. Its Go side is covered by `go test ./services/control/cmd/bbkasdecide` and `make lint`.

Run after the fixes:
```
make integration IT=bb-a-it IT_PG_PORT=56032 IT_S3_PORT=56034 IT_ARGS='-race'
ok  github.com/EyalWorkNow/blackbox/services/control/internal/db 75.698s   (all packages ok, no DATA RACE)
make lint → clean · make test → all ok
```
personal-data pre-commit check: clean

## Independent re-review (PR #21 at a21e3bf) → round 2
F1, F3, F5 and F6 were confirmed fixed.

| Finding | Fix | Test | Mutation |
|---|---|---|---|
| F4 PARTIAL: `AdoptGrant` was callable forever; a trigger-disabling role could flag rows legacy | The `legacy` column is replaced by `bb.grant_legacy_ids`, filled once by 0006 and unwritable for every role while triggers are on. New kind `grant.adopt`, valid only for those ids. One-shot `tenant.adoption_close` (`CloseAdoption`, privileged): the DB refuses later adoptions, and `ledgerPermits` denies any adoption recorded after the close | `TestGrantReviewR1/F4…` (forged pending row refused; removed and expired legacy rows refused; close refused for the app; adoption after close refused before the ledger; superuser reopens the window in the DB and adopts → DB alone ALLOW → decision DENY); `TestGrantLegacyMigration` (INSERT/DELETE/UPDATE/TRUNCATE of the legacy set → 42501 even for the superuser with triggers on); `TestLedgerPermits` (4 new cases) | R7 close ignored by `ledgerPermits` → F4 fails + `adopted after the adoption window closed: got true want false`. R8 DB close check removed → `adoption after close must be refused before the ledger: <nil>`. R9 legacy-set check removed → F4 forged-row subtest fails |
| N1 LOW: an adoption retry after a lost commit appended a second create → permanent deny | `AdoptGrant` reuses an existing `grant.adopt` entry with the same digest (`Store.Find`; the DB verifies the receipt MAC) | `TestGrantReviewR1/N1` | R10 always append → `retry must reuse the first entry: 2 adoption entries` |
| F2(a) MED: a membership re-pointed **before** creation is bound into the ledger | **Documented as a residual, not fixed** (revocation-recovery.md §7.3 item 10; data-guarantees §3a). A `membership.create` kind would require ledgering every membership insert across IAM, fixtures, bootstrap and POOL: IAM-03 scope. The design is written down | — | — |
| `AccessAllowed` misuse | Documented in code and docs as NOT for key release; key release must use `AccessAllowedAs` (bbkasdecide does). API kept, not renamed, for POOL | — | — |

Test updates in this round:
- The catalog tripwire now counts `bb.grant_legacy_ids` (no app access).
- The ledger-clock subtest replays a `grant.adopt`, not a `grant.create`, into a legacy row.

Migration 0006 was edited in place again (still not on main).

Full run after round 2: `make integration … IT_ARGS='-race'` → `ok …/internal/db 73.373s`, all packages ok, no data race.

**Flaky observation, not reproduced:** in one earlier full `-race` run (that run also had the catalog failure fixed above), `TestDeletionLifecycle/concurrent_legal_hold_and_purge` failed once. I did not capture its message. It passed in the next 2 full runs and in 90 isolated iterations (`-count=6`, 15 races each). It is recorded as open; I cannot attribute it.

personal-data pre-commit check: clean
