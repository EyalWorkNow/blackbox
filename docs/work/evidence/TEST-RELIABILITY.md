# TEST-RELIABILITY evidence: timing-sensitive integration tests under host load

- Date: 2026-11-30 · Author: Claude (test reliability track) · Branch `test/harden-timing` (from main 8665c88)
- Status: **INTEGRATION_TESTED** (local: PostgreSQL 18.7, RustFS 1.0.6, OpenBao 2.7.3, Docker in a Colima VM on an 8-core M1). Not AI_REVIEWED, not HUMAN_REVIEWED.
- Scope: test code, plus `make integration` timeout. **No product code changed.** No assertion deleted, no security condition loosened, no `t.Skip`.

## Host conditions
Load average during the runs ranged from about 20 to about 260. Part of that came from other agents' stacks. My CPU burners (`yes > /dev/null`, own PIDs only, killed afterwards) were 8 per run until the orchestrator asked for at most 4; every 20x run of the fixed code used 4. Each log records the load average at start and end (`start … load:` / `end … load:` lines below).

Method per test:
1. Root cause from a failing run of main under load (verbatim message).
2. Where possible, a **deterministic slow-host injection** (not committed), applied to both main and the fix: main fails, the fix passes.
3. A **mutation** of the protection the test exists for, run on the fixed test: it must still fail.
4. 20 runs of the fixed test under CPU burners.

Commands (my own containers `bb-t-pg/s3/bao` on 57900-57902; sandbox prefix `bb-t`, ports 57910/57911):
```
go test -count=20 -tags integration -timeout 120m -v -run '<regex>' <pkg>     # with BLACKBOX_TEST_* env as in `make integration`
make integration IT=bb-t IT_PG_PORT=57900 IT_S3_PORT=57901 IT_BAO_PORT=57902 IT_ARGS='-run X -v'
```

## Summary
| Test | Root cause | Change | main under load | Injection main → fix | Mutation still caught | Fixed, 20x under load |
|---|---|---|---|---|---|---|
| supervisor `TestPGExpiryUsesDatabaseClock` | Issue truncates expiry to whole seconds, so a 1 s TTL leaves 0-1 s of real life. Registration under load took longer, and the DB refused it with `capability expiry out of range` | 5 s TTL; bounded setup retry only on that error; wait on the **DB clock** until `exp`, not `sleep(2.1s)` | 9/10 FAIL | FAIL → PASS | yes | 20/20 |
| supervisor `TestPGRevokeAllOrderedByLockNotTxStart` | same, in part 2 (1 s TTL) | same; also asserts the precondition that the old transaction began while the capability was live (retried as setup) | 4/10 FAIL | FAIL → PASS | yes (3 mutations) | 20/20 |
| db `TestOutboxDelivery` | 300 ms lease: a slow drain loop outlives the lease, so events are re-claimed in the same drain (`claimed 8, want 3`) | 1 min lease; lease expiry produced **DB-side** (`leased_until -= Lease`); new check that every lease ends within `(now, now+Lease]` | 3/3 FAIL | FAIL → PASS | yes (3 mutations) | 20/20 |
| db `TestGrantReviewR1` (F4 and others) | `max_staleness` is 60 s. The suite reconciled once, and under load later subtests ran > 60 s after it, so they got BB503 | explicit `fresh(t)` (reconcile) at the start of each subtest | BB503 in F2 under load (see injection run) | FAIL (F2, F4, N1, F4-close) → PASS | yes | 20/20 |
| db `TestDeletionLifecycle/concurrent legal hold and purge` | `BeginPurge` failed with BB425 `purge not due`, neither race outcome. `purge_after` (tombstone ledger time, retention 0 s) was later than the purge transaction's `now()` | race starts only after `clock_timestamp() >= purge_after + 100 ms` | 1/30 FAIL | n/a | yes | 20/20 (whole `TestDeletionLifecycle`) |
| cmd/control `TestDataPoolE2E/rate limits` | buckets refill on the DB clock. A burst slower than `Every` gets a refilled token, so the over-limit request is allowed | reset buckets, then **freeze the bucket clock DB-side** after the first request (`at += 1h`) | n/a (shown by injection) | FAIL → PASS | yes (2 mutations) | 20/20 |
| cmd/control `TestDataPoolE2E` (found while doing this) | (a) PG limiter's 2 s decision timeout gives 503 on a loaded host; (b) cached 5-min IdP tokens expire mid-suite, giving 401 | suite limiter `Timeout: 30s` (as `pool_concurrency` already does); tokens re-minted after 2 min | 3 subtests FAIL in one run | n/a | n/a | 5/5 (whole suite) |
| sandbox `TestSandboxMutations` | (a) 30 s engine-run timeout used up by container start-up, so finished probes were reported `timed-out`; (b) the victim lived 600 s, the run outlasted it, and signal/abstract rows hit a missing target | 180 s timeout (res.timeout keeps its 3 s); victim lives 7200 s; new `requireVictim()` check in both sandbox suites | 12/18 rows wrong in one run | n/a | yes (victim mutation) | 20/20 |
| `make integration` | go test's default 10 m per-package timeout; `internal/db` exceeded it under load | `-timeout $(IT_TIMEOUT)`, default 60m | n/a | n/a | n/a | n/a |

## Per test

### 1. supervisor: `TestPGExpiryUsesDatabaseClock`, `TestPGRevokeAllOrderedByLockNotTxStart`
Root cause (main, 10 runs each, 8 burners, load 21→260):
```
pg_integration_test.go:414: register capability: supervisor: denied: capability expiry out of range   (x9)
pg_integration_test.go:838: register capability: supervisor: denied: capability expiry out of range   (x4)
   9 --- FAIL: TestPGExpiryUsesDatabaseClock      1 --- PASS
   4 --- FAIL: TestPGRevokeAllOrderedByLockNotTxStart   6 --- PASS
```
`Issue` sets `exp = (now + TTL).Unix()`, truncated to whole seconds. `sup.register` refuses `exp <= clock_timestamp()`. With TTL 1 s the capability may have only a few ms left at registration.

Change: TTL 5 s; `issueShortLived` retries the setup (max 5) only on `capability expiry out of range`; `waitDBClockPast` polls `SELECT clock_timestamp() >= to_timestamp(exp)` instead of sleeping 2.1 s. Part 2 now checks its precondition: the old transaction's `now()` is before `exp`. The precondition was implicit before. If it does not hold, the test retries the setup and never passes vacuously. The verifier's Go clock is still pinned to `NotBefore`, so only the database can deny.
A 3 s TTL was tried first. It once needed the setup retry at load ~80 (`setup: short-lived capability expired before registration (attempt 1), retrying`), so the TTL became 5 s.

Injection: every `RegisterCapability` sleeps 1.1 s.
```
main: pg_integration_test.go:414/838: register capability: … capability expiry out of range → both FAIL
fix:  --- PASS: TestPGExpiryUsesDatabaseClock · --- PASS: TestPGRevokeAllOrderedByLockNotTxStart
```
Mutations (fixed tests; migrations edited in a copy, diff verified):
| Mutation | Result |
|---|---|
| `sup.consume`: `WHEN v_now >= c.expires_at THEN 'expired'` → `WHEN false` | `:456 want ErrDenied (expired), got <nil>` and `:904 consume in an old transaction after expiry: "ok"` |
| `sup.consume`: `v_now := clock_timestamp()` → `now()` (transaction start) | `:904 consume in an old transaction after expiry: "ok"` |
| `sup.revoke_all`: `t := clock_timestamp()` → `now()` | `:870 want ErrDenied (agent capabilities revoked), got <nil>` |

Fixed, 20x, 4-8 burners (load 94→146): `20 --- PASS` each, `ok … supervisor 854.009s`.

### 2. db: `TestOutboxDelivery`
Main under load (3 runs, all FAIL):
```
guards_integration_test.go:172: claimed 8, want 3 (in batches of ≤2)
guards_integration_test.go:172: claimed 7, want 3 (in batches of ≤2)
guards_integration_test.go:182: crash: want exactly … redelivered with attempts=2, got [… Attempts:2} {… Attempts:3}]
```
Change: `Relay{Lease: time.Minute}` makes the "not before expiry" phase independent of speed. `elapse()` runs `UPDATE bb.outbox SET leased_until = leased_until - Lease` as the relay role, which moves each outstanding lease back by exactly one lease period. That replaces the sleeps. New assertion: each claimed lease ends in `(now(), now()+Lease]`. A lease that is too long is still caught, as the old 300 ms + 200 ms sleep did implicitly.
Injection: a 400 ms sleep after every claim in `drain()`. Main: `claimed 9, want 3`. Fix: PASS.
Mutations (`relay.go`, in a copy):
| Mutation | Result |
|---|---|
| Claim ignores `leased_until` | `:181 claimed 9, want 3` |
| lease = `2 * Lease` | `:190 leases not in (now, now+Lease]: 0 of 3` |
| `attempts < $2` → `< $2 + 1` | `:206 exhausted event claimed again` |

Fixed, 20x, 4 burners: `20 --- PASS: TestOutboxDelivery`, `ok … db 43.802s`.

### 3. db: `TestGrantReviewR1`
Root cause: `bb.authz_ready()` refuses decisions when the last reconcile is older than `max_staleness` (60 s). The test reconciled once at the top. Under load F1 alone took 33-82 s, so later decisions hit BB503.
Change: `fresh(t)` (one `l.rec.Run`) at the start of F2, F4, N1, F4-close, F5, F6. That is the explicit reconcile step a deployment runs continuously. Staleness itself is tested in `freshness_integration_test.go` and `lifecycle_integration_test.go` (`max_staleness='1 second'`), which are unchanged.
Injection: `reconciled_at -= 61 s` before F4. Main, verbatim:
```
grants_integration_test.go:1068: db-only decision: ERROR: authorization state not reconciled with the revocation ledger (SQLSTATE BB503)   ← F2, before the injection: natural staleness under load
grants_integration_test.go:1087/1120/1146: … authorization state not reconciled — failing closed …
FAIL: F2, F4, N1, F4-closing · PASS: F1, F5, F6
```
Fix: all 7 subtests PASS.
Mutation: adoption check `NOT EXISTS (… grant_legacy_ids …)` → `false`: `:1093 owner adopted a post-migration pending row: "change" <nil>` (F4 FAIL).
Fixed, 20x, 4 burners (load 12→19): `20 --- PASS: TestGrantReviewR1`, `ok … db 86.673s`.

### 4. db: `TestDeletionLifecycle/concurrent legal hold and purge: never both`
Main, 30 runs, 8 burners (load 102→152): 29 PASS, 1 FAIL:
```
lifecycle_integration_test.go:344: inconsistent outcome: hold=<nil> purge=db: retention period or tombstone window not over: purge not due before 2026-11-30 14:35:17.608759+00 held=true lifecycle=tombstoned
```
`BeginPurge` saw no hold (else BB423 comes first), so it ran first and failed the "due" check. `purge_after` is the tombstone's ledger time (`clock_timestamp()` in the ledger DB, retention 0 s); the purge check uses its own transaction's `now()`. The tombstone committed before the purge transaction began. So the database clock read **lower** in the later transaction than in the earlier one. My working explanation: the Colima guest clock is stepped back under heavy host load. A host/guest offset of 1-1.7 s with 3-4 s docker-exec latency was measured at load ~240, but a backward step was **not directly observed**.
Change: before each race, wait until `clock_timestamp() >= purge_after + 100 ms` (setup synchronization). The two allowed outcomes and the "never both" check are unchanged. Limit: a backward clock step larger than 100 ms after the wait would still produce BB425.
Mutation: purge ignores the legal hold (`IF a.legal_hold` → `IF false` in `bb.apply_kind`). The second layer (CHECK `assets_no_hold_while_purging`) still blocks it, but with the wrong error class, and the test fails:
```
lifecycle_integration_test.go:359: inconsistent outcome: hold=<nil> purge=db: recorded in the ledger but not committed … violates check constraint "assets_no_hold_while_purging"
--- FAIL: …/concurrent_legal_hold_and_purge:_never_both   (also legal_hold_blocks_purge, concurrent_delete_and_restore)
```
Fixed, 20x full `TestDeletionLifecycle`, 4 burners (load 42→15): `20 --- PASS`, `ok … db 156.444s`.

### 5. cmd/control: `TestDataPoolE2E/rate limits` (+ two suite-level causes)
Root cause: `pool.rate_take` refills one token per `Every` on the database clock (`clock_timestamp()`). `DefaultRedeemPerSubject` is 10 per 6 s. If 10 requests take > 6 s, the 11th correctly gets a token and is not 429.
Change: `DELETE FROM pool.rate_buckets` (start from full buckets), then after the first request of each burst `UPDATE pool.rate_buckets SET at = greatest(at, clock_timestamp()) + interval '1 hour'`. Refill is `max(0, t - at)/Every`, so nothing refills during the burst. Burst sizes, the keys (per subject, per address), 429 + Retry-After, and "valid token not throttled by the auth-failure bucket" are asserted as before. Buckets are deleted again at the end of the subtest.
Injection: a 700 ms sleep after each of the 10 redemptions (7 s > 6 s). Main: `:1122 got 404 {"code":"NOT_FOUND"…}` (the over-limit request got through). Fix: PASS.
Mutations (`internal/pool`, in a copy):
| Mutation | Result |
|---|---|
| per-subject redemption limit removed | `:1152 got 404 … NOT_FOUND` (expected 429) |
| auth-failure limit removed | `:1163 got 401 … AUTH_REQUIRED` (expected 429) |

Fixed, 20x (`-run '^TestDataPoolE2E$/^rate_limits'`), 4 burners: `20 --- PASS`, `ok … 73.255s`.

Found while running the whole suite under load (one run, before these fixes):
```
level=ERROR msg="rate limiter unavailable, failing closed" err="timeout: context deadline exceeded"
datapool_integration_test.go:412: got 503 {"code":"DEPENDENCY_UNAVAILABLE"…}
datapool_integration_test.go:608/645: got 401 {"code":"AUTH_REQUIRED"…}        ← cached token past its 5-min exp
```
- The suite's `pool.Service` gets `Limiter: pool.PGLimiter{DB, Timeout: 30s}`. Fail-closed on limiter error is unchanged and still tested (`pool_concurrency_integration_test.go`, `DEPENDENCY_UNAVAILABLE` rows). The product default stays 2 s.
- `e.token` re-mints after 2 minutes. Expired, stale-`auth_time`, wrong-claim and similar tokens are minted explicitly and are unchanged.
Fixed full suite, 5x, 4 burners: `5 --- PASS: TestDataPoolE2E`, `ok … control 76.368s`.

### 6. sandbox: `TestSandboxMutations`
Main under load (one run, load ~40→226; the planned count=4 was stopped after run 1):
```
M3  … want=allowed  got=timed-out OK connected to …        ← probe finished, launcher timeout hit
M4  … want=allowed  got=timed-out OK read 13 bytes …
M8, M9, M9b, M10, M11, M11b … got=timed-out
M12/M12L ipc.abstract want=allowed got=denied FAIL dial unix @bb-g-abstract-…: connect: connection refused   ← victim gone
M13/M13L proc.signal-host want=allowed got=denied FAIL no such process                                     ← victim gone
sandbox_integration_test.go:611: 12 mutation row(s) did not behave as expected
--- FAIL: TestSandboxMutations (1537.40s)
```
Change: the per-run Timeout in the test policy goes from 30 s to 180 s (`big` 120 s → 180 s). `res.timeout` keeps 3 s and still proves the wall-clock limit. The victim lives 7200 s and is removed in Cleanup. `requireVictim()` fails both `TestSandboxMutations` and `TestSandboxAdversarial` if the victim is not running with its original pid at the end. A gone victim could make an adversarial "denied" (`proc.signal-host`, `proc.ptrace-host`, `ipc.abstract`) vacuous, so this is a strengthening. The container prefix and ports are now overridable (`BB_SANDBOX_IT_PREFIX`, `_BROKER_PORT`, `_ATTACKER_PORT`) so parallel agents do not collide; defaults are unchanged.
Mutation: victim lifetime 5 s → `sandbox_integration_test.go:637: victim bb-t-victim-… is not running as pid … any more ("" exit status 1): rows that target it are inconclusive`, `--- FAIL: TestSandboxMutations`.
Fixed, 20x, 4 burners (load 17→10, the host had calmed down by then): `20 --- PASS: TestSandboxMutations`, `ok … sandbox 598.534s`. **Caveat:** this 20x ran at low load. The 180 s timeout was not re-proven at load ~200 in 20 runs.

### 7. Makefile
`make integration` passes `-timeout $(IT_TIMEOUT)` (default `60m`). The default 10 m is per test binary and `internal/db` exceeded it under load. A hung test still fails with a goroutine dump.

## Hygiene
- `make lint`: clean. `staticcheck -tags integration` on the four touched packages: clean. `go vet -tags integration` (darwin and `GOOS=linux` for sandbox): clean.
- `make test` (race, all packages): rc=0, 15 `ok`.
- personal-data pre-commit check: clean. No binaries, no files > 1 MB.

## Limits / open
- The hold/purge root cause (DB clock read lower in a later transaction) is inferred, not observed. The 100 ms margin bounds it but does not remove it.
- Fixed-code 20x runs ran at load averages about 30-150 (other agents' stacks were being stopped meanwhile), not at a sustained 70.
- Injection patches and mutation runs used copies of the tree (`git archive`), never the branch. Each mutation's diff was checked to be non-empty before the run.
- The orchestrator limited burners to 4 partway through. Runs before that used 8.
