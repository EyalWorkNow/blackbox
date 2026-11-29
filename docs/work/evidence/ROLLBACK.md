# ROLLBACK evidence: external WORM/KMS checkpoints against joint DB+ledger rollback

- **Date / author / branch:** 2026-11-29 · Claude (workstream C) · branch `rollback/worm-checkpoint`, based on DATA-04 head `7851fb8`.
- **Evidence level:** **INTEGRATION_TESTED (local simulation: PostgreSQL 18.7, RustFS 1.0.6 Object Lock COMPLIANCE, OpenBao 2.7.3 dev-mode transit) · ADVERSARIAL_TESTED (mutations M1–M13 and R-*) · AI_REVIEWED (one independent reviewer, round 1; all findings fixed below)**.
  - Not HUMAN_REVIEWED.
  - Rebased onto main by merge (2026-11-30); the PR now targets `main`.
  - **Not** evidence of production rollback resistance (§Limits).
- **Acceptance:** the DATA-04 KNOWN LIMITATION (joint rollback resurrects a revoked grant) is now **detected (deny)** when a newer checkpoint exists. The remaining window is asserted by a test.
- **Design:** `docs/security/rollback-resistance.md`, ADR-0010, runbook `docs/ops/rollback-anchor.md`.

## Commands
```
make lint && make test
make integration IT=bb-c-it IT_PG_PORT=56332 IT_S3_PORT=56334 IT_BAO_PORT=56336 IT_ARGS='-v'      # full suite
make integration IT=bb-c-it IT_PG_PORT=56332 IT_S3_PORT=56334 IT_BAO_PORT=56336 \
  IT_ARGS='-run "TestRollbackAnchor|TestS3ObjectLockWORM|TestBaoTransitSigner|TestAnchor" -v'
```

## Probe: does RustFS 1.0.6 support COMPLIANCE Object Lock? (yes)
Throwaway probe, same credentials that wrote the object (verbatim excerpts):
```
lockcfg &{ObjectLockEnabled:Enabled ...}   versioning Enabled
head mode COMPLIANCE 2026-11-29 22:23:38.548 +0000 UTC
put if-none-match existing: ... StatusCode: 412 ... PreconditionFailed
delete version: ... StatusCode: 403 ... AccessDenied: Object is under COMPLIANCE retention and cannot be deleted until ...
delete version bypass: ... 403 ... AccessDenied ...
shorten retention: ... 403 ... AccessDenied ...
delete no version (marker): <nil>          ← only a delete marker; the reader lists versions
delete bucket: ... 409 ... BucketNotEmpty
disable lock cfg: ... 400 MalformedXML: only 'Enabled' value is allowed
suspend versioning: ... 409 InvalidBucketState: An Object Lock configuration is present on this bucket, versioning cannot be suspended.
```
So MinIO was not needed. These checks became `TestS3ObjectLockWORM`.

## Observed output (verbatim excerpts, full suite, 2026-11-29)
```
worm_integration_test.go:73: delete version: ... StatusCode: 403 ... AccessDenied: Object is under COMPLIANCE retention and cannot be delet…
worm_integration_test.go:113: unlocked bucket: ... StatusCode: 400 ... InvalidRequest: Bucket is missing ObjectLockConfiguration
worm_integration_test.go:201: transit ecdsa-p256 signature verified with pinned key; signer token cannot read/export/reconfigure the key
--- PASS: TestAnchor (0.01s)
--- PASS: TestS3ObjectLockWORM (0.92s)
--- PASS: TestBaoTransitSigner (0.12s)
ok   .../internal/checkpoint  1.066s
rollback_integration_test.go:119: revocation seq 1 anchored by checkpoint counter 3
rollback_integration_test.go:141: without anchor: ALLOW (resurrected); ledger head now 0 < anchored 1
rollback_integration_test.go:150: with anchor: DENY (db: authorization state not reconciled — failing closed: db: rollback anchor check failed — failing closed: checkpoint: ledger is behind or diverges from the newest signed checkpoint (rollback detected): ledger head 0 < checkpoint seq 1 (counter 3))
rollback_integration_test.go:182: deleting the newest checkpoint: ... 403 ... AccessDenied: Object is under COMPLIANCE retentio…
rollback_integration_test.go:198: forked ledger (head 2 ≥ checkpoint seq): DENY (… entry 1 differs from the checkpoint (forked ledger))
rollback_integration_test.go:214: forged: DENY (… bad signature on forged/18446744073709551614)
rollback_integration_test.go:214: unreachable: DENY (… ListObjectVersions … dial tcp 127.0.0.1:1: connect: connection refused)
rollback_integration_test.go:214: empty: DENY (… checkpoint: none stored)
rollback_integration_test.go:242: RESIDUAL reproduced: revocation inside the checkpoint window resurrected by a joint rollback
--- PASS: TestRollbackAnchor (3.17s)
--- PASS: TestRevocationAuthority (7.05s)   (KNOWN LIMITATION subtest moved to TestRollbackAnchor)
--- PASS: TestRestoreReconciliation (8.16s) … (all 30 db tests PASS)
ok   .../internal/db  62.611s
```

How the joint rollback is real: both databases are copied with `CREATE DATABASE … TEMPLATE` mid-test. After the revocation and its checkpoint, both live databases are renamed away and the copies renamed into place. The running pools reconnect unaware.

The revocation reaches WORM through the real hook: `Lifecycle.Notify` → `Writer.Run`.

## Test → requirement map

| Requirement (brief item 4) | Test |
|---|---|
| Joint rollback of DB+ledger DETECTED when a newer checkpoint exists | `TestRollbackAnchor/joint_rollback…`. The same rollback ALLOWs without the anchor (control); the anchored decision and reconcile deny with `ErrRolledBack`; the refused reconcile closes the DB. |
| Writer does not launder a rollback; a fresh process still denies | same subtest (`x.w.Write` → `ErrRolledBack`; new Anchor → deny) |
| Forked ledger re-extended past the checkpointed seq | same subtest (`entry 1 differs … forked ledger`) |
| Checkpoint forged (bad signature) | `TestAnchor/forged…` (other key, edited seq, other ledger, valid body under a newer name); `TestRollbackAnchor/checkpoint_not_verifiable…/forged` |
| Checkpoint rolled back: WORM delete refused under Object Lock | `TestS3ObjectLockWORM/deletion…`, `TestRollbackAnchor` (delete of newest checkpoint → 403); delete marker cannot hide it (`TestS3ObjectLockWORM/a_delete_marker…`) |
| Older checkpoint presented | `TestAnchor/older_checkpoint…` (refused, sticky over repeated calls; checkpoints vanished → refused); `TestAnchor/unverifiable_newer_object…` (no cache fallback) |
| WORM unavailable | `TestAnchor/WORM_unavailable…` (cached until MaxAge, then `ErrStale`; cold → deny; empty → deny); integration `unreachable`/`empty` |
| Skewed checkpoint time | `TestAnchor/skewed…`: +1 h → refused; +3 s within MaxSkew → accepted; −2 min → stale |
| KMS-style key and least privilege | `TestBaoTransitSigner`: non-exportable ecdsa-p256; the signer token gets 403 on read, export and config; ECDSA verified with the pinned key |
| Mutation: skip the checkpoint comparison → resurrection | M1 below |

## Mutation checks

Each mutation was applied with an exact-once string replacement, confirmed with `git diff --stat` (1 file changed), run, then reverted with `git checkout`.

| # | Mutation | Result |
|---|---|---|
| M1 | `Anchor.Check` skips the whole comparison (`return nil`) | `RESURRECTED: joint rollback of DB+ledger released a key despite a newer checkpoint` |
| M2 | only the `head < seq` comparison removed | **survives**: the second layer (entry at seq missing → `ErrRolledBack`) still denies. Defence in depth, intended |
| M3 | entry/hash containment removed (head comparison only) | `forked ledger past the checkpoint: allowed=true err=<nil>` |
| M4 | signature not verified | unit `other signer: <nil>`; integration `forged: allowed=true err=<nil>` |
| M5 | counter/seq monotonic check removed | `call 0: older checkpoint accepted: <nil>` |
| M6 | `MaxAge` not enforced | `past MaxAge: <nil>`, `old checkpoint: <nil>` |
| M7 | future-dated checkpoint accepted | `future checkpoint: <nil>` |
| M8 | object name not bound to the counter | `copied body: <nil>` |
| M9 | verification failure falls back to the cache | first **survived** (no test covered "forged newer object after a valid cached one"). Test added; then `call 0: fell back to the cached checkpoint: <nil>` |
| M10 | reconciler skips the anchor | `anchored reconcile must refuse: <nil>` |
| M11 | decision skips the anchor | `RESURRECTED …`; `forged: allowed=true`; `unreachable: allowed=true` |
| M12 | S3 `PutOnce` without the Object Lock headers | `stored without COMPLIANCE retention (mode "") — bucket has no Object Lock` (the lock read-back catches it) |
| M13 | writer checkpoints the current head without checking continuity from the previous checkpoint | `writer signed a rolled-back ledger: <nil>` |

**Not mutation-tested:**
- The `If-None-Match` put-once. It is covered by the ErrExists assertion only, not by a mutation run.
- The S3 version-listing read. A mutation to a plain listing was not run; the delete-marker test covers the behaviour.
- The cloud adapters (untested).

## Changes to existing code and tests
- `Lifecycle` gains `Anchor` (decision check) and `Notify` (after a successful append). `Reconciler` gains `Anchor`, and an anchor failure clears `reconciled_at` like the other integrity failures. Nil keeps DATA-04 behaviour; no existing test changed behaviour.
- `TestRevocationAuthority`: the KNOWN LIMITATION subtest was **moved** into `TestRollbackAnchor`, not deleted or weakened. The anchor-less resurrection is still asserted there as the control case, next to the anchored denial.
- `Makefile integration` and the CI `integration` job also start OpenBao 2.7.3 in dev mode (`IT_BAO_PORT`, default 55436). No required check was renamed or removed.
- `go.mod`: `aws-sdk-go-v2/service/kms v1.63.2` was added. `go mod tidy` moved the already-used aws modules to direct requirements.
- No migration (`0007_checkpoint.sql` unused). The checkpoint state must not be in the rollback domain.

## AI review round 1 (independent reviewer, 2026-11-30) → fixes

| Finding | Fix | Test | Mutation (applied, `git diff --stat` = 1 file, reverted) |
|---|---|---|---|
| **H1 HIGH**: the anchor checked one row in isolation. Exploit: copy the checkpointed row, jointly restore before revocation r, paste the row (no MAC key needed), point `bb.authz_state` at the checkpoint → ALLOW | The reader verifies the chain **from genesis** in its own memory. Decisions require the ledger's facts (seq ≤ checkpoint) for the targets to **equal** that chain. Reconcile and writer run `VerifyPrefix` (from-genesis chain check in the ledger DB) against the signed or in-memory hash. Ledger INSERT trigger `entries_chain_insert` as a second layer | `TestRollbackAnchor/H1_row_paste…`: the reviewer's exact exploit, including the trigger disabled by a superuser | R-H1a: facts comparison skipped → `RESURRECTED by row paste (warm anchor): allowed=true err=<nil>`. R-H1c: `VerifyPrefix` disabled → `writer signed the pasted fork: <nil>`. R-H1d: trigger removed → `layer 2: the chain_insert trigger accepted a pasted row`. R-H1b (a cold reader seeds memory from the checkpoint without reading history) **survives**, but only because it denies everything with an older fact: fail closed for the wrong reason, not a resurrection |
| **M1 MED**: the checkpoint was read after the ledger head → false `ErrRolledBack` under concurrent appends | `Anchor.Snapshot` taken **before** the head read, in both decision and reconcile. The snapshot captures its own hash (the first concurrency run found that `VerifyLedger` read a newer hash: 18 false alarms; fixed) | `M1_deterministic` (a test hook appends + checkpoints between head read and check); `M1_concurrent…` (3 s: appends, Notify-driven writer, 4 deciders, reconciler) | R-M1: decision snapshot after head → `decision: false rollback alarm`. R-M1r: reconcile snapshot after read → `reconcile: false rollback alarm … ledger head 1 < checkpoint seq 2` |
| **M2 MED**: a nil Anchor failed open | Anchor required; explicit `DisableAnchor` opt-out. `bbkasdecide` requires `BBKD_ROLLBACK_ANCHOR=disabled-dev-only` (set in the dev compose) | `M2/L1/L2_configuration_fails_closed` | R-M2: nil treated as disabled → `nil anchor: allowed=true err=<nil>` |
| **L1**: empty WORM → the writer restarted from genesis; Retain not tied to MaxAge | `Bootstrap` flag required for an empty prefix; `Retain > ReaderMaxAge` | same | R-L1: `empty prefix without Bootstrap: <nil>`; R-L1b: `Retain <= ReaderMaxAge accepted` |
| **L2**: `Write` returned a filled checkpoint alongside a put error | Returns the zero value | same (`failPut`) | R-L2: `failed put returned a checkpoint: {… Counter:1 …}` |
| **L3**: mutex held across WORM I/O | One refresher (CAS) bounded by `Timeout`; other callers use the cache | `TestAnchor/a_slow_WORM_does_not_block_decisions…` | R-L3: `second caller blocked or failed: <nil> after 202.057708ms` |
| **L4**: config not validated | `MaxSkew>0`, `0<Refresh≤MaxAge/4`, Prefix ends in `/`, ledger set (writer: Prefix `/`) | `TestAnchor/configuration_is_validated` | R-L4: `no refresh: accepted` |
| **L5**: clock rollback / blocked reads extend the cache | Cache age uses the monotonic clock; refresh bounded by `Timeout`; the wall-clock residual is documented (rollback-resistance.md §4) | — (documented) | — |
| **L6**: GCS adapter | Refuses several generations of a name; checks `retainUntilTime` | compile-tested only (UNTESTED label kept) | — |
| Info: Prefix `/` | enforced | `configuration_is_validated` | in R-L4 |

Re-run of earlier mutations after the redesign:
- M1′ (`Verify` skipped) → `RESURRECTED: joint rollback … released a key despite a newer checkpoint`.
- M4 (no signature check) → `forged: allowed=true err=<nil>`.
- M9 (sticky failure dropped) → `call 0: older checkpoint accepted: <nil>`.
- M10′ (reconcile `VerifyLedger` skipped) → `anchored reconcile must refuse: <nil>`.
- **M5 now survives.** Without the counter-monotonic check, the chain extension refuses a lower seq (second layer).
- **M13 now survives.** Without `Since` continuity, `VerifyPrefix` refuses first (second layer).
- The old M2/M3 rows (head vs. single-row `contains`) are superseded: `contains` was removed by the H1 fix.

Observed (verbatim excerpts, 2026-11-30):
```
rollback_integration_test.go:411: plain paste refused by the ledger trigger: ERROR: ledger entries must extend the hash chain (SQLSTATE 42501)
rollback_integration_test.go:437: without anchor: ALLOW (revocation r gone; head, row hash and MAC at the checkpoint all match)
rollback_integration_test.go:442: warm anchor: DENY (… rollback detected): ledger reports 1 facts up to seq 70 for these targets, the verified c…
rollback_integration_test.go:448: cold anchor: DENY (… ledger: entry missing (pruned, rolled back, or wrong ledger): expecte…
rollback_integration_test.go:455: reconcile: refused (… ledger entries 1..70 are not the checkpointed chain (rows 69, linked false))
rollback_integration_test.go:314: 41 appends, 49 checkpoints, 317 allowed decisions, 75 reconciles, 0 false alarms
```

## AI review round 2 (re-review at 4679c51, 2026-11-30) → fixes

The re-review confirmed H1, M1, M2, L1, L2, L4, L6 and Info as FIXED, and could not break H1. Merged with DATA-05 (#21, `origin/data/grant-lifecycle` 9d9f75c) by a normal merge. The anchor stores and compares every kind generically, so `grant.create`, `grant.adopt` and `tenant.adoption_close` are covered. Decisions verify `TargetState` with the state key; the anchor needs no ledger key (`HashChain`).

| Finding | Fix | Test | Mutation |
|---|---|---|---|
| N1 HIGH: doc overclaim (a main-DB INSERT of a new grant has no ledger fact) | Claims scoped to restore/backup operators and ledger row-level DML. Grant insertion is covered only with DATA-05 (merged). Membership re-pointing before grant creation remains (DATA-05 F2(a)) | DATA-05's `TestGrant*` on the merged tree | — (doc) |
| L3/N3: the cold path bypassed the CAS; every caller cleared the flag | Single-flight for all refreshes; only the starter clears it; monotonicity and extension inside the flight | `TestAnchor/N3…`: 20 cold callers → 1 WORM read; 8 callers while 8 checkpoints land → no ErrInvalid | R-N3 → `20 cold callers: 20 WORM reads (want 1)` |
| N2 MED: the cold start was bounded by `Timeout`; a timeout was stored as sticky | `ColdStartTimeout` (default 10 min); pre-first-success failures are not sticky; `Sync` for warm-up | `TestAnchor/N2…` (ledger 150 ms, Timeout 20 ms) | R-N2 → `warm-up longer than Timeout but within ColdStartTimeout: ledger unavailable: context deadline exceeded` |
| N4 LOW: deliberate split of read permissions | 42501 on the verification read → sticky ErrInvalid. Other read failures → cache until MaxAge (documented) | `TestAnchor/N4…` | R-N4 → `permission error treated as an outage (cache kept): <nil>` |
| N5 LOW: O(n) work per write; coalescing | Documented; at most one write in flight plus one pending | `TestRollbackAnchor/N5…`: `200 notifications → 3 checkpoints in total` | R-N5 (buffer 1000) → `200 notifications produced 67 checkpoints` |
| L1 caveat: Bootstrap on a non-empty ledger | `BootstrapHead` is required when head > 0 and must equal the head; runbook makes it a one-time human action after inspection | `M2/L1/L2…` (missing head and wrong head refused) | R-L1c → `bootstrap on a non-empty ledger without BootstrapHead accepted` |

R-M1 was re-run after the refresh redesign (the hook now calls `Anchor.Sync`): `decision: false rollback alarm`.

Mutation not run: making pre-first-success failures sticky again. It is not observable, because a sticky failure also triggers a refresh on the next call.

Observed (verbatim, merged tree):
```
rollback_integration_test.go:327: 50 appends, 55 checkpoints, 378 allowed decisions, 110 reconciles, 0 false alarms
rollback_integration_test.go:393: 200 notifications → 3 checkpoints in total
rollback_integration_test.go:495: plain paste refused by the ledger trigger: ERROR: ledger entries must extend the hash chain (SQLSTATE 42501)
rollback_integration_test.go:521: without anchor: ALLOW (revocation r gone; head, row hash and MAC at the checkpoint all match)
--- PASS: TestRollbackAnchor (8.18s)
```

## Limits
- **Local simulation.** The operator of the containers can delete RustFS data, read the DEV seed and use the OpenBao root token. Production needs a separate account/admin, COMPLIANCE retention and a KMS key policy (`rollback-resistance.md` §6). None of it was provisioned.
- **Window.** Revocations after the newest checkpoint: normally ms, worst case the writer interval, or `MaxAge` during an outage. A cold reader can accept a recent-but-not-newest checkpoint (≤ `MaxAge`).
- **Untested adapters.** AWS S3 (same API as tested), AWS KMS, GCS and Cloud KMS are compile-tested only.
- **No wiring.** `cmd/control` does not construct the Lifecycle yet. `bbkasdecide` runs with `DisableAnchor` (explicit env `BBKD_ROLLBACK_ANCHOR=disabled-dev-only`): joint rollback is NOT detected there until it is wired (open finding).
- **Ledger SQL operator out of scope.** An operator who can rewrite the ledger's functions or catalog and holds the MAC key.
- **Scale.** The cold start reads the whole ledger; memory holds one fact per entry; `VerifyPrefix` is O(entries) per reconcile and per checkpoint write.
- **Key rotation.** The Anchor accepts a single pinned key, so rotation needs a planned window.
- **DoS by WORM writers.** Anyone who can write to the WORM prefix can force denials. This is fail closed, by choice.
