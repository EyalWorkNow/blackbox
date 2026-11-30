# ROLLBACK-WIRING evidence: the rollback anchor in the running services

- Date: 2026-11-30 · Author: Claude (workstream F-anchor) · Branch `rollback/anchor-wiring` from main `42c0448`
- Evidence level: **INTEGRATION_TESTED (LOCAL only: PostgreSQL 18.7, RustFS 1.0.6 Object Lock COMPLIANCE, DEV Ed25519, OpenBao 2.7.3 dev mode) · ADVERSARIAL_TESTED (mutations below)**. Not AI_REVIEWED by an independent reviewer, not HUMAN_REVIEWED.
- **Not verified against any real external WORM or KMS.** AWS S3 / AWS KMS / GCS / Cloud KMS adapters are compile-only; the KMS ones are refused by the wiring (`not wired`). No cloud account was used or bought.
- Design and limits: `docs/security/rollback-resistance.md`, ADR-0010, runbook `docs/ops/rollback-anchor.md` §1a.

## 1. Why the anchor was disabled (investigation)
The library (`internal/checkpoint`, PR ROLLBACK) was complete, but nothing built it from configuration:
- `bbkasdecide serve|reconcile` and `control reconcile` had no settings for the WORM endpoint, bucket, prefix or credentials, the pinned public key, the signer, retention or the reader bounds (MaxAge, MaxSkew, Refresh, ColdStartTimeout).
- No process ran a `checkpoint.Writer`. `Lifecycle.Notify` existed, but the appends happen in other processes (`bbkasdecide serve` revokes, the Data Pool API creates grants), so in-process Notify could not reach a writer.
- There was no bootstrap path for the first checkpoint (a one-time human action) and no WORM in the dev stacks.
- Hence the explicit `…_ROLLBACK_ANCHOR=disabled-dev-only` in `infra/dev/opentdf/compose.yaml` and `infra/dev/datapool/up.sh`, and an unconditional refusal otherwise. Joint DB+ledger rollback was not detected in any running service.

## 2. What changed
- `internal/anchorwire`: `Load(lookup, prefix, Reader|Writer)` reads `<P>ENV`, `<P>ROLLBACK_ANCHOR`, `<P>LEDGER_ID`, `<P>ANCHOR_*` (P = `BBKD_` / `BLACKBOX_`, no new prefix). Every missing/malformed/forbidden setting is an error, so the process refuses to start. `CheckWORM`/`WaitWORM` refuse a bucket without Object Lock or an unreachable WORM at start-up. `RunWriter` = interval + ledger-head watch (`max(seq)` poll) so appends from any process are checkpointed. `Bootstrap` requires the inspected head (hex or `empty`) and an empty prefix.
- WORM credentials come only from `<P>ANCHOR_WORM_CREDENTIALS_FILE`, a file of mode 0600 or stricter (start-up refuses group/other-readable files); never from environment values (gitleaks-safe, orchestrator request). The dev stacks bake it into the local-only control image as 0400 (opentdf) or keep it in `secrets/` (datapool).
- Environment rules: only exactly `dev`/`test` is development; anything else (unset, `prod`, typos) is production (shared rule); `disabled-dev-only` only with ENV `dev`/`test` (ERROR log + stderr warning); `dev-ed25519` signer only in dev/test; `http` WORM/OpenBao endpoints only in dev/test; `aws-kms`/`gcp-kms` refuse (not wired); `REFRESH ≤ MAX_AGE/4`, `RETAIN > MAX_AGE`, `INTERVAL < MAX_AGE`.
- `bbkasdecide serve`: anchor on every decision (`checkpoint.HashChain`: the process keeps holding only the ledger STATE key). `bbkasdecide reconcile`, `control reconcile`: anchor on every reconcile + the writer. New subcommands `bbkasdecide anchor-bootstrap`, `control anchor-bootstrap`.
- `checkpoint.Writer.OnWrite` (log hook); `checkpoint.Anchor.Status()` read-only health view for `/readyz` and the admin console (requested by the orchestrator).
- Decision logs now carry the error text for pending decisions (so "rollback detected" is visible).
- Dev stacks run WITH the anchor: `infra/dev/opentdf` (service `worm` = RustFS 1.0.6 pinned by digest, bucket `bb-anchor`, DEV Ed25519 key generated per clean run, bootstrap in `up.sh` §7b) and `infra/dev/datapool` (service `worm`, bootstrap once per ledger id; stack name/ports now overridable with `BB_POOL_NAME`/`BB_POOL_PORT_BASE`).
- Enterprise demo step **R** and ent mutants **M11/M12**.

## 3. Commands
```
go test -count=1 ./services/control/internal/anchorwire/ ./services/control/internal/checkpoint/
make integration IT=bb-f1-it IT_PG_PORT=57432 IT_S3_PORT=57434 IT_BAO_PORT=57436 \
  IT_ARGS='-timeout 40m -v -run "TestAnchorWiring|TestRollbackAnchor|TestS3ObjectLockWORM|TestBaoTransitSigner|TestAnchor|TestDisabledOnlyInDevOrTest|TestMisconfigRefused|TestValidConfig"'
BB_ENT_NAME=bb-f1 BB_ENT_PORT_BASE=574 BB_ENT_WAIT_ITER=1500 make ent-demo
BB_ENT_NAME=bb-f1 BB_ENT_PORT_BASE=574 BB_ENT_WAIT_ITER=1500 MUTANTS=M11,M12 make ent-mutation
make lint && make test
go run github.com/zricethezav/gitleaks/v8@v8.30.1 git --redact --log-opts="origin/main..HEAD" .   # no leaks found
```

## 4. Observed output
Unit (`go test ./services/control/internal/anchorwire/ ./services/control/internal/checkpoint/`), all PASS:
```
--- PASS: TestDisabledOnlyInDevOrTest   (env "prod"/"production"/"staging"/""/"Dev"/"devel" + disabled-dev-only: refused)
--- PASS: TestValidConfig
--- PASS: TestMisconfigRefused          (26 cases: no env, unknown mode, no bucket/prefix/ledger id/credentials/pinned key,
                                         bad key, bad durations, REFRESH>MAX_AGE/4, RETAIN<=MAX_AGE, INTERVAL>=MAX_AGE,
                                         no/unknown signer, short seed, aws-kms/gcp-kms not wired, dev signer in prod/staging,
                                         http WORM/OpenBao in prod, OpenBao without token, endpoint not a URL,
                                         credentials file missing / group-readable / incomplete)
--- PASS: TestAnchorStatus
```
Integration, against PostgreSQL 18.7 + RustFS 1.0.6 + OpenBao 2.7.3 dev (persistent `bb-f1-it-*` containers, ports 57432/57434/57436, same env as `make integration`), run on commit d67fe9b:
```
anchorwire_integration_test.go:239: append seq 4 checkpointed (counter 5) after 320ms by the head watch
anchorwire_integration_test.go:265: revocation seq 6 anchored by counter 16
anchorwire_integration_test.go:273: main DB restored alone: allowed=false err=db: authorization state not reconciled — failing closed: ...
anchorwire_integration_test.go:281: ledger restored alone: allowed=false err=db: authorization state not reconciled — ... (DATA-04 already refuses a ledger older than the DB)
anchorwire_integration_test.go:288: anchored reconcile: refused (db: rollback anchor check failed — failing closed: checkpoint: ... (rollback detected): ledger head 5 < checkpoint seq 6 ...
anchorwire_integration_test.go:304: DB+ledger restored together: without anchor ALLOW; with env-wired anchor allowed=false err=... rollback anchor check failed ... (rollback detected) ...
anchorwire_integration_test.go:340: empty prefix: DENY; writer: refuses; wrong bootstrap heads: refused; re-bootstrap of an existing chain: refused
anchorwire_integration_test.go:381: forged: DENY (... not authentic, malformed or out of order: bad signature on inj-forged/...)
anchorwire_integration_test.go:381: malformed: DENY (... unexpected EOF)
anchorwire_integration_test.go:381: wrong-ledger: DENY (... checkpoint for ledger 00000000-...)
anchorwire_integration_test.go:381: renamed: DENY (... name inj-renamed/18446744073709551609 does not match counter 1)
anchorwire_integration_test.go:452: warm reader shown counter 2 after 4: DENY (... not authentic, malformed or out of order: WORM returned counter 2 ...)
anchorwire_integration_test.go:460: RESIDUAL reproduced: cold reader accepts an older checkpoint younger than MaxAge
anchorwire_integration_test.go:468: cold reader shown an older checkpoint beyond MaxAge: DENY (stale)
anchorwire_integration_test.go:488: partition: served from cache, DENY after 5s (... newest verified checkpoint is too old ...)
anchorwire_integration_test.go:503: cold reader during partition: DENY (... ListObjectVersions, exceeded maximum number of attempts ...)
anchorwire_integration_test.go:507: partition healed: ALLOW again
anchorwire_integration_test.go:551: after the lead passed: writer resumes, reader recovers (sticky cleared by a newer verified checkpoint)
anchorwire_integration_test.go:620: 30 writes: 15 stored, 15 lost the put-once race (ErrExists), 0 other errors
anchorwire_integration_test.go:668: PUT cut mid-body: operation error S3: PutObject, exceeded maximum number of attempts, 1, ... request send failed ...
anchorwire_integration_test.go:676: objects after the three interrupted writes: 2 (bootstrap + the landed one)
anchorwire_integration_test.go:690: restarted writer stored counter 3; readers allow
anchorwire_integration_test.go:727: checkpoint counter 1 signed by OpenBao transit ecdsa-p256 (least-privilege token), verified with the pinned key
anchorwire_integration_test.go:738: no Object Lock: anchor WORM bucket bb-plain-...: ... GetObjectLockConfiguration ... 404 ... ObjectLockConfigurationNotFoundError
--- PASS: TestAnchorWiring (153.20s)   (12/12 subtests PASS)
--- PASS: TestRollbackAnchor (161.08s) (8/8 subtests PASS; "13 appends, 28 checkpoints, 137 allowed decisions, 37 reconciles, 0 false alarms")
ok  github.com/EyalWorkNow/blackbox/services/control/internal/db  314.325s
```
Test matrix (task item 4) → subtest: missing checkpoints → `missing_checkpoints`; invalid/forged → `invalid_or_forged…` (4 kinds, sticky); stale → `stale…`; substitution → `substitution…`; DB / ledger / combined rollback → `rollback_of_the_DB…`; WORM partition → `network_partition…` (real TCP proxy cut); clocks → `clock_discrepancies…` (writer +30 s, −30 s, +2 s); concurrent writers → `two_writers_race…`; interrupted write + restart → `interrupted_checkpoint_write…` (put refused, put landed/reply lost, connection cut mid-body).

DB-only and ledger-only restores were already denied by DATA-04 (fingerprint, ledger older than DB); the anchor adds the joint case. Both are asserted.

`make integration IT=bb-f1-it … IT_ARGS='-run "TestAnchorWiring|TestRollbackAnchor|…"'` on commit 4649f4a (host load average ~70): all unit/WORM/Bao tests PASS, but `TestAnchorWiring/clock_discrepancies` (a 7 s writer lead was within MaxSkew once the refresh ran seconds later; lead raised to 30 s in d67fe9b) and the pre-existing `TestRollbackAnchor/M1_concurrent` ("not enough concurrent activity to mean anything", a load guard) FAILED. Both pass in the run above. Re-run `make integration` on a quiet host before merge.

**Final `make integration` on the merge with main 8665c88 (a5df30c), raw:**
```
--- PASS: TestDisabledOnlyInDevOrTest · TestValidConfig · TestMisconfigRefused
ok  github.com/EyalWorkNow/blackbox/services/control/internal/anchorwire   0.291s
--- PASS: TestAnchor · TestAnchorStatus · TestAnchorFirstDecisionAfterIdle
--- PASS: TestS3ObjectLockWORM (4.61s)
--- PASS: TestBaoTransitSigner (0.75s)
ok  github.com/EyalWorkNow/blackbox/services/control/internal/checkpoint   5.923s
--- PASS: TestAnchorWiring (143.12s)     12/12
--- PASS: TestRollbackAnchor (102.98s)   8/8
ok  github.com/EyalWorkNow/blackbox/services/control/internal/db           246.219s
make exit=0
```
`make lint` clean and `make test` (race) all ok on a5df30c.

Earlier run on commit d2be10a, raw: (an earlier run on 70ffbaf also passed; the run on 4ae90d2 failed `substitution` once: a warm caller used the cache while its refresh ran on a now-fast host; the test now polls, d2be10a)
```
--- PASS: TestDisabledOnlyInDevOrTest · TestValidConfig · TestMisconfigRefused · TestAnchor · TestAnchorStatus
--- PASS: TestAnchorFirstDecisionAfterIdle (0.00s)
--- PASS: TestS3ObjectLockWORM (1.31s)
--- PASS: TestBaoTransitSigner (0.22s)
--- PASS: TestAnchorWiring (147.94s)     12/12 subtests PASS
--- PASS: TestRollbackAnchor (84.85s)    8/8 subtests PASS
make exit=0
```

`make lint`: clean. `make test` (race): all ok.

**Enterprise demo** (`BB_ENT_NAME=bb-f1 BB_ENT_PORT_BASE=574 BB_ENT_WAIT_ITER=1500 make ent-demo`, clean state, commit e25c8b5; d2be10a only changes the unset-ENV default, which the dev stack (explicit `BBKD_ENV=dev`) does not use), raw step R:
```
[ent-up] rollback anchor: DEV bootstrap (RustFS Object Lock bucket, first checkpoint over the current ledger head)
{"level":"INFO","msg":"first checkpoint written","counter":1,"seq":2,"head":"ab3701…","prefix":"ledger/7afa2c7f-…/"}
=== STEP R: joint DB+ledger rollback: both databases restored to the backup taken BEFORE the revocation -> DENY at the KAS decision (rollback anchor, LOCAL RustFS WORM + DEV signer)
    PASS [R] revocation (ledger seq 4) is covered by a signed checkpoint in WORM (reconciler log 'checkpoint written')
    both databases restored: ledger head now 2 (< anchored 4); the restore is internally consistent
    PASS [R] setup: the restored ledger predates the revocation
    PASS [R] alice (revoked after the backup) after the joint restore -> decision=deny reason=DEPENDENCY_UNAVAILABLE
    PASS [R] hand-built capability request via gateway after the joint restore -> HTTP 503 permit=false dek_share_bytes=0  body=capability refused: {"reason":"AUTHZ_PENDING"}
    PASS [R] reconciler refuses to reconcile the restored databases (rollback detected)
    PASS [R] checkpoint writer refuses to sign the rolled-back ledger
    PASS [R] same, with bb.authz_state forged as freshly reconciled (reconciler stopped) -> decision=deny reason=DEPENDENCY_UNAVAILABLE
    PASS [R] control decision log names the rollback anchor (checkpoint: ... rollback detected): the decision-time check denies on its own
ALL STEPS PASSED (0, T, P, 1-10, E1-E6, I1-I6, G0-G8, U, R). Evidence level claimed: INTEGRATION_TESTED (dev stack, not production).
ent exit=0
```
Two layers deny the joint restore in the running stack: the anchored reconciler refuses (so DATA-04 closes decisions), and, when the operator also forges `bb.authz_state` as fresh, the decision-time anchor in `bbkasdecide serve` denies on its own (`ledger is behind or diverges from the newest signed checkpoint`).

Earlier demo attempts failed for reasons recorded honestly: Keycloak boot timeouts and an expired Keycloak admin token under host load (fixed: token refresh in `provision-keycloak.sh`), a script edited while it ran (my error), an untraversable `/bb/anchor` directory from `COPY --chmod` (fixed: `/bb/worm.cred`), and the idle-stale bug (§5b).

## 5. Mutations
Each mutant applied with an exact-once text replacement, `git diff --numstat` checked non-empty, suite run, file restored (`git diff` clean afterwards).

| # | Mutation (file) | Guarding test | Result |
|---|---|---|---|
| MW1 | disabled-dev-only accepted in any ENV (anchorwire.go) | TestDisabledOnlyInDevOrTest | KILLED |
| MW2 | dev Ed25519 signer accepted outside dev/test | TestMisconfigRefused/prod_dev_signer, staging_dev_signer | KILLED |
| MW3 | http WORM endpoint accepted outside dev/test | TestMisconfigRefused/prod_http_worm | KILLED |
| MW4 | any non-empty ENV counts as dev (`isDev`) | TestDisabledOnlyInDevOrTest, TestMisconfigRefused/typo_env_is_production | KILLED |
| MW5 | pinned public key optional | TestMisconfigRefused/no_pinned_key | KILLED |
| MW6 | RETAIN ≤ MAX_AGE accepted | TestMisconfigRefused/retain_below_max_age | KILLED |
| MW7 | aws-kms/gcp-kms accepted | TestMisconfigRefused/aws_kms_not_wired, gcp_kms_not_wired | KILLED |
| MW8 | group/other-readable credentials file accepted | TestMisconfigRefused/credentials_world-read | KILLED |
| IM1 | head watch never calls `Notify` | TestAnchorWiring/head_watch: `append not checkpointed within 10 s (writer interval 1h)` | KILLED |
| IM2 | `CheckWORM` ignores `ObjectLockEnabled` | TestAnchorWiring/start-up | **SURVIVED**: masked, RustFS answers 404 `ObjectLockConfigurationNotFoundError` for an unlocked bucket, which is already refused; the field check is a second layer for stores that answer `Disabled` |
| IM3 | bootstrap accepts a non-empty prefix | TestAnchorWiring/missing: `second bootstrap on a prefix with a chain: <nil>` | KILLED |
| M11 | `bbkasdecide serve` disables the anchor (ent, `MUTANTS=M11 make ent-mutation`) | demo step R | KILLED: `FAIL [R] same, with bb.authz_state forged as freshly reconciled (reconciler stopped) -> decision=allow` — without the decision-time anchor the forged-ready restore RELEASES the key |
| M12 | `bbkasdecide reconcile` disables the anchor (ent) | demo step R (`reconciler refuses …`) | **NOT RUN to completion**: three attempts never reached the demo (mutant first did not compile — fixed in 28fc1fa; then Keycloak timed out twice on the overloaded shared host). Expected kill point: `reconciler refuses to reconcile the restored databases`. Open. |


## 5b. Bug found by wiring (fixed)
The first enterprise-demo run with the anchor wired denied the very first key release (`STEP 5 … reason=DEPENDENCY_UNAVAILABLE`; control log: `checkpoint: newest verified checkpoint is too old: 2m2.148s old (max 1m0s)`) although the writer had stored a checkpoint every 10 s. Cause: `bbkasdecide serve` made no decision for > MaxAge after start-up; the next decision found a stale cache, started a refresh but, being "warm", did not wait for it. Fix (4ae90d2): a cached checkpoint older than MaxAge counts as not ready, so the caller waits for the refresh (bounded by its ctx) and still denies if no fresh checkpoint exists. Regression test `TestAnchorFirstDecisionAfterIdle`: without the fix `first decision after idle: … newest verified checkpoint is too old: 5m0s old (max 1m0s)` (FAIL), with it PASS. The library tests did not catch it because their decisions were never idle for MaxAge.

## 5c. Independent review of d2d98a1 (orchestrator) and fixes
No fail-open path was found. Findings and what changed:

| # | Finding | Fix | Test (mutation) |
|---|---|---|---|
| M1 | Data Pool `control serve` Lifecycle had no anchor | reader anchor wired into `dataPool()` (`Lifecycle.Anchor`, `checkpoint.HashChain`); becomes effective on every pool request when `VerifyActorTx` (A1, #33) checks it. Until then a joint restore **plus a forged `bb.authz_state`** is NOT detected on the Data Pool read path (documented in rollback-resistance.md item 10, ADR-0010) | wiring only; enforcement is #33's |
| M2 | no production bounds | outside dev/test: `RETAIN` ≥ max(720h, `RETAIN_MIN`), `MAX_AGE` ≤ 15m, `MAX_SKEW` ≤ 2m, `COLD_START_TIMEOUT` ≤ 30m; everywhere `INTERVAL` < `MAX_AGE`/2 | MW9–MW12 KILLED |
| M3 | bootstrap could start a second chain | prefix must be `<base>/<LEDGER_ID>/`; bootstrap refuses objects under the base prefix and checkpoints of the ledger anywhere else in the bucket; TOFU residual documented | MW13 KILLED; IM4 KILLED (message changes: the second check still refuses, defence in depth); IM5 KILLED |
| L1 | credentials file checks | opened once with `O_NOFOLLOW`; fstat: regular file, owner = process euid, no group/other bits | MW14–MW16 KILLED (MW15 via a valid mutant `_ = s.Uid; return ok`) |
| L2 | Bao token in env | `…_ANCHOR_BAO_TOKEN_FILE` with the same checks | MW17 KILLED; OpenBao subtest uses the file |
| L3 | decision unbounded; age measured before wait | `bbkasdecide` decisions bounded by 10 s; `Snapshot` re-reads the clock after waiting | MU-L3 KILLED (`TestAnchorAgeAfterWait`); the 10 s bound itself is not mutation-tested |
| L4 | writer calls unbounded | `Writer.WriteTimeout` (30 s default) per Write in `Run`; reader MaxAge vs writer interval cannot be cross-checked across processes: documented rule MAX_AGE ≥ 2 × INTERVAL + WATCH | IM6 KILLED (`writer stalled on a hung WORM`) |
| L5 | Status() unused | `bbkasdecide` `GET /v1/readyz` (mTLS): `ok`/`stale`/`denied`/`disabled`, 200 only for ok/disabled, no hashes; `AnchorStatus` interface | MU-R KILLED (`TestReadyz`) |
| M12 | ent mutant incomplete | wiring extracted into `decisionLifecycle` / `anchoredReconciler`; unit test `TestAnchorWiredIntoDecisionsAndReconcile` | MU-M11, MU-M12 KILLED (unit). ent M12 still not run end-to-end (Keycloak) |

Final `make integration` after the review fixes (commit a257880), raw:
```
--- PASS: TestAnchorWiredIntoDecisionsAndReconcile · TestReadyz
ok  github.com/EyalWorkNow/blackbox/services/control/cmd/bbkasdecide       0.050s
--- PASS: TestDisabledOnlyInDevOrTest · TestValidConfig · TestMisconfigRefused (0.28s) · TestSecretFileOwner
ok  github.com/EyalWorkNow/blackbox/services/control/internal/anchorwire   0.433s
--- PASS: TestAnchor · TestAnchorStatus · TestAnchorFirstDecisionAfterIdle · TestAnchorAgeAfterWait · TestS3ObjectLockWORM · TestBaoTransitSigner
ok  github.com/EyalWorkNow/blackbox/services/control/internal/checkpoint   7.735s
--- PASS: TestAnchorWiring (157.72s)    13/13 subtests (new: operator bootstrap TOFU; hung-WORM write bound)
--- PASS: TestRollbackAnchor (95.02s)   8/8
ok  github.com/EyalWorkNow/blackbox/services/control/internal/db           252.871s
make exit=0
```
`make lint` clean, `make test` (race) ok. The enterprise demo was NOT re-run after the review fixes (last clean pass: e25c8b5); the dev compose values satisfy the new rules (prefix `ledger/<id>/`, INTERVAL 10 s < MAX_AGE/2 = 30 s).

## 5d. Re-review of f7e6bd7 (orchestrator) and fixes
No new fail-open; M2, L1, L2, L4, L5 confirmed fixed. Remaining items:

| # | Finding | Fix | Mutation |
|---|---|---|---|
| N1 | no ceiling for TIMEOUT / WATCH | outside dev/test `TIMEOUT` ≤ `MAX_AGE`/4; `WATCH` ≤ `INTERVAL` everywhere | MW18, MW19 KILLED |
| N2 | a FIFO at a secret path could hang start-up | open with `O_NOFOLLOW\|O_NONBLOCK`, then refuse non-regular files | MW22 KILLED (`open of a FIFO hung`) |
| N3 | Kubernetes projected Secret volumes | not followed/accepted; supported pattern documented: init container copies into an in-memory `emptyDir` as the service user, mode 0600 (runbook §1a) | doc only |
| N4 | bootstrap allowed one ledger per bucket | refuse only if the exact target prefix holds any object, or checkpoint-named objects (`^[0-9]{20}$`) of THIS ledger exist under any `<base>/<LEDGER_ID>/`; other ledgers and unrelated objects may share bucket and base | IM7 KILLED (message changes: the other check still refuses), IM8 KILLED (`want "exist under another prefix", got <nil>`), IM9 (over-broad check) KILLED: first bootstrap next to another ledger's chain fails |
| N5 | bootstrap's list rights | documented: bucket-wide `s3:ListBucketVersions` for a separate short-lived bootstrap identity; runtime writer keeps prefix-scoped rights | doc only |
| N6 | fixed write timeout | `…_ANCHOR_WRITE_TIMEOUT` (default 30 s) < `MAX_AGE`, production ≤ `MAX_AGE`/2; runbook explains the O(ledger entries) `VerifyPrefix` cost | MW20 KILLED |
| M3 | ledger id format | `…_LEDGER_ID` must be a canonical lowercase UUID | MW21 KILLED |

## 6. Open findings and limitations
- **LOCAL only.** RustFS and the DEV signer are run by the same person who could roll back the databases; the dev stacks prove code behaviour, not operator separation (rollback-resistance.md §5–6).
- **Dev stacks share one WORM credential** (RustFS root) between writer and readers, and the DEV seed sits in an env var. Production needs separate Put/Get/List vs Get/List identities and a non-exportable KMS key.
- **AWS/GCP**: no default credential chain is wired (static keys only); `aws-kms`/`gcp-kms` signers refuse start-up; GCS WORM not wired. Needs a human/INFRA decision and a real-account test (runbook §4).
- **Data Pool API reads**: the anchor is wired into `control serve` but only checked once #33 (`VerifyActorTx`) lands; until then a joint restore plus a forged `bb.authz_state` is not detected there.
- **Writer clock ahead then corrected**: a writer whose clock jumped ahead writes a future-dated checkpoint; readers deny (ErrInvalid) and the corrected writer refuses to extend it until real time is within 5 s of it, so decisions stay closed for about (lead − 5 s). Fail-closed, shown in `TestAnchorWiring/clock…`.
- **Cold reader + older valid checkpoint** within MaxAge is accepted (documented residual §3.2), reproduced by the test.
- **Window** (rollback-resistance.md §3.1) unchanged: in the dev stack interval 10 s, watch 1 s, refresh 1 s.
- `BLACKBOX_ENV` for `control serve` (`config.Load`) still accepts `dev|staging|prod` only; the anchor loader also accepts `production`/`test`. Aligning them is for workstream E (config table).
- Under the shared host's load (load average ~70) timing-sensitive subtests needed generous bounds (MaxAge 6 s for staleness/partition subtests, 1 h where staleness is not the subject).

## 7. Shared contracts changed
- New config (existing prefixes): `BBKD_ENV`, `BBKD_ANCHOR_*`, `BLACKBOX_ANCHOR_*` (list in runbook §1a; WORM credentials only via `…_ANCHOR_WORM_CREDENTIALS_FILE`); `BBKD_LEDGER_ID` now also read by `serve`; `<P>ROLLBACK_ANCHOR` now `worm` | `disabled-dev-only` (dev/test only).
- New subcommands: `bbkasdecide anchor-bootstrap`, `control anchor-bootstrap`.
- New exported API: `checkpoint.Anchor.Status() AnchorStatus`, `checkpoint.Writer.OnWrite`.
- No migration.

personal-data pre-commit check: clean
