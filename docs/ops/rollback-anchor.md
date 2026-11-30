# Runbook: revocation-ledger rollback anchor (WORM + KMS checkpoints)

Applies to `services/control/internal/checkpoint`. Design: `docs/security/rollback-resistance.md`, ADR-0010.
Status: the procedures below are **DESIGNED**. Only the local setup (§1a dev stacks, §2) has been executed. Nothing here has been run against a real cloud account.

## 1. Configuration (per ledger)

| Setting | Suggested | Notes |
|---|---|---|
| Writer interval | 10 s | Plus an immediate write after each append (`Lifecycle.Notify = writer.Notify`) |
| WORM prefix | `ledger/<ledger_id>/` | One prefix per ledger identity. A cloned ledger gets a new id and a new prefix |
| Retention | ≥ the longest DB/ledger backup retention (≥ 30 d) | COMPLIANCE mode. It cannot be shortened, even by the account root |
| Anchor `MaxAge` | 60 s | Decisions close if no fresh checkpoint arrives for this long |
| Anchor `MaxSkew` | 5 s | NTP is required on all hosts |
| Anchor `Refresh` | 1 s | A WORM list+get at most once per second per process. Must be > 0 and ≤ `MaxAge`/4. It adds to the window |
| Anchor `Timeout` | 2 s | Bound on one refresh (WORM read + chain extension). The other callers use the cache meanwhile |
| Anchor `Ledger` | ledger store with the MAC key | The chain is verified from genesis at process start. This costs one O(entries) read and memory |
| Writer `ReaderMaxAge` | = Anchor `MaxAge` | `Retain` must exceed it |
| Writer `Bootstrap` | `true` only for the very first run, then removed | **One-time human action.** First inspect the ledger: verify the chain (`ledger.Store.Since(0)`), and compare its head with the latest ledger backups and the audit trail. On a ledger with entries, also set `BootstrapHead` to the inspected head hash; any other head is refused. With an empty prefix and no `Bootstrap`, the writer refuses. A wrong bucket or deleted objects must not restart the chain |
| Anchor `ColdStartTimeout` | 10 min | Bounds the from-genesis verification at process start. Run `go anchor.Sync(ctx)` at startup to warm up; decisions deny until it completes |
| Prefix | must end in `/` | |
| Public key | pinned PEM in config | Never fetched from the KMS at runtime |

Wiring rule: set **both** `Lifecycle.Anchor` and `Reconciler.Anchor`. Without one, decisions and reconciles **fail** unless `DisableAnchor` is set. That flag is for tests and dev tools only, and it means a joint rollback is not detected.

### 1a. Process wiring (ROLLBACK-WIRING, `internal/anchorwire`)

| Process | Anchor | Writer | Chain source |
|---|---|---|---|
| `bbkasdecide serve` (key-release decisions) | yes, every decision | no | `checkpoint.HashChain` (holds only the ledger STATE key) |
| `bbkasdecide reconcile` | yes, every reconcile | **yes**: interval + ledger-head watch | `ledger.Store` with the MAC key |
| `control reconcile` (Data Pool) | yes, every reconcile | **yes** | `ledger.Store` with the MAC key |
| `bbkasdecide anchor-bootstrap` / `control anchor-bootstrap` | – | first checkpoint only (one-time human action) | `ledger.Store` |
| `control` API (Data Pool) | yes, reader (`checkpoint.HashChain`), in `Lifecycle.Anchor`. Effective once `Lifecycle.VerifyActorTx` (A1, PR #33) checks it on every pool request; until then the pool read path still decides in SQL only | no | `checkpoint.HashChain` |

The writer notices appends from **any** process: it polls `max(seq)` on the ledger every `ANCHOR_WATCH` and writes a checkpoint when it moves (plus every `ANCHOR_INTERVAL`).

Environment (`P` = `BBKD_` for bbkasdecide, `BLACKBOX_` for control):

| Variable | Default | Rule |
|---|---|---|
| `P`ENV | prod | Only exactly `dev` or `test` is development. **Anything else (unset, `prod`, `staging`, typos) is production** (shared rule for every dev escape hatch; canonical value `prod`). Note: `control serve` also validates `BLACKBOX_ENV` through `config.Load` (dev\|staging\|prod); `staging` counts as production for every escape hatch |
| `P`ROLLBACK_ANCHOR | – (required) | `worm`. `disabled-dev-only` is accepted **only** with ENV `dev`/`test`, and logs an ERROR at start-up |
| `P`LEDGER_ID | – | required; canonical lowercase UUID (the checkpoint's signed ledger identity) |
| `P`ANCHOR_WORM_ENDPOINT | AWS S3 | must be `https` outside dev/test |
| `P`ANCHOR_WORM_REGION | us-east-1 | |
| `P`ANCHOR_WORM_BUCKET, `P`ANCHOR_WORM_PREFIX | – | required; the prefix must be `<base>/<LEDGER_ID>/`, which binds it to the signed ledger identity. Start-up refuses a bucket without Object Lock |
| `P`ANCHOR_WORM_CREDENTIALS_FILE | – | required; a file readable only by its owner (mode 0600 or stricter, else start-up is refused) with lines `access_key_id=…` and `secret_access_key=…`. Credentials are never read from environment values. No AWS default credential chain is wired |
| `P`ANCHOR_PUBLIC_KEY | – | required; pinned Ed25519/P-256 key, PEM or base64 DER SPKI |
| `P`ANCHOR_MAX_AGE / `_MAX_SKEW` / `_REFRESH` / `_TIMEOUT` / `_COLD_START_TIMEOUT` | 60s / 5s / 1s / 2s / 10m | `REFRESH` ≤ `MAX_AGE`/4. Outside dev/test: `MAX_AGE` ≤ 15m, `MAX_SKEW` ≤ 2m, `TIMEOUT` ≤ `MAX_AGE`/4, `COLD_START_TIMEOUT` ≤ 30m |
| `P`ANCHOR_SIGNER (writer) | – | `openbao-transit`; `dev-ed25519` only in dev/test; `aws-kms`/`gcp-kms` refuse start-up (adapters compile-only, not wired) |
| `P`ANCHOR_SIGNER_KEY_REF (writer) | – | transit key name, or the 32-byte hex seed (dev only) |
| `P`ANCHOR_BAO_ADDR / `_BAO_TOKEN_FILE` / `_BAO_MOUNT` (writer) | mount `transit` | addr must be `https` outside dev/test; the token comes only from a file with the same rules as the credentials file |
| `P`ANCHOR_RETAIN / `_RETAIN_MIN` / `_INTERVAL` / `_WATCH` / `_WRITE_TIMEOUT` (writer) | 720h / 720h / 10s / 1s / 30s | `RETAIN` > `MAX_AGE`; outside dev/test `RETAIN` ≥ max(720h, `RETAIN_MIN`) (the floor can be raised to the backup retention, never lowered); `INTERVAL` < `MAX_AGE`/2; `WATCH` ≤ `INTERVAL`. `WRITE_TIMEOUT` bounds one write, which includes `VerifyPrefix`, an O(ledger entries) scan: raise it for large ledgers (measure one write), but it must stay below `MAX_AGE` (production: ≤ `MAX_AGE`/2). The reader's `MAX_AGE` (in `serve`) is configured in another process and cannot be cross-checked: keep it ≥ 2 × the writer `INTERVAL` + `WATCH` |
| `P`ANCHOR_BOOTSTRAP_HEAD (bootstrap only) | – | the inspected ledger head hash (hex) or `empty`; any other head is refused. Bootstrap (trust on first use) also refuses if the target prefix holds any object, or if checkpoint-named objects of this ledger id exist under any other `<base>/<LEDGER_ID>/`. Other ledgers may share the bucket and base. Bootstrap needs bucket-wide `s3:ListBucketVersions`: run it with a separate, short-lived bootstrap identity; the runtime writer keeps Put/Get/List on its own prefix only |

Secret files (`…_WORM_CREDENTIALS_FILE`, `…_BAO_TOKEN_FILE`) are opened once without following symlinks and non-blocking (a FIFO is refused, not waited on); the opened file must be a regular file owned by the process user with no group/other permission bits.

**Platforms:** the anchor runs on Linux/macOS only. On other systems (Windows) the secret-file checks are unavailable and every anchor configuration is refused at start-up (`unsupported on this OS`); only `disabled-dev-only` in dev/test works there.

**Kubernetes:** projected/mounted Secret volumes present each key as a symlink into `..data/`, usually root-owned with mode 0440/0644, so they are refused as is. The supported pattern is an **init container** that copies the secret into an `emptyDir` (`medium: Memory`) as the service user with mode 0600 (e.g. `install -m 0600 -o <uid> /secret-src/worm.cred /secret/worm.cred`), and points `…_WORM_CREDENTIALS_FILE` / `…_BAO_TOKEN_FILE` at the copy. Following symlinks or accepting group-readable root-owned files was not implemented (simplest safe option). Credential rotation then needs a pod restart.

`bbkasdecide serve` exposes `GET /v1/readyz` (mTLS, any verified client): `{"anchor":"ok"|"stale"|"denied"|"disabled"}`, 200 only for ok/disabled; no hashes or counters. Each decision is bounded by 10 s, including a wait for the anchor's refresh; each checkpoint write by 30 s.

At start-up a reader waits up to 2 min for the WORM bucket (`GetObjectLockConfiguration`) and refuses to start if it stays unreachable or has no Object Lock. Decisions deny until the first checkpoint verifies (warm-up runs in the background).

Dev stacks run **with** the anchor (LOCAL only: RustFS + DEV Ed25519 seed in an env var, root WORM credentials shared by writer and readers):
- `infra/dev/opentdf` (`make ent-up`): service `worm`, bucket `bb-anchor`, prefix `ledger/<ledger_id>/`, bootstrap in `up.sh` step 7b. Demo step R shows a joint DB+ledger restore denied at the KAS decision.
- `infra/dev/datapool/up.sh`: service `worm`, bootstrap once per ledger id, reconciler with the writer.

## 2. Local / integration (simulation only)
```
make integration IT=bb-c-it IT_PG_PORT=56332 IT_S3_PORT=56334 IT_BAO_PORT=56336 \
  IT_ARGS='-run "TestRollbackAnchor|TestS3ObjectLockWORM|TestBaoTransitSigner|TestAnchor" -v'
```
This starts PostgreSQL 18.7, RustFS 1.0.6 and OpenBao 2.7.3 in dev mode on loopback. The tests create a bucket with `ObjectLockEnabledForBucket=true`.

The local operator can delete the containers, so this proves code behaviour only.

## 3. Production setup (needs human approval; UNTESTED)

### AWS
1. Separate account `blackbox-anchor`, in its own OU. It shares no admins with the DB/backup account. Use an SCP that denies `s3:PutBucketObjectLockConfiguration` changes and `kms:ScheduleKeyDeletion` except for break-glass.
2. Create the S3 bucket with Object Lock enabled, and set a default retention of COMPLIANCE ≥ 30 days. Block public access. Require TLS (`aws:SecureTransport`).
3. Writer role (cross-account, assumed by the control plane):
   - allowed: `s3:PutObject` and `s3:GetObject*`/`ListBucketVersions` on the prefix;
   - allowed: `kms:Sign` on the key;
   - explicitly denied: `s3:Delete*`, `s3:PutObjectRetention`, `s3:BypassGovernanceRetention`, `s3:PutObjectLegalHold`.

   Reader role: Get/List only.
4. KMS key: `KeySpec=ECC_NIST_P256`, `KeyUsage=SIGN_VERIFY`. The key policy grants `kms:Sign` to the writer role only. Export the public key once (`GetPublicKey`) and pin it as PEM.
5. CloudTrail, organisation trail with data events for the bucket and the key, stored in the anchor account.
6. Code: `checkpoint.S3{Client: s3 client for the anchor account}` and `checkpoint.AWSKMS{Client, KeyID}`.

### GCP
1. Separate project in a folder with separate IAM. Create a bucket with object retention enabled (or a **locked** bucket retention policy).
2. Writer service account:
   - `storage.objects.create`/`get`/`list` on the bucket;
   - `cloudkms.cryptoKeyVersions.useToSign` on the key;
   - no delete and no retention update.
3. Key: `EC_SIGN_P256_SHA256`, protection level HSM. Pin the public key.
4. Code: `checkpoint.GCS{HTTP: oauth2 client}` and `checkpoint.GCPKMS{HTTP, KeyVersion}`.

### OpenBao (on-prem)
- Transit key `ecdsa-p256` with `exportable=false`, in a namespace administered by a team other than the DBAs.
- The signer token policy is `update` on `<mount>/sign/<key>` only.
- OpenBao is only as separate as its operators and its unseal/storage backend. If the same admin runs the DBs, OpenBao and the WORM, there is no rollback protection. Document that in the customer's deployment guide.

### First run
Start the writer before turning on the anchor in readers. The first checkpoint is written against the full verified ledger chain.

## 4. Before relying on a cloud adapter
1. Run `TestS3ObjectLockWORM` (or a GCS equivalent) against the real bucket with the **writer** credentials. The deletes, retention shortening and versioning suspension must all be refused.
2. Sign through the real KMS and verify with the pinned key.
3. Do a game-day rollback: restore DB+ledger snapshots in staging after a revocation and a checkpoint. Decisions must deny with `ErrRolledBack`.

## 5. Alerts and response

| Signal | Meaning | Action |
|---|---|---|
| `checkpoint: ledger is behind or diverges` (`ErrRolledBack`) on decisions, reconcile or writer | **A rollback or fork of the ledger was detected.** | Treat it as a security incident. Do **not** "fix" it by pointing the anchor at a new prefix or disabling it. Freeze DB/ledger admin access. Compare the WORM checkpoint (seq, hash) with ledger backups. Find who restored what. Recover by restoring a ledger that **contains** the checkpointed entry (a newer backup or PITR), then reconcile. |
| `not authentic, malformed or out of order` (`ErrInvalid`) | A forged, copied or out-of-order object in WORM, a wrong pinned key, or a future-dated checkpoint (clock) | Check NTP, the pinned key and the WORM write audit log. Unknown writers to the prefix → incident. |
| `too old` (`ErrStale`) | Writer down, WORM or KMS unreachable, or clock behind | Restore the writer and its connectivity. Decisions stay closed until a fresh checkpoint is written. |
| Writer `ErrExists` repeatedly | Two writers racing | Harmless. Run one writer. |

Changing `MaxAge`, the prefix or the pinned key is a security-relevant config change. It needs review, because a new prefix with no history accepts any current ledger.

## 6. Key rotation
1. Create the new KMS key and pin **both** public keys during the transition. (Not implemented: the Anchor takes one key today. Rotation needs a short planned window, or a code change to accept a key set.)
2. Switch the writer, wait for one checkpoint, then unpin the old key.
