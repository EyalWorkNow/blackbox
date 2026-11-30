# Rollback resistance: external checkpoints of the revocation ledger (ROLLBACK)

Status: **INTEGRATION_TESTED (local simulation only) · ADVERSARIAL_TESTED** (mutations, including both review rounds; see evidence) · AI_REVIEWED by one independent reviewer. Round 1: H1, M1, M2, L1–L6 fixed. Round 2: N1 scoped, N2–N5 and the L1 caveat fixed. AI-authored, **not human-reviewed**. Merged with DATA-05 (#21: `grant.create`, split receipt/state keys).

- Code: `services/control/internal/checkpoint/`; hooks in `db/lifecycle.go` (`Lifecycle.Anchor`, `Notify`, `DisableAnchor`) and `db/reconcile.go` (`Reconciler.Anchor`, `DisableAnchor`); ledger INSERT trigger in `ledger/ledger.go`.
- Tests: `TestAnchor` (unit), `TestS3ObjectLockWORM`, `TestBaoTransitSigner`, `TestRollbackAnchor` (integration); wiring: `TestDisabledOnlyInDevOrTest`, `TestMisconfigRefused` (unit), `TestAnchorWiring` (integration), enterprise demo step R.
- Decision: ADR-0010. Operations: `docs/ops/rollback-anchor.md`. Evidence: `docs/work/evidence/ROLLBACK.md`, `docs/work/evidence/ROLLBACK-WIRING.md`.

## 1. Problem
The DATA-04 revocation ledger is an online authority, so a restore of the main database alone cannot resurrect access (`revocation-recovery.md`). If the main database **and** the ledger are both restored to an older backup, the result is consistent. Nothing inside either database can tell, so a revoked grant comes back.

## 2. Mechanism

**Checkpoint.** Each checkpoint `{ledger_id, counter, seq, head_hash, at_us}` is signed by a KMS key (Ed25519 or ECDSA P-256/SHA-256). It is stored **put-once** in WORM under retention. Names sort newest first.

**Writer** (`checkpoint.Writer`):
- **When it writes:** every `interval`, and after every ledger append (`Lifecycle.Notify`). Bursts coalesce.
- **Before signing, both checks must pass:**
  - **`VerifyPrefix`**, run inside the ledger DB. It checks that entries `1..prev.Seq` form an unbroken chain from genesis: seqs contiguous, each `prev_hash` linked to the previous row, each hash recomputed from the row content, and the hash at `prev.Seq` equal to the previous **signed** checkpoint.
  - **`Since`**: the entries after `prev.Seq` link from that hash, and their MACs verify.
- **On failure** it refuses (`ErrRolledBack`). This covers a rolled-back ledger, a row-pasted ledger and a re-appended fork alike.
- **Empty prefix:** refused unless `Bootstrap` is set. Otherwise a wrong bucket or deleted objects would make it sign whatever ledger it sees.
  - Bootstrap is a **one-time human action**.
  - On a ledger with entries it also needs `BootstrapHead`: the head hash a human inspected. Any other head is refused.
- **Retention:** `Retain` must exceed the readers' `MaxAge`.
- **Failed write:** a failed WORM put returns no checkpoint.

**Anchor** (`checkpoint.Anchor`, the reader on every decision and every reconciliation):
- **In-memory chain.** It keeps every ledger entry up to the newest checkpoint, in process memory only.
  - The chain is verified from **genesis** against the signed checkpoints: hash links, MACs, and the final hash equal to the checkpoint.
  - It never trusts `bb.authz_state` (which the main DB controls) or a hash stored in the ledger.
  - Each new checkpoint extends the chain from the in-memory hash.
- **Decisions** (`AccessAllowed`):
  1. Take `Anchor.Snapshot` **before** reading the ledger head. A checkpoint written concurrently can then never be newer than the head that is read (review M1).
  2. Read the nonce-bound, MACed `ledger_target_state` answer.
  3. `Snapshot.Verify`: head ≥ checkpoint seq, **and** the answer's facts with seq ≤ checkpoint seq must be exactly the verified in-memory entries about those targets: none missing, none extra, none changed.
  - A ledger rebuilt underneath can therefore not drop a revocation: an old backup plus a verbatim copy of the checkpointed row (review H1), or a re-appended fork.
- **Reconciliation:**
  1. Snapshot first, then replay.
  2. `Snapshot.VerifyLedger`: head ≥ checkpoint seq, and `VerifyPrefix(1..seq)` against the **in-memory** hash.
  - A refused reconcile clears `reconciled_at`.
- **The Anchor also fails closed when:**
  - the checkpoint signature is invalid under the **pinned** key;
  - the ledger id is wrong;
  - the object name does not match the counter;
  - the checkpoint goes backwards (lower counter or seq, or checkpoints vanished);
  - its time is later than now + `MaxSkew`;
  - it is older than `MaxAge`;
  - nothing is stored;
  - WORM is unreachable with nothing cached.
  - Verification failures are **sticky**: they deny until a later refresh verifies.
- **Configuration is validated:**
  - `MaxAge`, `MaxSkew` and `Refresh` must all be > 0, with `Refresh` ≤ `MaxAge`/4;
  - `Prefix` ends in `/`;
  - the ledger is set.
- **Refresh concurrency (review L3, N3).**
  - Every refresh, warm or cold, is **single-flight** and detached from the caller. Only its starter clears the flight.
  - The monotonicity checks and the chain extension run inside it, so they always compare against the state after the previous extension.
  - A **warm** caller never waits: it uses the cached state, bounded by `MaxAge`. A cache whose checkpoint is already older than `MaxAge` is not warm (ROLLBACK-WIRING fix): the caller waits for the refresh, so the first decision after an idle period is not denied while a fresh checkpoint exists.
  - A caller with nothing verified (cold, or after an integrity failure) waits for the in-flight refresh up to its **own ctx deadline**, then denies.
- **Cold start (review N2).**
  - The first refresh verifies the whole ledger from genesis. It is bounded by `ColdStartTimeout` (default 10 min), not by `Timeout` (default 2 s, which bounds warm refreshes).
  - A timeout or outage before the first success is **not sticky**: the next call retries.
  - Call `Anchor.Sync` at process start as a warm-up.
- **Keys.** The anchor needs no ledger key. `checkpoint.HashChain` verifies sequence and hash links only, and the chain must end in a signed checkpoint hash. Decisions still use `TargetState`, authenticated with the DATA-05 **state key**.
- **Split permissions (review N4).**
  - If the ledger answers `ledger_target_state` but refuses the verification read with a permission error (42501), that is treated as an integrity failure (sticky deny), not as an outage.
  - Any other read failure of the chain extension, with the state answer still working, is treated as an outage. The cached chain is then used until `MaxAge`, which extends the window to `MaxAge`.

**Required, not optional (review M2).** `Lifecycle` and `Reconciler` refuse to decide or reconcile without an `Anchor` unless `DisableAnchor` is set explicitly. That flag is for tests and dev tools only.

**Wired into the running services (ROLLBACK-WIRING, `internal/anchorwire`).** Bootstrap is trust on first use: the operator approves the inspected head once; the checks (empty base prefix, no checkpoints of the ledger elsewhere in the bucket) reduce but do not remove the risk of approving an already rolled-back ledger at that moment.
- `bbkasdecide serve` checks the anchor on every key-release decision; `bbkasdecide reconcile` and `control reconcile` check it on every reconcile and run the checkpoint **writer** (interval + a ledger-head watch, so appends from any process are checkpointed).
- Configuration comes from the environment (`docs/ops/rollback-anchor.md` §1a). Any missing, malformed or environment-forbidden setting **refuses start-up**: no WORM bucket/prefix/credentials, no pinned key, a bucket without Object Lock, an `http` WORM or OpenBao endpoint outside dev/test, the DEV Ed25519 signer outside dev/test, the not-wired AWS/GCP KMS signers, inconsistent durations.
- `ROLLBACK_ANCHOR=disabled-dev-only` is accepted **only** when `ENV` is explicitly `dev` or `test`, and logs an ERROR at start-up. Any other `ENV` value (unset, `prod`, `staging`, typos) counts as production and the process refuses to start.
- Both dev stacks (`infra/dev/opentdf`, `infra/dev/datapool`) now run **with** the anchor (RustFS Object Lock + DEV Ed25519). The enterprise demo step R restores both databases to a backup taken before a revocation and shows the key release denied at the KAS decision.

**Defence in depth in the ledger** (`entries_chain_insert` trigger). Every INSERT, by any role, must have `seq = max+1`, `prev_hash = hash(max)`, and `hash` equal to the recomputed hash. A plain row paste is refused. The table owner or a superuser can disable the trigger. The anchor does not rely on it: the H1 test disables it and the anchor still denies.

## 3. Guarantee, stated precisely
> With an Anchor configured, a key release is refused unless both hold:
> - the newest checkpoint that verifies under the pinned key is no older than `MaxAge`;
> - the revocation ledger, as reached at decision time, reports for the decision's targets exactly the facts of the chain that this process verified from genesis up to that checkpoint.

**This detects:**
- a joint restore of the main DB and the ledger to **unmodified historical snapshots** from before the newest checkpoint;
- a restored ledger **modified at row level**: verbatim rows pasted on top of an older backup (triggers disabled or not), rows edited or removed below the checkpoint, a fork re-appended through `ledger_append` with the real MAC key, and `bb.authz_state` pointed at the checkpoint.

All of these are shown in `TestRollbackAnchor`.

**It does not hold, by design, in these cases:**
1. **The window.** The rollback target is at or after the newest checkpoint the reader has seen. Revocations after it can be undone.
   - **Normal case:** append → `Notify` → one WORM write, and then up to `Refresh` until a reader picks the checkpoint up. Never zero: `RevokeGrant` returns before the checkpoint lands.
   - **Worst case with a healthy writer:** appends from another process are picked up by the writer's ledger-head watch: `Watch` + one write (ledger checks, KMS sign, WORM put; bounded by the 30 s write timeout) + `Refresh`. If the watch misses (ledger read error), the periodic `interval` + `Refresh` still bounds it. Dev stack: 1 s + write + 1 s, at most 10 s + write + 1 s.
   - **During a writer, WORM or KMS outage:** up to `MaxAge`, then decisions close.
   - `TestRollbackAnchor/RESIDUAL_WINDOW` asserts the window.
2. **Recent-but-not-newest checkpoint.** A cold reader shown an older but valid checkpoint younger than `MaxAge` (e.g. a WORM listing rewritten on the network path) accepts it. The window then grows to ≤ `MaxAge`. Use TLS to the WORM endpoint.
3. **Main-DB rows that the ledger never saw (review N1).** The anchor protects ledger *facts*. On its own it does nothing against a DBA who INSERTs a **new** grant or membership row into the main DB: there is no ledger fact to compare.
   - This is covered only together with DATA-05 (#21, merged into this branch): a grant is effective only with a `grant.create` / `grant.adopt` entry whose digest matches the row.
   - **Remaining (DATA-05 F2(a)):** re-pointing a membership to another subject *before* the grant is created. Not closed here.
   - The claims of this document are therefore scoped to **restore/backup operators and ledger row-level DML**.
4. **Ledger SQL operator.** An operator who can change the ledger's SQL functions or catalog (e.g. make `ledger_target_state` or the `VerifyPrefix` query lie), together with the ledger MAC key, is **out of scope**. Such an operator already breaks DATA-04's authority.
   - Row-level DML, restores and pastes are in scope.
   - Without the MAC key, a forged `ledger_target_state` answer fails its MAC.
5. **Anchor infrastructure.** An attacker who controls the WORM account (can delete locked objects or the whole account) or can use the signing key, **and** can roll back the databases.
6. **Control-plane compromise.** The writer's credential can use the KMS key, and the control plane makes the decisions. Protection is against **DB and backup operators**, not against the control plane.
7. **Dev tools** that set `DisableAnchor`, and processes started with `disabled-dev-only` (dev/test only).
10. **Data Pool API reads.** `control serve` now builds the reader anchor into its `Lifecycle`, but until `Lifecycle.VerifyActorTx` checks it (A1, PR #33) the pool read paths decide in SQL only (`bb.access_allowed`, DATA-04 staleness). A joint restore is caught there only through the anchored reconciler refusing; **a joint restore combined with a forged `bb.authz_state` (marked freshly reconciled) is NOT detected on the Data Pool read path** until #33 lands. Key releases (`bbkasdecide serve`) do detect it (enterprise demo step R).
8. **Every anchor at once.** A rollback of DB, ledger, WORM and KMS together. Never claimed.
9. **Already released.** Keys or plaintext already released stay released.

## 4. Availability and clocks

| Failure | Effect |
|---|---|
| WORM unreachable for reads | Cached state until the newest checkpoint is `MaxAge` old, then **deny**. A cold reader denies immediately. A hung WORM costs at most `Timeout` for one refresher; the other callers use the cache. |
| Writer, WORM writes or KMS down | No new checkpoints → **deny** at `MaxAge` |
| Ledger unreachable | Decisions deny (DATA-04). The chain cannot extend: cached state until `MaxAge`. |
| Writer clock ahead by more than `MaxSkew` | Its checkpoints are refused → deny |
| Writer clock behind | Its checkpoints look stale → deny |

**Clock rollback on a reader (review L5).**
- The refresh cache age uses Go's monotonic clock (when `Now` is not injected), so setting the wall clock back does not extend the cache.
- Checkpoint age uses the wall clock against the writer's timestamp. A reader whose wall clock is set **back** by Δ treats checkpoints as Δ younger, which extends the outage window by Δ.
- Only a forward skew is caught (`MaxSkew`). NTP on all hosts is required.

**Costs.**
- The cold-start chain verification reads the whole ledger once per process.
- Memory holds one fact per entry.
- `VerifyPrefix` is one O(entries) scan inside the ledger DB per reconcile and per checkpoint write (review N5).
- Writes are coalesced: at most one in flight plus one pending, however many appends `Notify` (`TestRollbackAnchor/N5`: 200 notifications → 3 checkpoints).
- A decision adds no ledger round-trip, only an in-memory comparison.
- Segment snapshots are the planned remedy when ledgers grow large (ponytail note in code).

**Suggested defaults:** `interval` 10 s, `Refresh` 1 s, `Timeout` 2 s, `ColdStartTimeout` 10 min, `MaxAge` 60 s, `MaxSkew` 5 s.

## 5. Local simulation is NOT production proof
The tests use these local stand-ins:
- **RustFS 1.0.6** Object Lock COMPLIANCE. It refuses version delete, bypass-governance delete, retention shortening and versioning suspension. A delete marker does not hide a checkpoint, because the reader lists versions.
- A **DEV Ed25519** signer.
- **OpenBao 2.7.3 dev-mode** transit.

The person who runs these containers can delete them and their data, read the DEV seed, and use the dev root token. The tests show that **our code** behaves correctly against stores and signers that behave as specified. They do not show that a deployment resists rollback.

## 6. What production infrastructure must guarantee
These are human/INFRA decisions. Nothing was provisioned.

1. **A separate administrative domain** for WORM and KMS: a different account, project or org, and different humans from those who can restore DB or ledger backups. MFA root, no shared CI/CD credentials.
2. **WORM:**
   - COMPLIANCE-mode Object Lock, or a locked GCS retention policy / Locked object retention;
   - retention ≥ the longest DB/ledger backup retention (≥ 30 d suggested);
   - the writer identity has only Put/Get/List; the reader identity only Get/List;
   - TLS.
3. **KMS:**
   - a non-exportable asymmetric key (`ECC_NIST_P256` / `EC_SIGN_P256_SHA256`);
   - a key policy that allows `Sign` for the writer identity only;
   - deletion protection, and alarms on disable/schedule-deletion;
   - audit logs shipped to the separate account.
4. **Pinning:** the public key is pinned in config out of band.
5. **Alarms:** alarm on `ErrRolledBack`, `ErrInvalid`, `ErrStale` and writer errors. A rollback detection is a **security incident**.

## 7. Adapters

| Adapter | Status |
|---|---|
| `checkpoint.S3` (COMPLIANCE lock, If-None-Match put-once, lock read-back, version listing) | INTEGRATION_TESTED on RustFS 1.0.6. **AWS S3: UNTESTED** |
| `checkpoint.BaoTransit` | INTEGRATION_TESTED on OpenBao 2.7.3 dev mode. The least-privilege token can sign only |
| `checkpoint.DevEd25519` | **DEV/TEST ONLY** |
| `checkpoint.AWSKMS` | compile-tested only, **UNTESTED against AWS** |
| `checkpoint.GCS`, `checkpoint.GCPKMS` (REST; refuses several generations of a name and checks retainUntilTime) | compile-tested only, **UNTESTED against Google Cloud** |

MinIO was not needed: RustFS 1.0.6 supports COMPLIANCE Object Lock, as verified.
