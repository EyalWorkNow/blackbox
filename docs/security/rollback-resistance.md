# Rollback resistance: external checkpoints of the revocation ledger (ROLLBACK)

Status: **INTEGRATION_TESTED (local simulation only)** · ADVERSARIAL_TESTED (mutations, see evidence) · AI-authored, **not human-reviewed**.
Code: `services/control/internal/checkpoint/`, hooks in `db/lifecycle.go` (`Lifecycle.Anchor`, `Lifecycle.Notify`) and `db/reconcile.go` (`Reconciler.Anchor`).
Tests: `TestAnchor` (unit), `TestS3ObjectLockWORM`, `TestBaoTransitSigner`, `TestRollbackAnchor` (integration).
Decision: ADR-0010. Operations: `docs/ops/rollback-anchor.md`. Evidence: `docs/work/evidence/ROLLBACK.md`.

## 1. Problem
DATA-04 made the revocation ledger an online authority. A restore of the main database alone cannot resurrect access (`revocation-recovery.md`). If the main database **and** the ledger are both restored to the same older backup, the result is consistent. Nothing inside either database can tell, so a revoked grant comes back. `TestRevocationAuthority` asserted this as a KNOWN LIMITATION.

## 2. Mechanism
Checkpoints live outside that rollback domain.

- **Checkpoint.** It holds `{ledger_id, counter, seq, head_hash, at_us}` and is signed by a KMS key (Ed25519 or ECDSA P-256/SHA-256). The signed text is `blackbox.ledger.checkpoint.v1|ledger|counter|seq|hash|at`.
- **Storage.** Checkpoints are stored **put-once** in WORM under retention. The object name is `prefix + (2^64-1-counter)` in 20 digits, so the newest checkpoint sorts first.
- **Writer** (`checkpoint.Writer`).
  - When it runs: every `interval`, and after every ledger append through `Lifecycle.Notify`. Bursts coalesce into one write.
  - Before signing, it verifies the ledger chain from the previous checkpoint `(seq, hash)` to the current head with `ledger.Since`, which checks hash links and MACs. A ledger that does not extend the previous checkpoint (rolled back or forked) is **refused** (`ErrRolledBack`). Without this check the writer would sign the old head and launder the rollback. Mutation M13 shows that.
  - It verifies its own signature with the pinned public key before writing.
- **Anchor** (`checkpoint.Anchor`) is consulted on **every key-release decision** (`AccessAllowed`) and on **every reconciliation**. It denies (fails closed) when any of these holds:

| Condition | Error |
|---|---|
| Ledger head (from the nonce-bound, MACed `ledger_target_state` answer) < checkpoint seq | `ErrRolledBack` |
| The entry at checkpoint seq is missing, has a bad hash or MAC, or has a hash ≠ the checkpointed hash (forked ledger re-extended past the seq) | `ErrRolledBack` / `ErrTampered` |
| Signature invalid under the **pinned** public key, wrong ledger id, object name not matching its counter (a valid body copied under a newer name), malformed | `ErrInvalid` |
| Newest checkpoint goes backwards in this process (lower counter or lower seq than one already seen; checkpoints vanished) | `ErrInvalid` |
| Checkpoint time later than now + `MaxSkew` | `ErrInvalid` |
| Newest verified checkpoint older than `MaxAge` | `ErrStale` |
| No checkpoint stored; WORM unreachable and nothing cached | `ErrNotFound` / transport error |

  - A verification failure is sticky: every call re-reads WORM and fails again. Falling back to the cache is not allowed (mutation M9).
  - A refused reconciliation also clears `reconciled_at`, so the main database denies on its own too.
- **Defence in depth.** The head comparison and the entry comparison overlap. Removing only the head comparison (M2) still denies, because the entry at that seq is missing. Removing both (M1) resurrects the grant.

## 3. Guarantee, stated precisely
> When an Anchor is configured, a key release is refused unless the revocation ledger, as reached at decision time, contains the entry recorded in the newest checkpoint that verifies under the pinned key. That checkpoint must also be no older than `MaxAge`.
>
> Therefore a joint rollback of the main database and the ledger to any point **before the newest checkpoint** is detected, and decisions close. This is shown by `TestRollbackAnchor/joint_rollback…` (the same rollback ALLOWs without the anchor).

It does **not** hold, by design, in these cases:
1. **The window.** The rollback target is at or after the newest checkpoint. Revocations recorded after the last successful checkpoint can be undone by a joint rollback. `TestRollbackAnchor/RESIDUAL_WINDOW` asserts this so it stays visible.
   - **Normal case:** the window is "append → `Notify` → one WORM write". In tests it is milliseconds. It is never zero: `RevokeGrant` returns before the checkpoint lands.
   - **Worst case with a healthy writer:** the writer `interval`. That covers appends from another process, whose `Notify` is in-process only.
   - **During a writer or WORM outage:** the window grows until decisions close at `MaxAge` after the last checkpoint.
   - A caller that needs zero window for one revocation calls `Writer.Write` after `RevokeGrant` and waits for success (not wired in the API yet).
2. **Recent-but-not-newest checkpoints.** A fresh process (empty cache) shown an older but still valid checkpoint younger than `MaxAge` accepts it. An example is a WORM listing manipulated by someone who can rewrite WORM responses on the network path. The effective window is then up to `MaxAge`. Use TLS to the WORM endpoint, and keep `MaxAge` small.
3. **Anchor infrastructure compromise.** An attacker who controls the WORM account (can delete or replace locked objects, or the whole bucket or account) **and** can rollback the databases defeats this. So does an attacker who can use the signing key. An attacker who can only write to WORM, without the key, can cause denials (fail closed), not resurrection.
4. **Control-plane compromise.** The writer holds a credential that can *use* the KMS key. Whoever controls the control-plane process can sign any checkpoint, including one that launders a rollback. The anchor protects against **database and backup operators**, not against the control plane itself.
5. **A nil anchor.** `Lifecycle.Anchor` / `Reconciler.Anchor` = nil is the DATA-04 behaviour. Production wiring does not exist yet (`cmd/control` has no DB). Whoever wires it **must** set both. This is tracked as an open finding.
6. **Rollback of every anchor together.** DB, ledger, WORM and KMS all rolled back together. Never claimed.
7. **Keys and plaintext already released.** As with DATA-04, revocation stops future releases only.

## 4. Availability: what WORM or KMS unavailability does

| Failure | Effect |
|---|---|
| WORM unreachable for reads | The cached checkpoint is used until it is `MaxAge` old, then **deny**. A cold process with no cache denies immediately. |
| WORM unreachable for writes, writer down, or KMS down | No new checkpoints. Decisions continue until the newest checkpoint is `MaxAge` old, then **deny**. |
| Writer clock ahead by more than `MaxSkew` | Its checkpoints are refused → deny. |
| Writer clock behind | Its checkpoints look stale → deny. |
| Reader clock wrong | Same as the two rows above, mirrored. |

NTP on every writer and reader host is required. The skew tests are in `TestAnchor/skewed…`.

Defaults suggested in the runbook: `interval` 10 s, `Refresh` 1 s, `MaxAge` 60 s, `MaxSkew` 5 s. `MaxAge` is the availability/rollback trade-off: lower means less exposure in case 2, but a WORM blip closes decisions sooner.

## 5. Local simulation is NOT production proof
The tests use these local stand-ins:

- **RustFS 1.0.6** Object Lock in COMPLIANCE mode. It refuses version delete, bypass-governance delete, retention shortening and versioning suspension. A delete marker does not hide a checkpoint from the reader, because the reader lists versions.
- A **DEV Ed25519** signer for the DB tests.
- **OpenBao 2.7.3 transit in dev mode** for the signer test.

The person who runs these containers can do all of the following, and none of it is detectable by the tests:
- `docker rm` the RustFS container or delete its volume;
- read the DEV seed;
- use the OpenBao dev root token, which can mark a key exportable.

These tests show that **our code** behaves correctly against a store and a signer that behave as specified. They do **not** show that a production deployment resists rollback.

## 6. What production infrastructure must guarantee
These are human/INFRA decisions. Nothing was provisioned and no cloud accounts were used.

1. **Separate administrative domain** for WORM and KMS:
   - a different cloud account, project or org;
   - a different set of human administrators from those who can restore the main DB or ledger backups;
   - MFA-protected root;
   - no shared CI/CD credentials.
2. **WORM**:
   - S3 Object Lock in **COMPLIANCE** mode, or a **locked** GCS retention policy / Locked object retention;
   - retention ≥ the longest DB or ledger backup retention. The newest checkpoint must outlive any backup an attacker could restore. 30 days minimum is suggested;
   - a lifecycle rule that expires objects only after retention ends;
   - the writer identity may only `PutObject` (plus Get/List). No `Delete*`, `PutObjectRetention`, `PutObjectLegalHold`, `BypassGovernanceRetention` or `PutBucket*`;
   - the reader identity may only Get/List;
   - TLS to the endpoint.
3. **KMS**:
   - an asymmetric signing key (AWS KMS `ECC_NIST_P256` / Cloud KMS `EC_SIGN_P256_SHA256`), non-exportable;
   - a key policy that lets only the writer identity `Sign`;
   - deletion protected by the longest waiting period, and key disable/schedule-deletion alarmed;
   - KMS audit logs (CloudTrail / Cloud Audit Logs) shipped to the same separate account.
4. **Pinning.** The public key is pinned in configuration out of band. It is never fetched from the KMS at decision time.
5. **Monitoring.** Alarm on any `ErrRolledBack`, `ErrInvalid` or `ErrStale`, and on writer errors. A rollback detection is a security incident, not an outage (see the runbook).

## 7. Adapters

| Adapter | Status |
|---|---|
| `checkpoint.S3` (S3 Object Lock COMPLIANCE, If-None-Match put-once, lock read-back, version listing) | INTEGRATION_TESTED on RustFS 1.0.6. **AWS S3: UNTESTED** (same API, no account) |
| `checkpoint.BaoTransit` (ecdsa-p256 / ed25519 transit sign) | INTEGRATION_TESTED on OpenBao 2.7.3 dev mode. The least-privilege token can sign but cannot read, export or reconfigure the key |
| `checkpoint.DevEd25519` | **DEV/TEST ONLY**. No protection against anyone who can read the seed |
| `checkpoint.AWSKMS` (aws-sdk-go-v2 `kms.Sign`, ECDSA_SHA_256, RAW) | IMPLEMENTED, compile-tested only, **UNTESTED against AWS** |
| `checkpoint.GCS`, `checkpoint.GCPKMS` (REST; caller supplies an OAuth-authenticated `http.Client`) | IMPLEMENTED, compile-tested only, **UNTESTED against Google Cloud** |

MinIO was **not** needed: RustFS 1.0.6 supports COMPLIANCE Object Lock, as verified empirically (evidence §Probe). MinIO's AGPL licence and its archived community edition are therefore moot for this track.
