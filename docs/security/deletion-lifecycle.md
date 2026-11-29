# Deletion, retention and restoration lifecycle (DATA-04)

Status: AI-authored and AI-tested against real PostgreSQL 18.7 + real S3-compatible storage (RustFS 1.0.6, versioned bucket). **Not human-reviewed** (OPEN-003). Code: `migrations/0004_lifecycle.sql`, `db/lifecycle.go`, `db/reconcile.go`, `ledger/`, `storage/`.

## 1. States
```
active ⇄ archived ─┐
   │  ▲             ├─► tombstoned ──► purging ──► purged
   └──┼─────────────┘      │  (restore)            (row kept forever)
      └────────────────────┘
```
| State | Visible / decryptable | Restorable | Data present |
|---|---|---|---|
| active / archived | per grants (archived: denied by the current decision function) | — | yes |
| tombstoned (soft delete) | **no** | yes, until purge starts | yes |
| purging | no | **no** (BB409) | being deleted |
| purged | no, forever | no | no object in storage; only the minimal asset row, grants and audit events remain |

The transition table is enforced by a trigger for **every role**, including the owner and the reconciler. The app has no column privilege on `lifecycle`; every transition goes through `bb.tombstone_asset / restore_asset / begin_purge / confirm_object_deleted`. All of them lock the asset row first, the same order as `publish_version`.

## 2. Retention, legal hold, purge
- **Records retention** `assets.retain_until`: tombstone and purge are refused before it (BB425). Non-owners can only extend it.
- **Tombstone window**: `tenants.tombstone_retention` (0–3650 days, default 30). Purge is refused before `purge_after` (BB425).
- **Legal hold**: blocks purge (BB423). It does **not** block soft delete, which only hides the asset; the data is preserved. Release is owner-only (privileged path; dual approval is THREAT-04/ADMIN work).
- **Hold vs. purge race**: both lock the asset row, so exactly one wins. If purge wins, the later hold is refused by the CHECK `assets_no_hold_while_purging`. The legal team gets an error, not a hold that cannot be honoured. Tested: 15 real races, hold won 4 and purge won 11, never both.
- **Purge is two-phase and resumable.** `begin_purge` marks the asset `purging` and queues one `object.delete_requested` outbox event per version. The storage worker (`Lifecycle.DeleteObject`):
  1. asks the DB for the key (`bb.purge_target`). It does not trust the event, so a stale or forged event cannot delete a live object.
  2. deletes **every version and delete marker** (a plain DELETE on a versioned bucket only adds a marker and leaves the data recoverable).
  3. verifies the object is gone.
  4. confirms. The last confirmation moves the asset to `purged`.

  Every step is idempotent: a worker crash leads to redelivery (at-least-once outbox) and the step re-runs harmlessly.
- **Tenant offboarding** (owner): revokes all grants, removes all memberships, revokes all devices, and tombstones all assets due now. Retention and legal holds still block purge. The tenant becomes `deleted` only when every asset is purged. The tenant row, grants and audit events are kept.

## 3. Audit preservation
Nothing in this lifecycle deletes rows: no DELETE privilege for the app, asset rows kept as `purged`, grants kept with `revoked_at`, outbox events append-only. **Limit:** retention or minimisation of the audit trail itself (privacy) is AUDIT-04, not done here.

## 4. Revocation ledger and restore reconciliation
**Problem.** A database backup taken at T contains every grant that was valid at T. Restoring it would silently undo every revocation, deletion and hold made after T.

**Mechanism.**
1. **Authoritative ledger.** A separate database, append-only (trigger, all non-superuser roles), contiguous `seq`, SHA-256 hash chain, plus a ledger identity (`ledger_id`). It must have its own backup lineage and a retention **longer than the longest main-DB backup retention** (`tenants.backup_retention`, default 35 days). There is no pruning yet.
2. **Ledger before commit.** Every revocation (grant, membership, device), lifecycle change (tombstone, restore, purge start/end), hold change and offboarding is decided and row-locked in the main DB. It is then appended to the ledger, durable, and only then committed in the main DB. A crash can leave the ledger ahead of the DB, never behind it.
3. **Decisions fail closed** (`bb.access_allowed` raises BB503 → `ErrAuthzPending`) unless all of these hold:
   - the DB was reconciled against the ledger within `max_staleness` (default 60 s), and
   - the DB fingerprint (cluster system id, timeline, database oid) equals the fingerprint recorded at reconcile time. It changes on a logical restore (pg_restore / new database) and on a PITR promotion (new timeline), and
   - the clock has not been moved backwards past the reconcile time.
4. **Reconciler** (run at startup before serving, then every ≤ max_staleness/2):
   - locks `bb.assets` against concurrent lifecycle changes,
   - verifies the ledger identity and the hash anchor of its last position,
   - reads and verifies the chain after it,
   - applies everything in **one transaction**: revocations (monotonic), and the final lifecycle/hold state per asset ("set state" records, so replay converges),
   - then stamps the fingerprint and time.

   A `purge_started` entry for an asset now under hold is skipped and reported as a conflict; deletion never starts on a held asset. A `purged` entry is authoritative: objects are recorded as deleted and the asset as purged.
5. **When authoritative state cannot be established, it fails closed:**

| Situation | Behaviour (tested in `TestRestoreReconciliation`) |
|---|---|
| Restored DB, own `authz_state` says "reconciled 1 s ago" | closed immediately (fingerprint) |
| Ledger unreachable | reconcile fails; decisions close when the last mark goes stale |
| Different ledger (wrong `ledger_id`) | reconcile refused, decisions closed immediately |
| Ledger edited (even by a superuser who disabled the trigger) | hash chain broken, refused, closed immediately |
| Ledger older than the DB (ledger rolled back or pruned) | anchor missing, refused, closed immediately |
| No reconcile within `max_staleness` | closed |
| After a correct reconcile | revoked grant, removed membership, revoked device, tombstoned asset, purged asset all stay revoked/deleted; a hold placed after the backup is restored; a never-revoked grant still works (positive control) |

**Limits (stated precisely):**
- A restore that keeps the fingerprint (a block-level disk snapshot of the same database, same timeline) is **not** detected instantly. It is closed only when the restored `reconciled_at` is older than `max_staleness`. So the guarantee is: such a restore never serves decisions from pre-restore state for longer than `max_staleness` after the snapshot's last reconcile time. Operators must still run the restore runbook (stop the service, reconcile, start).
- During normal operation the same `max_staleness` bounds how long a DB-commit failure after a ledger append can go un-applied. Live revocations take effect at commit; they are not delayed by this.
- The ledger and the reconciler are trusted components. A compromised ledger *writer* can append revocations (a DoS, fail-safe) and can append `asset.restored` for a tombstoned asset (re-exposure). Ledger write credentials are therefore privileged.
- A superuser on the **main** DB can bypass all of this (see `data-guarantees.md` §0).
- The decision function is minimal: asset grant, active membership, active tenant, active asset. Devices, rooms and policy documents come with POLICY-02.

## 5. Object storage, backups and cryptographic erasure
- **Object deletion** is verified against real S3 semantics, including versioned buckets: after purge, `ListObjectVersions` shows 0 versions and 0 delete markers (test).
- **Backup expiry.** Purged data still exists in database backups and in storage-provider backups or replicas until they expire. Purge is therefore *complete* only at `purged_at + tenants.backup_retention`, and that is the date to give customers. Bucket replication, provider snapshots, and versioning on buckets we do not control are outside this mechanism (INFRA-02/OPS).
- **Cryptographic erasure.** In the OpenTDF/TDF3 profile, each object's data key is wrapped to the KAS key and stored *inside the container*. Per-object crypto-erasure is therefore **not available**: deleting a DB row destroys no key. What we do guarantee instead:
  1. the object is deleted from storage, and
  2. the asset row is kept forever as `purged`, so the decision function denies every future key request for any surviving copy of the container (on a user's disk, in a backup), **provided KAS releases keys only through our decision path** (workstream B, step 10).

  Bulk crypto-erasure, meaning rotating and destroying a KAS key so that everything wrapped to it becomes undecryptable, is CRYPTO-04, and needs SEC approval (OPEN-009).
- **Key lifecycle** (rotation, custody, destruction records) is CRYPTO-03/04. This document makes no claim about it.

## 6. Not built yet (downstream)
- A cross-tenant scheduler that finds due purges (needs a sanctioned cross-tenant role like the outbox relay; OPS).
- Storage reconciliation of orphans, e.g. after `confirm_object_deleted` was called without a real delete (STORAGE-04).
- A dedicated storage-worker role. Today `bb_app` may call `confirm_object_deleted`, so a compromised app could mark objects deleted that still exist. That causes an orphan, not exposure: the decision function still denies them.
- Dual approval for hold release and offboarding (THREAT-04/ADMIN).
