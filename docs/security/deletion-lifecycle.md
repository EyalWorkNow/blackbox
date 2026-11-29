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

The transition table is enforced by a trigger for **every role**, including the owner and the reconciler. **Every tracked change** (lifecycle, legal hold, retention, grant revocation/expiry, membership status, device state, offboarding) goes through a single function, `bb.apply_entry`, and requires a ledger receipt (§4). `bb_app` has no UPDATE privilege on any tracked column. The target row is always locked first (the same order as `publish_version`), then `bb.ledger_applied`.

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
2. **Receipts: the ledger cannot be bypassed.** Every tracked change runs in one main-DB transaction:
   - `apply_entry(…,'check')`: lock the target and validate. Invalid requests never reach the ledger.
   - Append to the ledger through `ledger_append`, a SECURITY DEFINER function owned by the ledger owner. It canonicalizes the ids, sets a contiguous seq, extends the hash chain, and computes an **HMAC with a key the writer cannot read**.
   - `apply_entry(…,'live')` with that receipt. The main DB verifies the HMAC with its copy of the key and refuses otherwise (42501).
   - Commit.

   Per target, receipts apply strictly in seq order. A receipt at or below the target's applied seq is `skipped`, so an old receipt cannot be replayed to undo a newer change. A receipt is bound to its tenant.

   **Outcome when the commit fails after the append:** the entry is valid (it was checked under the lock), so the reconciler *will* apply it. The caller gets `ErrOutcomeUnknown` and must re-read. Every request is appended, even when the DB reports a no-op. A later contrary request (e.g. re-tombstoning after a failed restore) therefore lands after it and wins. Tested.
3. **Decisions fail closed** (`bb.access_allowed` raises BB503 → `ErrAuthzPending`) unless all of these hold:
   - the DB was reconciled against the ledger within `max_staleness` (default 60 s), and
   - the DB fingerprint (cluster system id, timeline, database oid) equals the fingerprint recorded at reconcile time. It changes on a logical restore (pg_restore / new database) and on a PITR promotion (new timeline), and
   - the clock has not been moved backwards past the reconcile time.
4. **Reconciler** (run at startup before serving, then every ≤ max_staleness/2):
   - checks the ledger identity against a **configured** `LedgerID`,
   - verifies the anchor hash, the chain and **every HMAC**,
   - replays everything after its position **in seq order, in one transaction, through the same `bb.apply_entry` (mode `replay`)**. Replay therefore obeys exactly the live rules: retention, hold, due dates and tenant state are evaluated at the entry's time. An entry that is invalid at its point in history becomes a reported conflict instead of an error.
   - stamps the fingerprint and time.

   There is no table lock: per-target row locks plus per-target seq ordering make concurrent live changes safe, and `lock_timeout` is 5 s. Offboarding stamps every target it touched with its seq, so an older uncommitted request can never undo it.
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
- **Superseded for key release by the online revocation authority (`revocation-recovery.md`):** every decision now consults the ledger, so a same-fingerprint restore cannot resurrect access. The bounded-staleness description below still applies to the main DB's own `authz_ready` layer.
- A restore that keeps the fingerprint (a block-level disk snapshot of the same database, same timeline) is **not** detected instantly. It is closed only when the restored `reconciled_at` is older than `max_staleness`. So the guarantee is: such a restore never serves decisions from pre-restore state for longer than `max_staleness` after the snapshot's last reconcile time. Operators must still run the restore runbook (stop the service, reconcile, start).
- During normal operation the same `max_staleness` bounds how long a DB-commit failure after a ledger append can go un-applied. Live revocations take effect at commit; they are not delayed by this.
- The application holds ledger *writer* credentials, so a compromised application can append arbitrary valid requests. They are recorded, MACed and auditable, but a recorded "restore" re-exposes the asset. The ledger makes changes **complete and tamper-evident; it does not authorize them.** Authorization of who may restore or suspend is POLICY/ADMIN work. The ledger owner credentials and the MAC key are privileged secrets (KMS at INFRA).
- The ledger owner can still disable the append-only trigger, and a superuser can too. The HMAC prevents *undetected* edits for anyone who lacks the key; the hash chain plus the stored anchor detects truncation and reordering.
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
- ~~Cross-tenant purge scheduler~~ **done** (`0005_purge_scheduler.sql`, `scheduler.go`, `TestPurgeScheduler`). A dedicated listing role sees 6 lifecycle columns of all tenants and nothing else. Each purge still goes through the ledger and is re-validated under the lock. It has `Max` and `DryRun` and is idempotent. Still open: running it on a schedule (OPS), and alerting on `Failed`.
- Storage reconciliation of orphans, e.g. after `confirm_object_deleted` was called without a real delete (STORAGE-04).
- A dedicated storage-worker role. Today `bb_app` may append `version.object_deleted` without deleting, so a compromised app could leave an orphan. That is not exposure: the decision function denies it.
- Storage keys are `<tenant_id>/<object_key>`, derived by the DB under RLS. The upload path (STORAGE-01) must write the same layout.
- Membership role changes are not tracked kinds yet. bb_app has no UPDATE on `role`; IAM must add `membership.role` before allowing downgrades.
- `pg_restore --clean` into the **same** database keeps the fingerprint (same cluster, timeline and oid). It is caught only by `max_staleness`, like a disk snapshot.
- Dual approval for hold release and offboarding (THREAT-04/ADMIN).
