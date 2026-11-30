# Backup and restore

Applies to the control-plane main database (`bb_pool` in dev), the revocation ledger database
(`bb_ledger`) and the object store. Design background: `docs/security/deletion-lifecycle.md`,
`docs/security/revocation-recovery.md`, `docs/security/rollback-resistance.md`.

## What is backed up, and how

| Data | Mechanism | Script |
|---|---|---|
| Main DB | `pg_dump -Fc` (logical) | `infra/ops/backup.sh` |
| Ledger DB | `pg_dump -Fc`, taken AFTER the main DB | `infra/ops/backup.sh` |
| Roles (no passwords) | `pg_dumpall --globals-only --no-role-passwords` | `infra/ops/backup.sh` |
| Object store (ciphertext) | not copied: bucket versioning (+ replication and Object Lock in production, UNTESTED) | — |
| Keys | NOT in the backup set as files; but `bb.scope_key`, `bb.ledger_key` and the ledger's `ledger_key` / `ledger_state_key` tables ARE inside the dumps | — |

Because the dumps contain MAC keys, **a backup is as sensitive as the keys**: encrypt it at rest
(e.g. age/KMS envelope), store it outside the database account's blast radius, restrict access to the
key custodians. `backup.sh` creates the directory 0700 and files 0600; it does not encrypt (gap OPS-G2).

**MANIFEST authenticity.** The SHA-256 MANIFEST is integrity-only: it catches accidental corruption and naive
tampering, not an attacker who can rewrite a dump AND the MANIFEST. Optional signing closes that: `backup.sh` with
`BB_BACKUP_SIGN_KEY=<ssh private key>` writes `MANIFEST.sig` (`ssh-keygen -Y sign -n bb-backup`), and `restore.sh`
with `BB_BACKUP_ALLOWED_SIGNERS=<allowed_signers>` (identity `BB_BACKUP_SIGNER_ID`, default `bb-backup`) refuses a
missing or non-verifying signature before touching the server. Outside `BLACKBOX_ENV=dev|test` `restore.sh` REFUSES an
unsigned MANIFEST unless the operator passes `--allow-unsigned` (explicit acceptance of integrity-only checking).
Production must set both variables and keep the signing key off the database hosts. Tested offline: `infra/ops/test-backup-scripts.sh` (9 cases incl. "attacker rewrote dump AND
MANIFEST → signature refuses"). Encryption at rest remains OPS-G2.

Ordering rule: the main DB is dumped first and the ledger second, so the ledger copy is never older than
the main copy. A ledger older than the database it reconciles is refused by the reconciler
("ledger rolled back"), so the opposite order would make a joint restore unusable.

The role running `pg_dump` must bypass RLS (superuser, or a dedicated role with `BYPASSRLS` and
`pg_read_all_data`): every tenant table has FORCE RLS, so a dump as the schema owner fails. That is intended.

## Backup
```
# credentials: local socket auth inside the container, or PGPASSFILE (0600) — never on the command line
BB_PG_EXEC="docker exec -i bb-pool-pg" BB_PG_USER=bb_super BB_MAIN_DB=bb_pool BB_LEDGER_DB=bb_ledger \
BB_BACKUP_DIR=/secure/backups/2026-11-30T0400Z infra/ops/backup.sh
```
Writes `main.dump`, `ledger.dump`, `globals.sql`, `MANIFEST` (start/end time, pg_dump version, the main DB's
`authz_state` ledger id + reconciled seq, the ledger id + head seq, SHA-256 of every file).

## Restore (main database lost or corrupted; ledger intact) — the normal case
1. Stop the API servers and the reconciler (or leave them: they fail closed).
2. `BB_PG_EXEC=… BB_PG_USER=… BB_BACKUP_DIR=… BB_TARGET_MAIN_DB=bb_pool_restored BB_MAIN_OWNER=bb_owner infra/ops/restore.sh`
   - verifies the MANIFEST signature when `BB_BACKUP_ALLOWED_SIGNERS` is set, requires the exact file set
     {main.dump, ledger.dump, globals.sql}, then the checksums (naive tampering only, unless signed);
   - refuses an existing target database; creates it owned by the schema owner; `pg_restore --single-transaction --exit-on-error`.
3. Point `BLACKBOX_PG_DSN` / `BLACKBOX_PG_OWNER_DSN` at the restored database (or rename it into place).
4. Run `control migrate` (re-grants the runtime role; a restore from an older release applies pending migrations).
5. Start `control reconcile` against the **live** ledger. Until it succeeds, ops-listener `/readyz` is 503 and every
   decision fails closed: the restored database has a new fingerprint, so its own `authz_state` is not trusted.
6. Start the API servers; wait for ops-listener `/readyz` 200.

The reconciler replays every ledger entry newer than the restored database's state: revocations, membership
removals, device revocations, tombstones, holds and purges made after the backup are re-applied. A purged
object's versions were deleted from the store before the purge was confirmed; the restored row is re-marked
purged and the object stays gone.

## Restore of the ledger (ledger lost) — dangerous
`restore.sh` restores the ledger only with `BB_TARGET_LEDGER_DB`, `BB_LEDGER_OWNER` and
`BB_I_UNDERSTAND_LEDGER_ROLLBACK=yes`. A ledger restored from a backup is older than reality:
- reconciling a NEWER main database against it is refused (decisions stay closed) — tested;
- restoring BOTH the main DB and the ledger from the same backup is a consistent joint rollback. Without the
  rollback anchor (ADR-0010, not wired into `control`) **it is not detected and revocations made after the
  backup are lost** (demonstrated in `TestRollbackAnchor`, "without anchor: ALLOW (resurrected)"). Before any
  ledger restore: wire the anchor, or treat every revocation after the backup time as needing re-issue from
  the audit trail (incident-response.md §Rollback detected).

## Restore drill (tested)
```
infra/ops/restore-drill.sh        # = make integration IT=bb-e2-dr … -run TestOpsBackupRestoreDrill
```
`TestOpsBackupRestoreDrill` (`services/control/internal/db`) runs the real scripts with PostgreSQL 18.7 client
tools against PostgreSQL 18.7 and RustFS 1.0.6 (versioned bucket):
backup → revoke a grant, tombstone + purge an asset (all object versions deleted) → restore.sh into a new DB →
switch → decisions closed (fingerprint) → reconcile against the live ledger → revoked grant DENY, purged asset
not active with 0 stored versions, positive control ALLOW → ledger restored from the backup is refused →
back to the live ledger. Also: restore over an existing DB refused; tampered dump refused (checksum — naive tampering).
Raw output: `docs/work/evidence/OPS.md`.

Not covered: PITR / WAL archiving (physical backups, gap OPS-G3), object-store replication restore,
encrypted backup storage, backup of `bbkasdecide`'s OpenTDF database (enterprise slice), Keycloak realm export.
