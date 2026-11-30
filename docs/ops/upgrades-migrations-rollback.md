# Database migrations, application upgrades, failed upgrades and rollback

## Migrations (`control migrate`, `services/control/internal/db.Migrate`)
| Guarantee | Mechanism | Test |
|---|---|---|
| Runs as a NOSUPERUSER NOBYPASSRLS owner only | `control migrate` refuses otherwise (FORCE RLS confines SECURITY DEFINER functions) | `TestMigrateRefusesPrivilegedOwner` |
| One migrator at a time | `pg_advisory_lock(727274)` | — |
| Each file atomic | one transaction per file | — |
| Applied files cannot change | SHA-256 per file in `public.bb_schema_migrations`; mismatch → error | isolation test (`sha256='tampered'`) |
| **New:** order is enforced within each hundred-block | a pending file that sorts before the newest applied file of its own block is refused ("out of order") | `TestMigrateOrderingGuards`, `TestMigrationBlock` |
| **New:** old binary on a newer schema is refused | a database row the binary does not embed → `ErrSchemaNewer` | `TestMigrateOrderingGuards` |
| Runtime grants refreshed | `GrantApp` after every migration | existing suites |

Naming: `NNNN_description.sql`. Numbers are allocated per area in hundred-blocks (`0000–0099` core,
`0100–0199` data pool, `0200–0299` supervisor/vault), with reservations in
`docs/work/integration-registry.md` §2 (e.g. 0009–0011, 0104–0109, 0201–0205). A file may land in a lower block
after a higher block is applied (0009 after 0200 is fine), but never below the newest applied file of its own
block (0005 after 0008 is refused): out-of-order DDL within one area is not reviewed anywhere.
Consequence for the registry: **0007 can no longer be used** on any database where 0008 is applied (it would be
refused as out of order); it stays reserved-unused. Reservations must be above the newest applied file of their block
(0009–0011, 0104–0109, 0201–0205 are). Override: none by design — renumber instead.
Migrations are forward-only (no down migrations).

## Application upgrade (N → N+1)
1. `control config check` with the N+1 binary and the production environment.
2. Backup (backup-restore.md). Record the MANIFEST.
3. `control migrate` with N+1 (applies pending files; old servers keep running only if the migration is
   backward compatible — expand/contract discipline is a review rule, not enforced; gap OPS-U1).
4. Roll the reconciler, then API servers; each must reach ops-listener `/readyz` 200 before the next is replaced.

## Failed upgrade
- Migration error: the failing file's transaction rolls back; earlier files of the same run stay applied
  (each file is its own transaction). Fix forward with a NEW file; never edit an applied one (checksum).
- New binary unhealthy, schema unchanged: roll the binary back (app rollback below).
- New binary unhealthy after a schema change: the N binary now refuses to `migrate` (`ErrSchemaNewer`) —
  servers still start (they do not run migrate), but compatibility is not guaranteed. Prefer fix-forward;
  otherwise restore (data rollback) as below.

## App rollback vs data rollback, and the rollback anchor
| Action | Effect on authorization | Safe? |
|---|---|---|
| App rollback (older binary, same databases) | none; old code reads the same reconciled state | yes, if the schema is compatible |
| Main-DB restore (ledger untouched) | fingerprint changes → decisions closed until `control reconcile`; the ledger re-applies every later revocation | yes — `TestOpsBackupRestoreDrill` |
| Ledger restore alone (DB newer) | reconcile refused ("ledger rolled back"); decisions stay closed | fails closed |
| JOINT restore of DB + ledger to the same point | consistent rollback; **not detected without the anchor**; revocations after the backup are lost | NO — needs the anchor (ADR-0010; `TestRollbackAnchor` shows detection when wired). `control` does not wire it (OPS-F1) |
| Disk snapshot restore with the same fingerprint | bounded by `max_staleness`; plus the online ledger check (`TestRevocationAuthority`) | yes within those limits |

With the anchor wired, a joint restore is detected and refused until a human re-bootstraps the anchor after
inspecting the ledger (rollback-anchor.md §Bootstrap) — there is deliberately no automatic recovery path.
