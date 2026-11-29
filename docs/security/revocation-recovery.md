# Revocation under restore and rollback (DATA-04 freshness, master directive §9)

Status: **INTEGRATION_TESTED** (PostgreSQL 18.7, RustFS 1.0.6, real `pg_dump`/`pg_restore` 18.7) · AI-authored. **Not human-reviewed** (OPEN-003). Code: `ledger/ledger.go` (`ledger_target_state`, `TargetState`), `db/lifecycle.go` (`AccessAllowed`, `ledgerPermits`). Tests: `TestRevocationAuthority`, `TestRestoreReconciliation`, `TestLedgerPermits`.

## 1. What changed and why
Before, a restore of the main database that kept its fingerprint was caught only once its last reconcile was older than `max_staleness` (60 s). Examples: a same-disk snapshot, or `pg_restore --clean` into the same database. The product owner rejected that window.

Now **every key-release decision consults the revocation ledger online**, as an independent revocation authority in a separate database with its own backup lineage. The decision:
1. **The main DB must allow.** `bb.access_allowed` checks: reconciled, same fingerprint, fresh, active tenant, asset and membership, and an unrevoked and unexpired grant for the action.
2. **The ledger must agree.** `ledger_target_state(targets, nonce)` returns every entry about the tenant, the asset, the membership and every candidate grant, up to the ledger head.
   - The answer is HMAC-signed inside the ledger DB with a key no network peer holds, and bound to a fresh 128-bit nonce. It cannot be replayed, forged or truncated in transit.
   - `ledgerPermits` denies on any of:
     - an offboarded tenant
     - a tombstoned asset (or purged, which is permanent)
     - a membership whose last status is not `active`
     - every candidate grant revoked or expired
     - a fact from another tenant
     - an unknown kind
3. **Errors deny.** Ledger unreachable, a wrong key or a malformed answer → `ErrAuthzPending`, so the decision is deny.

A rolled-back main database can resurrect *rows*. It cannot resurrect the ledger's *entries*, so it cannot resurrect access.

## 2. Test matrix (directive §9)
| Scenario | Result | Evidence |
|---|---|---|
| `pg_restore --clean` into the **same** database (same fingerprint, "reconciled" seconds ago) | DB alone: ALLOW (the old gap, asserted as test setup) → with authority: **DENY**. After reconcile the DB denies too. | `TestRevocationAuthority/pg_restore_into_the_SAME_database` |
| Partial restore: one table rewound by a superuser with triggers disabled | DB alone: ALLOW → with authority: **DENY** | `…/partial_restore_of_one_table` |
| Same-disk snapshot restore | Same mechanism as the two rows above: decisions do not depend on main-DB state for revocation. There is no separate block-level snapshot test (needs storage-level tooling). | covered by the mechanism; no dedicated test |
| Restore into a new database or PITR (fingerprint changes) | **DENY** until reconciled | `TestRestoreReconciliation` |
| Ledger rolled back to older than the DB | reconcile refused (`ErrGap`), decisions closed immediately | `TestRestoreReconciliation` |
| Ledger edited (superuser disabled the trigger) | hash chain/HMAC broken, refused, closed | `TestRestoreReconciliation` |
| Ledger unreachable (network partition) | **DENY** (fail closed; availability cost) | `…/authority_unreachable_or_not_authentic` |
| Forged authority answer (wrong key) | **DENY** | same |
| Revocation recorded in the ledger but the DB commit failed | **DENY immediately**, before any reconcile | `…/phantom_revocation` |
| Race: revocation vs key release | 306 decisions started after `RevokeGrant` returned: **0** released a key | `…/race` |
| Production clone pointed at the same ledger | revocations are honoured (the authority is shared). Its writes would pollute the real ledger, so a clone **must** get a new ledger identity and key; then reconcile refuses (`ErrWrongLedger`) and decisions close | `TestRestoreReconciliation/different_ledger` (identity part) |
| Wrong system clock | Clock-independent: nonce freshness and the revocation facts. Clock-dependent, with fail-closed guards: grant expiry, `max_staleness`, and `reconciled_at` in the future → not ready. No skew test yet. | gap: no clock-skew test |
| **Main DB and ledger rolled back together** to the same point | Without an anchor: **NOT DETECTED** (access resurrected; kept as the control case). With the ROLLBACK anchor: **DENY** when a newer signed WORM checkpoint exists; still resurrected inside the checkpoint window (asserted) | `TestRollbackAnchor` ([rollback-resistance.md](rollback-resistance.md)) |

## 3. Guarantee, stated precisely
> A key release is refused if the revocation ledger, as reachable at decision time, records a revocation of the grant, membership, asset or tenant involved, whatever the state of the main database. If the ledger cannot be reached or its answer is not authentic, the release is refused.

It does **not** hold if:
- the ledger itself is rolled back or replaced together with its key, unless the ROLLBACK anchor is configured, and then only back to before its newest checkpoint (§5);
- the ledger DB, the ledger owner credentials or the MAC key are compromised (the authority is a trust root);
- the attacker compromised the decision code or the KAS path (workstream TDF must keep KAS unreachable without the gateway).

It does **not** recall keys or plaintext already released (directive §9). Revocation stops *future* releases only.

## 4. Costs
- One ledger round-trip per key release, plus one DB transaction. Ledger availability becomes key-release availability: HA for the ledger is required (INFRA).
- The ledger is the most sensitive secret holder after the KAS keys. The writer role cannot read the key or alter entries; owner credentials and the key belong in KMS/HSM (INFRA, not done).

## 5. Anchor against joint rollback (ROLLBACK: INTEGRATION_TESTED locally, see rollback-resistance.md)
Periodically checkpoint `(seq, hash)` of the ledger head to **WORM storage**: S3 Object Lock in COMPLIANCE mode, in an account the tenant operator cannot administer, signed with a KMS key whose audit log is external. The reader verifies the chain from genesis up to the newest checkpoint, in its own memory. It refuses any ledger whose answer differs from that chain: a rollback, a row paste or a fork. It fails closed if the checkpoint store is unreachable for longer than a bound.
- **Residual:**
  - a rollback within the checkpoint interval plus `Refresh`;
  - an attacker who controls the WORM account or the KMS key;
  - a ledger-SQL operator who can rewrite the ledger's functions or catalog and holds the MAC key.
- **What we will never claim:** protection against a rollback of *every* anchor together.
- **Status:** IMPLEMENTED and INTEGRATION_TESTED against local stand-ins (RustFS Object Lock, OpenBao transit, DEV signer): `docs/security/rollback-resistance.md`, ADR-0010. Production rollback resistance still needs the infra decision (separate account, KMS key, retention): human-decision list.

## 6. AI review round 2 (2026-11-29) → fixes
| Finding as reported | Verified reality | Fix | Test / mutation |
|---|---|---|---|
| H1: `;` in `detail` lets a caller forge facts inside an authentic answer | **Forgery as described was not reachable**: the payload needs `|`, which the old CHECK already rejected. **Real:** a `;`-only detail reached the ledger and made every later answer for that target "malformed", a permanent deny (DoS) | ledger CHECK `detail ~ '^[a-z0-9_]{0,32}$'` (closed alphabet); enum and format validation in check mode; parser checks kind/detail format and strict seq order ≤ head | `TestAuthorityReviewR2/H1`. R12' (old CHECK) → `ledger accepted detail "x;y"`. R12'' (enum check removed) survives: the ledger CHECK alone blocks it (two layers) |
| H2: non-canonical UUIDs fail open (uppercase id never matches the ledger's facts) | **Real fail-open**: the DB says active, the ledger says tombstoned, an uppercase id got ALLOW | `AccessAllowed` accepts canonical lowercase UUIDs only | `TestAuthorityReviewR2/H2` (DB active, ledger tombstoned). R13 → `upper-case asset id: allowed=true` |
| M1: candidate grants come from the main DB; a *fabricated* grant row is not in the ledger | Needs direct write access to the main DB: the superuser/DBA case (RR-1). A restore cannot create it | **Not fixed**; documented. Hardening option: ledger `grant.create` and require it per candidate | — |
| M2: last-write-wins in `ledgerPermits` | Real | `removed` is permanent; the shortest expiry wins | `TestLedgerPermits` new cases |
| L1: expiry uses the app clock; a skewed ledger clock can make a passed check fail live (poisoned entry) | Real | expiry uses the DB's `now()`; live validation uses `greatest(ledger time, now())` | full suite |
| L2: scheduler widening applies to UPDATE/DELETE; incomplete role check | Real (blocked today only by missing privileges) | restrictive guard split per command, widening SELECT-only; the role must hold nothing else in `bb` | `TestAuthorityReviewR2/L2` (role given UPDATE writes 0 rows; a role with other privileges is refused). R14 single layer survives (the permissive policy is the second layer); R14' both layers → caught |
| Tests passing for the wrong reason | The first H2 test was vacuous (DB also denied) | rebuilt with DB/ledger divergence | R13 |
