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
| Wrong system clock | Clock-independent: nonce freshness and the revocation facts. Clock-dependent, with fail-closed guards: grant expiry (DB clock only), `max_staleness`, and `reconciled_at` in the future → not ready. Skew of host / ledger / session settings tested in DATA-05 (§7.4) | `TestGrantClockSkew`, `TestLedgerPermitsClock` |
| **Main DB and ledger rolled back together** to the same point | **NOT DETECTED: access is resurrected.** This is asserted as a known limitation so it stays visible. | `…/KNOWN_LIMITATION:_combined_rollback` |

## 3. Guarantee, stated precisely
> A key release is refused if the revocation ledger, as reachable at decision time, records a revocation of the grant, membership, asset or tenant involved, whatever the state of the main database. If the ledger cannot be reached or its answer is not authentic, the release is refused.

It does **not** hold if:
- the ledger itself is rolled back or replaced together with its key (§5);
- the ledger DB, the ledger owner credentials or the MAC key are compromised (the authority is a trust root);
- the attacker compromised the decision code or the KAS path (workstream TDF must keep KAS unreachable without the gateway).

It does **not** recall keys or plaintext already released (directive §9). Revocation stops *future* releases only.

## 4. Costs
- One ledger round-trip per key release, plus one DB transaction. Ledger availability becomes key-release availability: HA for the ledger is required (INFRA).
- The ledger is the most sensitive secret holder after the KAS keys. The writer role cannot read the key or alter entries; owner credentials and the key belong in KMS/HSM (INFRA, not done).

## 5. Next: anchor against joint rollback (DESIGNED, not implemented)
Periodically checkpoint `(seq, hash)` of the ledger head to **WORM storage**: S3 Object Lock in COMPLIANCE mode, in an account the tenant operator cannot administer, signed with a KMS key whose audit log is external. The reader then refuses a ledger whose chain does not contain the newest checkpoint, and fails closed if the checkpoint store is unreachable for longer than a bound.
- **Residual:** a rollback within the checkpoint interval, and an attacker who controls the WORM account or the KMS key.
- **What we will never claim:** protection against a rollback of *every* anchor together.
- **Status:** RESEARCHED/DESIGNED. Needs an infra decision (cloud account, KMS), so it is on the human-decision list.

## 6. AI review round 2 (2026-11-29) → fixes
| Finding as reported | Verified reality | Fix | Test / mutation |
|---|---|---|---|
| H1: `;` in `detail` lets a caller forge facts inside an authentic answer | **Forgery as described was not reachable**: the payload needs `|`, which the old CHECK already rejected. **Real:** a `;`-only detail reached the ledger and made every later answer for that target "malformed", a permanent deny (DoS) | ledger CHECK `detail ~ '^[a-z0-9_]{0,32}$'` (closed alphabet); enum and format validation in check mode; parser checks kind/detail format and strict seq order ≤ head | `TestAuthorityReviewR2/H1`. R12' (old CHECK) → `ledger accepted detail "x;y"`. R12'' (enum check removed) survives: the ledger CHECK alone blocks it (two layers) |
| H2: non-canonical UUIDs fail open (uppercase id never matches the ledger's facts) | **Real fail-open**: the DB says active, the ledger says tombstoned, an uppercase id got ALLOW | `AccessAllowed` accepts canonical lowercase UUIDs only | `TestAuthorityReviewR2/H2` (DB active, ledger tombstoned). R13 → `upper-case asset id: allowed=true` |
| M1: candidate grants come from the main DB; a *fabricated* grant row is not in the ledger | Needs direct write access to the main DB: the superuser/DBA case (RR-1). A restore cannot create it | **Fixed in DATA-05** (§7): `grant.create` ledger kind, required per candidate with a material digest | `TestGrantTampering`, mutations G1/G4 |
| M2: last-write-wins in `ledgerPermits` | Real | `removed` is permanent; the shortest expiry wins | `TestLedgerPermits` new cases |
| L1: expiry uses the app clock; a skewed ledger clock can make a passed check fail live (poisoned entry) | Real | expiry uses the DB's `now()`; live validation uses `greatest(ledger time, now())` | full suite |
| L2: scheduler widening applies to UPDATE/DELETE; incomplete role check | Real (blocked today only by missing privileges) | restrictive guard split per command, widening SELECT-only; the role must hold nothing else in `bb` | `TestAuthorityReviewR2/L2` (role given UPDATE writes 0 rows; a role with other privileges is refused). R14 single layer survives (the permissive policy is the second layer); R14' both layers → caught |
| Tests passing for the wrong reason | The first H2 test was vacuous (DB also denied) | rebuilt with DB/ledger divergence | R13 |

## 7. DATA-05: grant creation is ledgered
Status: **ADVERSARIAL_TESTED** (local PostgreSQL 18.7) · AI-authored, not human-reviewed. Code: `migrations/0006_grant_ledger.sql`, `db/lifecycle.go` (`CreateGrant`, `CreateGrantTx`, `AbandonGrant`, `AdoptGrant`, `AccessAllowed`, `ledgerPermits`, `grantDigest`). Tests: `grants_integration_test.go`, `ledger_permits_test.go`. Evidence: `docs/work/evidence/DATA-05.md`.

### 7.1 Mechanism
- `bb_app` has **no INSERT on `bb.grants`**. Creation is two steps in one transaction:
  1. `bb.stage_grant(asset, room, membership, actions, expires_at, policy)` (SECURITY DEFINER) inserts a **pending** row (`created_seq IS NULL`). The tenant comes from the scope. The asset and membership must be active (locked `FOR SHARE`, so creation serializes against tombstone and removal). The expiry must be later than the **database** clock. It returns the id and the material digest.
  2. `Lifecycle.opTx('grant.create', id, digest)`: check → ledger append → live apply. `bb.apply_kind` recomputes the digest from the row and refuses a mismatch, a second creation (BB409) and a revoked row. Live apply sets `created_seq` to the ledger seq.
- A BEFORE INSERT trigger makes **every** inserted row pending for every role, and sets `expires_at_initial := expires_at`. The revocation guard makes `expires_at_initial` immutable and `created_seq` write-once.
- **Digest** (ledger detail): SHA-256 over `grant.v1|tenant|id|asset|room|membership|sorted actions|initial expiry µs|policy`, truncated to 160 bits and base32 encoded (lower case, no padding). That is exactly 32 characters of the existing closed alphabet `^[a-z0-9_]{0,32}$`, so the ledger schema, receipt format and answer format are unchanged. It is computed both in SQL (`bb.grant_digest`) and in Go (`grantDigest`). Every positive decision depends on the two agreeing, and this is tested under foreign `TimeZone`/`DateStyle` settings.
- **Decision.** `AccessAllowed` reads the candidate rows, recomputes the digest **in Go** from the raw columns, and checks that the row names the requested asset, membership and action. `ledgerPermits` then allows a candidate only if:
  - the ledger holds **exactly one** `grant.create` for it, with that digest;
  - no `grant.revoke`;
  - min(initial expiry, every `grant.expiry`) is later than the **DB clock**.

  Order does not matter: a revoke recorded before the create still revokes.
- The DB side (`bb.access_allowed`) also requires `created_seq IS NOT NULL` (second layer; a DBA can set it, so the ledger check is the one that matters).

### 7.2 Lifecycle coverage (`TestGrantLifecycle`)
| Event | Result |
|---|---|
| create | one `grant.create`, SQL digest = Go digest, exactly the granted actions |
| app direct INSERT | 42501 |
| staged, never ledgered | denied by DB and by decision |
| creation for a tombstoned asset, a removed member, a past expiry (DB clock), no actions | refused **before** the ledger |
| shorten / revoke | deny; ledger history `grant.create,grant.revoke` |
| membership suspended → active → removed | deny → allow → deny; no new grant for a removed member |
| asset tombstone → restore → tombstone → purge | deny → allow → deny → permanent deny |
| device revoked | **KNOWN GAP**: `AccessAllowed` has no device input (POLICY-02). The test asserts the current behaviour so a change is noticed |
| outcome unknown on create (commit lost after append) | `ErrOutcomeUnknown`, id **abandoned** (`grant.revoke` appended); a DBA re-creating the exact row is denied |
| `CreateGrantTx` and the caller's tx rolls back | with `AbandonGrant`: denied. **Without it: a DBA who rebuilds the exact row gets access** (asserted KNOWN_LIMITATION) |

### 7.3 Direct database modification (`TestGrantTampering`)
Each case asserts first that the tampered main DB **allows on its own**, then that the decision **denies**:
- a row inserted by the owner;
- a pending row marked created by the owner (the trigger permits NULL→seq);
- a ledgered grant edited to another asset, another member, wider actions, or no expiry after it expired (both expiry columns);
- a revoked grant un-revoked;
- tenant A's ledgered grant id reused in a forged tenant-B row (foreign-tenant facts deny).

Consequence, by design: a forged candidate whose id collides with another tenant's facts makes the **whole** decision deny (fail closed, a DBA-only DoS).

**What remains (stated precisely):**
1. **Holder of the ledger writer credential + DB write access.** `ledger_append` accepts any entry from the writer role (the app's credential), so such an actor can append a matching `grant.create`. Asserted as KNOWN_LIMITATION. The writer credential is a trust root, like the MAC key. Separation: the DBA must not hold it (INFRA/OPS).
2. **Joint rollback** of the main DB and the ledger (§5): unchanged, not detected.
3. **Compromised ledger owner / MAC key**: can forge anything (§3).
4. **Orphan create entries.** If an abandon append fails (ledger down right after the create append), or a `CreateGrantTx` caller forgets `AbandonGrant`, the ledger holds a create entry for a row that never committed. Only someone who can write the main DB **and** reproduce the exact material (id + all fields) could use it. The error message says when abandoning failed.
5. **Digest strength**: 160-bit truncated SHA-256: second preimage ~2^160, collision ~2^80. A collision attack needs an authorized creation of the colliding twin plus DB write access.
6. **Device binding** is not part of the decision yet (POLICY-02).
7. **`AdoptGrant` trusts the row as it is**: it is for pre-0006 rows and owner-side SQL inserts (POOL room grants), never for request-supplied ids. Existing rows stay pending, and therefore denied, until adopted. That is the upgrade step.

### 7.4 Clocks (`TestGrantClockSkew`, `TestLedgerPermitsClock`)
- **Guarantee:** grant expiry is judged only against the **main database clock** (`now()` of the decision transaction), on both layers. The host clock feeds scope-token expiry only (`hostClock`). The ledger clock is used for receipts and replay timestamps, never for grant expiry.
- Host clock 2 h **behind**, with a ledger-only expiry passed by the DB clock: DENY. Host clock 2 h **ahead**, expiry in 1 h: ALLOW. Mutation G3 (decision reads the host clock) flips both.
- A client 1 year **ahead** asking `ShortenGrant(now+1h)`: refused as an extension, nothing reaches the ledger. A client 1 year **behind** creating `now+1h`: refused (already expired by the DB clock). A client ahead may still *create* a long grant: choosing the expiry is the creator's authority, not an extension.
- Ledger clock ±1 year (valid entries with skewed `at`, written with the ledger owner and key):
  - an expiry fact recorded "a year from now" but with expiry in 1 h does not expire early;
  - one recorded "a year ago" with an expiry passed by the DB clock denies;
  - a revocation at a skewed time denies. After replay, `revoked_at` carries the skewed date and is still revoked;
  - a creation at +1 y replays into a pending row and works.
- Session `TimeZone` (+14 / −12) and `DateStyle` on the app connection change nothing.
- **Not covered:** a DB clock that is itself wrong. A DB clock far behind keeps expired grants alive until the clock is fixed; revocation is unaffected. No NTP-bound check exists (OPS).

### 7.5 Transactions and concurrency (`TestGrantConcurrency`, run with `-race`)
- 8×3 parallel creates on one asset/member: 24 distinct grants, each with exactly one create entry.
- Create vs membership removal / asset tombstone (10 races, both orders observed): never effective afterwards.
- Revocation vs concurrent decisions: no decision started after `RevokeGrant` returned released a key.
- Six concurrent `AdoptGrant` of one pending row: exactly one `change` and one create entry; the rest `ErrConflict`.
- Cross-tenant: create on B's asset or room, or for B's member; revoke, shorten or adopt B's grant. All are refused **before** the ledger (no entries about B's grant), and B is unaffected.
- `ErrOutcomeUnknown` for creation means "abandoned, create a new grant". This differs from the other kinds ("will be applied by reconciliation") because the row only exists in the lost transaction.

### 7.6 Restore / replay (`TestGrantReplay`)
Setup:
- Before the backup: one ledgered grant and one pending legacy row.
- After the backup: the pending row is adopted (create) and shortened, a new grant is created, and the old grant is revoked.

After the backup is restored in place, reconciliation replays in seq order:
- the pending row gets `created_seq` = the create seq, **then** the shorter expiry;
- the old grant is revoked;
- the new grant's row no longer exists, so its create entry is reported as a conflict and it stays denied.

**Limit:** the ledger carries a digest, not the material, so a grant created after the backup cannot be rebuilt from the ledger. It is lost, fail closed, and must be re-issued, like any asset created after the backup. Carrying the material would need a ledger schema change (human decision, not done).

### 7.7 RR-1 (residual risk register, plan branch `docs/security/residual-risks.md`)
Proposed new text: *"A main-DB superuser or DBA bypasses RLS and triggers. Since DATA-05, a forged or edited grant row no longer authorizes a key release: the ledger must hold a matching `grant.create`. Remaining: DBA who also holds the ledger writer credential; joint DB+ledger rollback; ledger owner/key compromise; orphan create entries (§7.3); confidentiality of rows the DBA can read."*
