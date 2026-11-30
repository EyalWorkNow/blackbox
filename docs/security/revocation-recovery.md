# Revocation under restore and rollback (DATA-04 freshness, master directive §9)

Status: **INTEGRATION_TESTED** (PostgreSQL 18.7, RustFS 1.0.6, real `pg_dump`/`pg_restore` 18.7) · AI-authored. **Not human-reviewed** (OPEN-003). Code: `ledger/ledger.go` (`ledger_target_state`, `TargetState`), `db/lifecycle.go` (`AccessAllowed`, `ledgerPermits`). Tests: `TestRevocationAuthority`, `TestRestoreReconciliation`, `TestLedgerPermits`.

## 1. What changed and why
Before, a restore of the main database that kept its fingerprint was caught only once its last reconcile was older than `max_staleness` (60 s). Examples: a same-disk snapshot, or `pg_restore --clean` into the same database. The product owner rejected that window.

Now **every key-release decision consults the revocation ledger online**, as an independent revocation authority in a separate database with its own backup lineage. The decision:
1. **The main DB must allow.** `bb.access_allowed` checks: reconciled, same fingerprint, fresh, active tenant, asset and membership, and an unrevoked and unexpired grant for the action.
2. **The ledger must agree.** `ledger_target_state(targets, nonce)` returns every entry about the tenant, the asset, the membership and every candidate grant, up to the ledger head.
   - The answer is HMAC-signed inside the ledger DB with the **state key**, and bound to a fresh 128-bit nonce. It cannot be replayed, forged or truncated in transit.
   - **Correction (DATA-05 review F1, HIGH):** until then the answer was signed with the same key the main DB holds to verify receipts (`bb.ledger_key`). A main-DB owner could read that key and, from a network position on the control→ledger link, forge an answer. Now there are two keys:
     - the **receipt key** MACs entries; the main DB and the reconciler hold it;
     - the **state key** MACs `ledger_target_state` answers; only the ledger DB and the decision process hold it (`BBKD_LEDGER_STATE_KEY`).

     The ledger refuses to answer if the two keys are equal, and so does `Store.TargetState`. Test: `TestGrantReviewR1/F1`, which forges an answer with the main DB's key. It is accepted by a verifier keyed like before the fix (control) and rejected now.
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
| **Main DB and ledger rolled back together** to the same point | Without an anchor: **NOT DETECTED** (access resurrected; kept as the control case). With the ROLLBACK anchor: **DENY** when a newer signed WORM checkpoint exists; still resurrected inside the checkpoint window (asserted) | `TestRollbackAnchor` ([rollback-resistance.md](rollback-resistance.md)) |

## 3. Guarantee, stated precisely
> A key release is refused if the revocation ledger, as reachable at decision time, records a revocation of the grant, membership, asset or tenant involved, whatever the state of the main database. If the ledger cannot be reached or its answer is not authentic, the release is refused.

It does **not** hold if:
- the ledger itself is rolled back or replaced together with its key, unless the ROLLBACK anchor is configured, and then only back to before its newest checkpoint (§5);
- the ledger DB, the ledger owner credentials or the **state key** are compromised (the authority is a trust root). The receipt key alone (held by the main DB) does not forge answers;
- the attacker compromised the decision code or the KAS path (workstream TDF must keep KAS unreachable without the gateway).

It does **not** recall keys or plaintext already released (directive §9). Revocation stops *future* releases only.

## 4. Costs
- One ledger round-trip per key release, plus one DB transaction. Ledger availability becomes key-release availability: HA for the ledger is required (INFRA).
- The ledger is the most sensitive secret holder after the KAS keys. The writer role cannot read the key or alter entries; owner credentials and the key belong in KMS/HSM (INFRA, not done).

## 5. Anchor against joint rollback (ROLLBACK: INTEGRATION_TESTED locally, see rollback-resistance.md)
Periodically checkpoint `(seq, hash)` of the ledger head to **WORM storage**: S3 Object Lock in COMPLIANCE mode, in an account the tenant operator cannot administer, signed with a KMS key whose audit log is external. The reader verifies the chain from genesis up to the newest checkpoint, in its own memory. It refuses any ledger whose answer differs from that chain: a rollback, a row paste or a fork. It fails closed if the checkpoint store is unreachable for longer than a bound.
- **Residual:**
  - a rollback within the checkpoint interval plus `Refresh`;
  - main-DB INSERT of a new grant is covered only with DATA-05 `grant.create` (merged); membership re-pointing before grant creation remains (DATA-05 F2(a));
  - an attacker who controls the WORM account or the KMS key;
  - a ledger-SQL operator who can rewrite the ledger's functions or catalog and holds the MAC key.
- **What we will never claim:** protection against a rollback of *every* anchor together.
- **Status:** IMPLEMENTED and INTEGRATION_TESTED against local stand-ins (RustFS Object Lock, OpenBao transit, DEV signer): `docs/security/rollback-resistance.md`, ADR-0010. Production rollback resistance still needs the infra decision (separate account, KMS key, retention): human-decision list.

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
  2. `createGrantTx` recomputes the digest in Go from the staged row and refuses a mismatch before the ledger (review F6). Then `Lifecycle.opTx('grant.create', id, digest)`: check → ledger append → live apply. `bb.apply_kind` recomputes the digest from the row and refuses a mismatch, a second creation (BB409) and a revoked row. Live apply sets `created_seq` to the ledger seq.
- A BEFORE INSERT trigger makes **every** inserted row pending for every role, and sets `expires_at_initial := expires_at`. The revocation guard makes `expires_at_initial` immutable and `created_seq` write-once.
- **Who may create** (review F4, revised in round 2):
  - `grant.create` is accepted only for a row inserted **in the same transaction**. The trigger records `staged_xact`, so this is the `stage_grant` path.
  - `grant.adopt` is for rows that existed when migration 0006 ran. 0006 writes their ids **once** into `bb.grant_legacy_ids`, which no role can write afterwards while triggers are on. Adoption requires:
    - the tenant's adoption window to be open;
    - tenant, membership and asset active;
    - the expiry not passed.
  - `Lifecycle.CloseAdoption(tenant)` (owner pool, one-shot) appends `tenant.adoption_close`. From then on the DB refuses adoption. Independently, `ledgerPermits` denies any `grant.adopt` recorded **after** the close in ledger order, whatever the main DB says (`TestGrantReviewR1/F4`, `TestGrantLegacyMigration`).
  - A DBA-inserted pending row can therefore not be "blessed" by `AdoptGrant`. Owner-side SQL (POOL) must call `bb.stage_grant` and then `CreateGrantTx` in the same transaction.
- **Idempotent adoption** (review N1): before appending, `AdoptGrant` looks for an existing `grant.adopt` of the row (`Store.Find`). If one has the same digest, typically an earlier attempt whose commit was lost, it applies that entry, whose receipt the DB verifies, instead of appending a second one. A second creation fact would deny the grant forever.
- **Digest** (ledger detail, `grant.v2`): SHA-256 over `grant.v2|tenant|id|asset|room|membership|len:issuer|len:subject|sorted actions|initial expiry µs|policy`. Issuer and subject are the grantee's resolved identity, length-framed because they are free text (review F2). truncated to 160 bits and base32 encoded (lower case, no padding). That is exactly 32 characters of the existing closed alphabet `^[a-z0-9_]{0,32}$`, so the ledger schema, receipt format and answer format are unchanged. It is computed both in SQL (`bb.grant_digest`) and in Go (`grantDigest`). Every positive decision depends on the two agreeing, and this is tested under foreign `TimeZone`/`DateStyle` settings.
- **Decision.** `AccessAllowed` reads the candidate rows and the grantee identity (`bb.grantee`, SECURITY DEFINER; `bb_app` still cannot read `bb.subjects`, but it can now read the issuer and subject of its own tenant's members). It recomputes the digest **in Go** and checks that the row names the requested asset, membership and action. `AccessAllowedAs(…, issuer, subject, …)` computes the digest with the **authenticated** identity from the verified token instead. `bbkasdecide` uses it.
  - Re-pointing `memberships.subject_id`, or editing `bb.subjects`, therefore breaks the match (`TestGrantReviewR1/F2`).
  - With `AccessAllowed`, the identity is what the main DB reports. A DBA who also **replaces `bb.grantee`** (code, not data) could make it report the old identity. `AccessAllowedAs` does not depend on that.
  - **`AccessAllowed` is not for key release.** It is documented as such in the code. Every key-release path must call `AccessAllowedAs` with the verified token identity; `bbkasdecide` does. `ledgerPermits` then allows a candidate only if:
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
| device revoked | **KNOWN GAP in `AccessAllowed`**: it has no device input (POLICY-02); the test asserts that so a change is noticed. Since DESKTOP-PRODUCT the KEY-RELEASE path checks devices separately: `bbkasdecide` (`BBKD_DEVICE_BINDING=required`) mints a capability, and the gateway re-check allows, only for an approved device whose row AND last ledgered `device.state` (the approval digest of migration 0010, bound to tenant/device/membership/person/key) agree (`db.Lifecycle.DeviceState`, `TestDeviceBinding`) |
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
3. **Compromised ledger owner or state key**: can forge anything (§3). The receipt key alone, which the main DB holds, cannot forge decision answers (review F1).
4. **Orphan create entries.** If an abandon append fails (ledger down right after the create append), or a `CreateGrantTx` caller forgets `AbandonGrant`, the ledger holds a create entry for a row that never committed. Only someone who can write the main DB **and** reproduce the exact material (id + all fields) could use it. The error message says when abandoning failed.
5. **Digest strength**: 160-bit truncated SHA-256: second preimage ~2^160, collision ~2^80. A collision attack needs an authorized creation of the colliding twin plus DB write access.
6. **Device binding** is not part of `AccessAllowed` (POLICY-02); the grant digest binds the person (issuer, subject), not the device. Key release adds a separate device check in `bbkasdecide` (DESKTOP-PRODUCT, migration 0010); it is ledger-verified but not anchor-checked, and devices are software keys (no attestation).
7. **Adoption window.** `AdoptGrant` trusts a legacy row as it is at adoption time: a row tampered with *before* migration 0006 is adopted along with it. While a tenant's window is open, a role that can **disable triggers** (the schema owner, which owns the table, or a superuser) can add ids to `bb.grant_legacy_ids`, and an `AdoptGrant` call on such an id would ledger it. Once `CloseAdoption` is recorded, the ledger denies every later adoption, even if the main DB is edited to reopen the window (tested). Operating rule: adopt a reviewed list at upgrade, then close. New tenants have no legacy rows: close at provisioning. Legacy rows stay denied until adopted.
8. **Rooms and policies** (review F7): `bb.stage_grant` checks asset state but not **room** state, and `AccessAllowed` decides **asset grants only**. Room grants are created and ledgered, but nothing decides on them yet (POOL/ROOM). The digest binds the **policy id**, not the policy document: a DBA who edits the policy content is not detected here (POLICY-02).
9. **Schema objects:** the ledger check binds what the main DB *reports*. A DBA who replaces views or functions (`bb.grantee`) changes reports, not ledger facts. `AccessAllowedAs` removes the identity part of that.
10. **Membership→person binding before grant creation** (review F2(a)). **Fixed by DATA-06 (§7.8).** Before DATA-06 the digest took the grantee identity from the main DB at creation, so a DBA who re-pointed `memberships.subject_id` (or edited `bb.subjects`) *before* an admin created a grant got the grant bound in the ledger to the attacker's identity. The membership's own creation is now ledgered and checked by every decision. Remaining for memberships: §7.8.

### 7.4 Clocks (`TestGrantClockSkew`, `TestLedgerPermitsClock`)
- **Guarantee (revised after review F3):** a grant is denied when it is expired by **either** clock. The ledger-side check uses max(DB `pg_catalog.now()`, host clock).
  - A DBA who sets the DB clock back, or a host clock that runs behind, cannot keep an expired grant alive.
  - **Trade-off:** a host clock running *ahead* denies grants early (availability, fail closed). Keep hosts on NTP (OPS).
  - The DB-side check (`bb.access_allowed`, candidate filter) still uses the DB clock.
- The decision transaction pins `search_path = pg_catalog, pg_temp` and calls `pg_catalog.now()`. A role-level `search_path` with a shadowing `evil.now()` (a day behind) plus a host 2 h behind → DENY.
- Cases (ledger-only expiry, the DB never saw it):

  | Host | Expiry by the DB clock | Result |
  |---|---|---|
  | 2 h behind | passed 1 s ago | DENY |
  | 2 h ahead | in 1 h | DENY (expired by the host) |
  | 2 h behind | in 1 h | ALLOW (control) |
  | 2 h ahead | in 3 h | ALLOW (control) |

  Mutations R3a (DB clock only) and R3b (host clock only) each flip one row.
- **Client clocks:**
  - a client 1 year **ahead** asking `ShortenGrant(now+1h)` is refused as an extension, and nothing reaches the ledger;
  - a client 1 year **behind** creating `now+1h` is refused (already expired by the DB clock);
  - a client ahead may still *create* a long grant: choosing the expiry is the creator's authority.
- **Ledger clock ±1 year:** expiry facts carry absolute times, so the ledger's `at` never decides expiry. Revocation is timeless. A creation recorded at +1 y replays into a legacy row.
- Session `TimeZone` (+14 / −12) and `DateStyle` change nothing.
- **Not covered:** both clocks wrong in the same direction.

### 7.5 Transactions and concurrency (`TestGrantConcurrency`, run with `-race`)
- 8×3 parallel creates on one asset/member: 24 distinct grants, each with exactly one create entry.
- Create vs membership removal / asset tombstone (10 races, both orders observed): never effective afterwards.
- Revocation vs concurrent decisions: no decision started after `RevokeGrant` returned released a key.
- Six concurrent `AdoptGrant` of one pending row: exactly one `change` and one create entry; the rest `ErrConflict`.
- Cross-tenant: create on B's asset or room, or for B's member; revoke, shorten or adopt B's grant. All are refused **before** the ledger (no entries about B's grant), and B is unaffected.
- An append **error** on a creation is also treated as an unknown outcome: the entry may have committed with the reply lost. The id is abandoned (review F5, `TestGrantReviewR1/F5`).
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
Proposed new text: *"A main-DB superuser or DBA bypasses RLS and triggers. Since DATA-05, a forged or edited grant row, a re-pointed membership or an edited subject no longer authorizes a key release. The ledger must hold a matching `grant.create`, bound to the grantee's identity, and its answers are signed with a state key the main DB does not hold. Remaining:*
- *a DBA who also holds the ledger writer credential;*
- *joint DB+ledger rollback;*
- *compromise of the ledger owner or the state key;*
- *orphan create entries;*
- *legacy rows adopted after tampering, or added by a trigger-disabling role while a tenant's adoption window is open;*
- *legacy memberships adopted after tampering (membership identity is ledgered since DATA-06; a membership re-pointed before a grant is created no longer authorizes);*
- *replaced schema objects when `AccessAllowed` is used without the token identity;*
- *policy content and device binding (POLICY-02);*
- *confidentiality of rows the DBA can read."*

### 7.8 DATA-06: membership creation is ledgered (fixes F2(a))
Status: **ADVERSARIAL_TESTED** (local PostgreSQL 18.7) · AI-authored, not human-reviewed. Code: `migrations/0009_membership_ledger.sql`, `db/lifecycle.go` (`CreateMembership`, `CreateMembershipTx`, `LedgerStagedMembershipTx`, `AbandonMembership`, `AdoptMembership`, `CloseMembershipAdoption`, `membershipDigest`, `ledgerPermits`). Tests: `membership_integration_test.go`, `ledger_permits_test.go`. Evidence: `docs/work/evidence/DATA-06.md`.

#### Mechanism
- `bb_app` has **no INSERT on `bb.memberships`** (`UPDATE (display_name, version)` only). Creation, in one transaction:
  1. `bb.stage_membership(issuer, subject, role, display_name)` (SECURITY DEFINER): tenant from the scope, tenant row `FOR SHARE` (serializes against offboarding), tenant must be active; resolves the subject and inserts a **pending** row. Returns the id and the SQL digest.
  2. Go reads the row back (`role`, and the person through `bb.grantee`), refuses it if it does not name the requested (issuer, subject), recomputes the digest and refuses a mismatch with SQL — all before the ledger. Then `opTx('membership.create', id, digest)`. `bb.apply_kind` accepts it only for a row staged **in this transaction**, active, in an active tenant, not created yet, and with a matching digest; live apply sets `created_seq`.
- Owner SQL that inserts memberships (`pool.redeem_invitation` guest memberships) gets a pending row too. The API calls `LedgerStagedMembershipTx(tenant, membership, issuer, subject)` in the same transaction with the **verified token** identity, before `CreateGrantTx`. If the transaction then fails, the API appends `AbandonMembership`.
- Trigger (all roles): every inserted row is pending, `staged_xact` recorded. Revocation guard: `subject_id`, `role`, `tenant_id`, `id`, `staged_xact` immutable; `created_seq` write-once; removal permanent.
- **Digest** `membership.v1|tenant|id|len:issuer|len:subject|len:role`, SHA-256 truncated to 160 bits, base32 lower case: 32 characters of the existing closed detail alphabet. Ledger schema and formats unchanged. SQL `bb.membership_digest` = Go `membershipDigest` (asserted at every creation and in `TestMembershipLifecycle`).
- **Decision.** `accessAllowed` reads the membership's role and (for `AccessAllowed`) the DB-reported person; `AccessAllowedAs` substitutes the token identity. `ledgerPermits` additionally requires **exactly one** `membership.create`/`membership.adopt` for the membership, with that digest, not adopted after the tenant's membership adoption window closed. `bb.stage_grant` refuses a grant for a pending membership; `bb.access_allowed` requires the membership's `created_seq`.
- **Legacy** memberships (existing when 0009 runs): recorded once in `bb.membership_legacy_ids` (unwritable for every role while triggers are on). `AdoptMembership` (idempotent, same helper as `AdoptGrant`) while the **membership** adoption window is open; `CloseMembershipAdoption` (owner pool, `tenant.membership_adoption_close`) closes it as a ledger fact. The window is separate from the grant window of 0006, so a tenant that already closed grant adoption can still adopt its memberships once.
- **Acting membership (review R1, HIGH).** The decision alone was not enough. The API took a membership's authority (its role) from the main DB, so a DBA-forged, pending or escalated owner could create grants and invitations that were then ledgered as legitimate, and so reach a key release for a second account.
  - Now `auth.Load` requires `created_seq`.
  - `pool.Service.tenant` calls `Lifecycle.VerifyActorTx(tenant, token issuer, token subject, membership)` for **every** tenant request, inside the request transaction. It reads the role there, then queries the ledger (`TargetState`, authenticated with the state key) and applies `memberPermits`, the same membership rules as `ledgerPermits`.
  - control therefore needs `BLACKBOX_LEDGER_STATE_KEY_FILE`, and `control ledger-init` installs the state key.
  - The rollback-anchor snapshot is verified as in `accessAllowed` (review R2). Since #30, `control serve` builds the reader Anchor with `anchorwire` (`readerAnchor`) and passes it to the Lifecycle. The anchor is disabled only where #30's loader allows it (`BLACKBOX_ENV=dev|test` opt-out); outside that, a missing anchor denies every tenant request.
  - **Availability coupling**: one ledger round trip per API request. If the ledger is unreachable or its answer is not authentic, every tenant request fails closed (503 DEPENDENCY_UNAVAILABLE), not only key releases.
  - `memberPermits` and `ledgerPermits` allowlist the ledger kinds they know. A **new** kind that can target a tenant, membership, asset or grant denies every decision and every API action until it is added there (fail closed). Registry §5 records this rule.
- **Redemption (R1 items 4, 5)**: `LedgerStagedMembershipTx(…, role)` refuses a staged row whose role is not the expected one (guest). For an existing membership it runs `VerifyActorTx` with the token identity. A pre-0009 pending row gives `ErrWrongState` (API 409) until adopted.
- **Lost replies are settled, never abandoned blindly** (review R1/R2 finding 3). Every path that appends a creation (`CreateMembership`, invitation redemption with its guest membership and room grant) captures `pg_current_xact_id()` first. On a failure after an append, `Lifecycle.SettleLost` asks `pg_xact_status(xid)`, which is definitive:
  - `committed`: success; nothing is abandoned (the redemption returns 200);
  - `aborted`: the rows cannot exist, so each id is abandoned in the ledger (`membership.status removed`, `grant.revoke`), and a DBA who rebuilds a row is denied;
  - `in progress`: waits up to 15 s for a backend still finishing a COMMIT after its client connection dropped;
  - still unknown (too old, DB unreachable): **nothing** is abandoned and `ErrOutcomeUnknown` is returned (the orphan entry binds only the requested person).

  `CreateMembershipTx` and `CreateGrantTx` called inside a caller's transaction still abandon on an error before the caller's COMMIT (that transaction is rolling back). The pool tenant wrapper still abandons grants on any request error: no lock-out there, the grant can be re-created. Not changed.
- **Upgrade tooling**: `control adopt -kind membership|grant -tenant <id> -list <reviewed file>` and `control close-adoption -kind …`; runbook `docs/ops/upgrade-adoption.md`. New tenants close both windows at provisioning (`provision.sh`, `bbkasdecide bootstrap`).
- **Encoding**: 0009 refuses a non-UTF8 database. Digests hash UTF-8 bytes in both SQL and Go. Known-answer vector `btwf47hluid3vjc4n2lb6mytj436k7u2`, checked in Go and SQL.

#### API for other workstreams (desktop device enrollment, web app, IAM)
- Create a membership: `Lifecycle.CreateMembership(ctx, tenant, MembershipSpec{Issuer, Subject, Role, DisplayName})`, or `CreateMembershipTx(ctx, tx, tenant, spec)` inside a transaction scoped to `tenant` (then nothing fallible but COMMIT; if it does not commit, `AbandonMembership(ctx, tenant, id)`). Issuer and subject are the IdP identity, never a client-supplied display value. Errors before the ledger: duplicate person in the tenant, inactive tenant, invalid role.
- SQL functions that must insert a membership (owner side): leave the row pending and call `LedgerStagedMembershipTx(ctx, tx, tenant, membership, issuer, subject)` in the same transaction with the verified token identity.
- Do not INSERT into `bb.memberships` directly: as `bb_app` it is 42501; as the owner the row stays pending and no grant can be created for it.

#### Tests (`TestMembershipRepointBeforeGrant`, `TestMembershipTampering`, `TestMembershipLifecycle`, `TestMembershipAdoption`, `TestMembershipLegacyMigration`, `TestLedgerPermits`, `TestMembershipDigest`)
| Attack / property | Result |
|---|---|
| membership re-pointed **before** grant creation (F2(a)) | DB alone ALLOW → `AccessAllowedAs(attacker)` DENY (was ALLOW on main 42c0448) |
| subject edited before grant creation | DENY |
| membership row forged by the DBA with `created_seq` set, then granted by an admin | DENY (no `membership.create`) |
| role escalated by the DBA after creation | DENY (fail closed) |
| tenant-B row reusing tenant A's membership id | DENY (foreign fact) |
| app INSERT; owner INSERT; owner/app re-point, role change, `created_seq`/`staged_xact` rewrite | 42501 / pending; 42501 |
| grant for a pending membership; adoption of a non-legacy row; create for a row staged elsewhere; cross-tenant create/adopt/grant | refused before the ledger, 0 entries |
| duplicate person, invalid role, empty subject, row naming another person | refused before the ledger |
| receipt replayed | `skipped` |
| lost commit after append; caller rollback + `AbandonMembership` | abandoned; DBA rebuild DENY |
| 8 concurrent creations of one person | 1 membership, 1 entry |
| creation vs offboarding (4 races) | refused, or created and then removed by offboarding |
| `REPEATABLE READ` / `SERIALIZABLE` caller | works |
| adoption: legacy OK, removed refused, app close refused, adopt after close refused before the ledger, superuser reopens window + adopts | last: DB ALLOW → decision DENY |

#### What remains
1. The ledger writer credential + DB write access can still append a matching `membership.create` (same trust root as §7.3 item 1).
2. `AdoptMembership` binds the person the main DB names at adoption time: tamper **before** adoption is adopted with it. Adopt a reviewed list, then close. While a window is open, a trigger-disabling role can extend the legacy set (as §7.3 item 7).
3. Role is fixed at creation; there is no ledgered role change. A DBA role edit denies, both the decision and every API action of that member (availability, not access).
3a. A person whose legacy row was not adopted, or whose membership was removed, cannot get a new membership in the same tenant: `UNIQUE (tenant, subject)` keeps the old row's slot. No supported re-create path exists (human decision).
4. Restore: a membership created after the backup is lost (its row is gone; the entry is a replay conflict) and must be re-created, like grants (§7.6).
5. `display_name` is not bound (cosmetic). Admin UIs should still show the IdP identity.
6. Device binding (POLICY-02) unchanged.
