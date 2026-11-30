# Database-layer security guarantees (DATA-02 / DATA-03)

Status: AI-authored, AI-reviewed; **not human-reviewed** (OPEN-003). Verified only against PostgreSQL 18.7 (local Colima + GitHub CI). Each guarantee names its test. A guarantee without a test is not listed.

## 0. Who the guarantees hold against
| Actor | Bound by these guarantees? |
|---|---|
| Runtime role `bb_app` (incl. SQL injection inside a scoped transaction) | **Yes**, all of §1–§6 |
| Outbox relay role (`GrantRelay`) | Yes: reads/leases outbox only; cannot edit payload, re-open, rewind, insert, delete or read other tables (`TestReview2OutboxRelay`) |
| Schema owner role (migrations, privileged paths) | **Partially.** Triggers bind it (version, revocation permanence, published immutability, outbox immutability, no TRUNCATE, legal-hold delete), but the owner can `ALTER TABLE … DISABLE TRIGGER`, `CREATE OR REPLACE FUNCTION`, drop policies, change grants. Owner actions are guarded only by who holds that credential |
| PostgreSQL superuser / cloud DBA / anyone with disk or backup access | **No.** Superusers bypass RLS and can disable every trigger. Nothing in this document protects against a fully privileged database administrator. Confidentiality against them must come from encryption (CRYPTO/OpenTDF) and audit outside the DB |

## 1. Tenant isolation (DATA-02, review 1+2)
- Rows of another tenant are invisible and unwritable for `bb_app`: FORCE RLS + permissive and RESTRICTIVE policy on every tenant table, composite FKs (`TestTenantIsolation`).
- The tenant scope is an HMAC token **bound to one transaction** (backend pid + xact start). A captured token is useless in another session or transaction (`TestReview2TokenReplay`). SQL injection can set settings but cannot forge a scope.
- SECURITY DEFINER functions pin `search_path = pg_catalog, pg_temp`. Temp-schema shadowing (a temp DOMAIN that runs attacker code as the owner) is blocked, and a catalog test enforces the pin on every `bb` function (`TestReview2DefinerTempShadowing`, `TestReview2Catalog`). TEMPORARY is revoked, and CREATE on `public` is revoked.
- Pooled connections are reset with `DISCARD ALL` and the statement cache is dropped (`TestReview2PoolStatementHijack`). **Limit:** this assumes direct connections or session pooling. pgbouncer transaction pooling is unsupported.
- TRUNCATE is refused on every `bb` table for every non-superuser (`TestReview2OwnerTruncate`).

## 2. Concurrent modification (DATA-03)
- **Policy edits are compare-and-swap, enforced by privilege.** `bb_app` has no UPDATE on `bb.policies`; the only path is `bb.update_policy(id, expected, doc)`. A stale writer gets `ErrConflict` and emits no event. 8 writers × 5 edits on one row lose nothing (~170 conflicts retried) (`TestTransactionBoundaries`).
- Every UPDATE of memberships/devices/assets/policies must set `version = OLD.version + 1`, for every role (`version guard holds for every role`).
- **Limit:** on memberships/devices/assets `bb_app` still has UPDATE, so a deliberate `SET version = version + 1` without reading first can overwrite a concurrent change. Those tables need the policy pattern when IAM-03 / DEVICE-02 build their write paths.
- **Rollback:** the state change and its outbox event are in one transaction. An error anywhere rolls back both (`rollback discards change and event together`).

## 3. Revocation is permanent (DATA-03 final review)
For **every role including the owner** (until it disables the trigger):
- A revoked grant cannot be un-revoked or re-dated.
- A grant cannot be widened (actions, target, member, policy) or lengthened (expiry); it can only be revoked or shortened.
- A removed membership cannot be reinstated, and its subject cannot be swapped.
- A revoked device cannot be re-approved; its key and assurance cannot be swapped.
- Re-access always means a new row (new id, new audit trail). Test: `TestSecuritySensitiveUpdates`.
- This is what a restore/reconciliation job relies on (DATA-04): re-applying a revocation is idempotent and nothing can undo it.

## 3a. Grant creation is ledgered (DATA-05)
- `bb_app` cannot INSERT into `bb.grants`. The only path is `bb.stage_grant` (a pending row) followed by a `grant.create` ledger entry applied by `bb.apply_entry`. Every inserted row starts pending, for every role (trigger). `expires_at_initial` is immutable and `created_seq` is write-once (`TestGrantLifecycle`).
- **A grant row written or edited directly in the database (schema owner, DBA, tampered backup) does not authorize a key release.** The decision requires exactly one `grant.create` whose digest matches the row's tenant, id, target, member, actions, initial expiry and policy (`TestGrantTampering`). This narrows the schema-owner row in §0 for grants: it no longer needs the owner credential alone, it needs the owner credential **plus** the ledger writer credential.
- The digest binds the grantee's resolved identity (issuer, subject). Re-pointing a membership or editing a subject denies (`TestGrantReviewR1/F2`).
- `grant.create` is accepted only for a row inserted in the same transaction. `grant.adopt` is accepted only for ids that migration 0006 recorded once in `bb.grant_legacy_ids`, while the tenant's adoption window is open, and with active targets. Closing the window is a ledger fact: later adoptions never authorize (`TestGrantReviewR1/F4`, `TestGrantLegacyMigration`).
- **Limits:**
  - A role that disables triggers can extend the legacy set while a window is open.
  - ~~The membership→person binding is not ledgered~~ Fixed by DATA-06 (§3b).
  - Plain `AccessAllowed` trusts the DB-reported identity and is not for key release; use `AccessAllowedAs`.
- The ledger's decision answers are signed with a state key the main database does not hold (`TestGrantReviewR1/F1`).
- A grant expired by **either** the database clock or the host clock is denied. The search path is pinned in the decision transaction (`TestGrantClockSkew`).
- `bb_app` can read the issuer and subject of its own tenant's members through `bb.grantee`. It still has no direct access to `bb.subjects`.
- Limits: `docs/security/revocation-recovery.md` §7.3.

## 3b. Membership creation is ledgered (DATA-06, fixes DATA-05 F2(a))
- `bb_app` cannot INSERT into `bb.memberships`. The only path is `bb.stage_membership(issuer, subject, role, display_name)` (a pending row; tenant from the scope, tenant locked `FOR SHARE`) followed by a `membership.create` ledger entry (`Lifecycle.CreateMembership`/`CreateMembershipTx`). Owner-side SQL that inserts a membership (`pool.redeem_invitation`) leaves a pending row that the API ledgers in the same transaction (`LedgerStagedMembershipTx`) for the **authenticated** identity. Every inserted row is pending for every role (trigger); `subject_id`, `role` and `staged_xact` are immutable and `created_seq` is write-once for every role while triggers are on.
- The entry's detail is `membership.v1` digest over tenant, id, length-framed issuer, subject and role (same 160-bit base32 encoding as grants). `AccessAllowed`/`AccessAllowedAs` require **exactly one** `membership.create`/`membership.adopt` for the membership, matching the identity used for the decision (the verified token identity with `AccessAllowedAs`).
- **A membership re-pointed, or a subject edited, in the main database — before or after a grant is created — does not authorize a key release**, nor does a membership row forged by a DBA, a role escalated by a DBA, or a tenant-B row reusing tenant A's membership id (`TestMembershipRepointBeforeGrant`, `TestMembershipTampering`).
- **The acting membership is verified against the ledger** (review R1). `auth.Load` ignores pending rows. Every pool API request then runs `Lifecycle.VerifyActorTx`, an online, state-key-authenticated ledger query: the actor's membership must have exactly one creation bound to the token's (issuer, subject) and its current role, and must not be removed, suspended or offboarded in the ledger. A membership forged, left pending or role-escalated by a DBA therefore cannot act, so it cannot create grants or invitations that would then be ledgered as legitimate (`TestActorMustBeLedgered`, `TestVerifyActor`).
- Invitation redemption ledgers only a **guest** it staged itself. A membership that already exists must verify against the token's person (`TestVerifyActor`).
- `bb.stage_grant` refuses a grant for a pending membership, before the ledger. `bb.access_allowed` requires `created_seq` on the membership too (second layer).
- Pre-0009 memberships: listed once in `bb.membership_legacy_ids`; `Lifecycle.AdoptMembership` (`membership.adopt`) while the tenant's **membership** adoption window is open (separate from the grant window); `CloseMembershipAdoption` closes it as a ledger fact (`TestMembershipAdoption`, `TestMembershipLegacyMigration`).
- Lost reply on creation (CreateMembership and invitation redemption): `pg_xact_status` of the captured transaction id decides. Committed → success, nothing abandoned; aborted → abandoned; unknown after a bounded wait → not abandoned, `ErrOutcomeUnknown`.
- The actor check verifies the rollback-anchor snapshot (reader Anchor wired by #30 via `anchorwire`; disabled only through its dev/test opt-out). Ledger down → every tenant request 503 (availability coupling).
- Upgrade: pre-0009 memberships have no authority until adopted from a reviewed list (`control adopt`, `control close-adoption`; runbook `docs/ops/upgrade-adoption.md`).
- **Limits:** same trust roots as §3a (ledger writer credential + DB write; ledger owner/state key; joint rollback). Adoption binds the identity the main DB reports at adoption time. Role is fixed at creation (no ledgered role change exists yet). Details: `revocation-recovery.md` §7.8.

## 4. Ingestion classification and quarantine (DATA-03 final review)
- `bb_app` may insert versions only as `pending`, or as `opaque_unscanned` when the workspace is in `opaque` mode. It cannot insert or set `clean`. It can move scan_state only to `quarantined`.
- The workspace mode is not writable by `bb_app` (column grants). Today the scanner verdict and the mode are set by the owner; a dedicated scanner role is INGEST-02.
- Quarantine is terminal except for the owner.
- Publication requires `clean`, or `opaque_unscanned` with the workspace *currently* in opaque mode. Switching the mode off makes the remaining opaque versions unpublishable.
- Tests: `TestSecuritySensitiveUpdates/scan_state_and_opaque_mode`, `pending and quarantined versions are not publishable`, `app released quarantine`.
- **Limit:** *who* may switch a workspace to opaque (an admin decision) is not modelled in the DB. Authorization of that action is ADMIN/POLICY work, and it must be audited.

## 5. Publication
- Happens exactly once (4 concurrent publishers → 1 winner).
- Only via `bb.publish_version`; direct `SET published_at` or an INSERT of a pre-published row is refused.
- Requires the asset to be `active`.
- Lock order is asset → version, the same order as lifecycle changes.
- After publication only scan_state may change, for every role. Tests: `publication is once, atomic and immutable`, `app cannot publish around the function`.
- **Publish vs. revoke:** they touch different rows (versions vs. grants) and do not serialize against each other. That is correct here, because access is decided when a key is requested (POLICY-02/04), not when a version is published. A grant revoked at T is refused at any key request after its revoking transaction commits, if the KAS path reads committed state. The exposure window between revocation and a key already released is a POLICY-04 measurement, not a DB guarantee. **No claim of recalling plaintext already decrypted.**
- **Limit:** there is no seq ordering (seq 3 can publish before seq 1; STORAGE-03).

## 6. Outbox delivery: what is and is not guaranteed
| Property | Status |
|---|---|
| Event written iff its state change commits | **Guaranteed** (same transaction) |
| Event content immutable after write, all roles but superuser | **Guaranteed** (`outbox_guard`) |
| No silent drop on idempotency-key reuse | **Guaranteed** for the `Enqueue` API: same payload = no-op, different = `ErrIdemMismatch` |
| Delivery to a consumer | **At-least-once, demonstrated only up to the relay.** A crashed consumer's event is redelivered after the lease expires (`TestOutboxDelivery`) |
| Exactly-once | **Not claimed.** Duplicates happen by design (redelivery); consumers must deduplicate on `(tenant_id, kind, idem_key)`. No consumer exists yet |
| Ordering | **None globally.** `created_at` order within a claim does not reflect commit order. Consumers that need order use the entity `version` in the payload and discard stale events |
| Retry exhaustion | After `MaxAttempts` leases an event is no longer claimed; `DeadLetters()` counts it. There is no alerting yet (OPS) |
| Backpressure | `Batch` caps each claim; the relay does not claim more than it is given. There is no consumer-side rate limiting yet |
| Lease correctness | Correct only if `Lease` is longer than the worst-case handling time. A slow consumer is double-processed (duplicates again, never loss) |

## 7. Open items needing a human
- Human SEC review of every SECURITY DEFINER function (`update_policy`, `publish_version`, `current_tenant`, `resolve_subject`): a bug there affects every tenant (OPEN-003).
- Owner-credential custody and audit of owner actions (trigger disable, function replace): AUDIT-03 / OPS.
