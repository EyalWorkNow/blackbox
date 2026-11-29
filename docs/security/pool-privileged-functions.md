# Schema `pool`: privileged functions, review note

- Date: 2026-11-29. Author: Claude (workstream D, POOL track). Migrations `0100_datapool.sql`, `0101_pool_lifecycle.sql`.
- Status: **AI_REVIEWED** (the author, not independent). **Not HUMAN_REVIEWED.** Master directive §9 requires a human review of `pool.redeem_invitation` and every privileged function. This note is the input for that review, not a substitute.
- Every result below comes from a test that ran against real PostgreSQL 18.7 (and real Keycloak 26.8.2 where it says so). Test names are in `services/control/cmd/control/*_integration_test.go`.

## Surface

| Function | SECURITY DEFINER | Runtime (`bb_app`) EXECUTE | Purpose |
|---|---|---|---|
| `pool.redeem_invitation(bytea, uuid, text, bool, bool, bool, text)` | yes | yes | invitation redemption without a tenant scope |
| `pool.subject_tenant_ids(uuid)` | yes | yes | subject to candidate tenant ids (ids only) |
| `pool.authz_ready()` | yes | yes | wraps `bb.authz_ready()` for the fail-closed check |
| `pool.index_invitation_token()` | yes | no (trigger) | maintains `pool.invitation_tokens` |
| `pool.index_subject_tenant()` | yes | no (trigger) | maintains `pool.subject_tenants` |
| `pool.guard_*`, `pool.require_asset`, `pool.freeze_membership_subject` | no | no (trigger) | immutability and reference checks |
| `pool.audit_event`, `pool.audit_deny` | no | no | build `audit.event` payloads |

`TestPoolCatalog` pins this table. It checks that every function uses `search_path = pg_catalog, …, pg_temp`, the SECURITY DEFINER set equals the allowlist, runtime EXECUTE equals `db.PoolFunctions` exactly, no PUBLIC EXECUTE, and the schema owner owns everything. It also checks the fixed table set, ENABLE+FORCE RLS with exactly one permissive and one restrictive tenant policy, an enabled `bb.deny_truncate` guard on every table (and an owner `TRUNCATE … CASCADE` is refused with 42501), unreadable global index tables, the fixed set of four pool triggers on `bb` tables, and no CREATE or PUBLIC USAGE on the schema. It then applies 18 regressions inside rolled-back savepoints, and each is reported. **Finding fixed by this test:** the 0100 trigger functions still had the default PUBLIC EXECUTE. 0101 revokes it.

## `pool.redeem_invitation`

### Invariants
1. **I1 Fail closed.** Without a reconciled authorization state (`bb.authz_ready()`), it raises BB503 before any lookup.
2. **I2 Token knowledge is required.** The tenant comes only from `pool.invitation_tokens`, keyed by SHA-256 of a 256-bit token. The runtime cannot read that table.
3. **I3 Identity binding.** The invitee's address must equal the IdP-verified `email` of the subject, with `email_verified` true.
4. **I4 Single use and expiry.** It redeems only when `redeemed_at IS NULL` and `expires_at > now()`, under `FOR UPDATE`. `pool.guard_invitation` also freezes identity, binding and expiry for every role, and refuses a second redemption.
5. **I5 Permanent removal.** A subject whose membership in that tenant is not `active` cannot redeem. Removal is irreversible under DATA-04.
6. **I6 Step-up.** It redeems only if `p_strong_auth`. The API sets that from the access token (amr/acr plus a fresh `auth_time`, `auth.StepUp`).
7. **I7 No oracle.** Every refusal returns zero rows, and the API answers NOT_FOUND. A caller without step-up always gets the RFC 9470 challenge, whatever the token.
8. **I8 Audit without secrets.** A refusal of a known token writes one `audit.event` (decision deny, reason code) into the inviting tenant. It never writes the token, its hash or an email.
9. **I9 Scope hygiene.** The self-signed scope is bound to this backend and transaction. On error the sub-block reverts it. On normal exit the caller's previous scope is restored, so the caller never ends up holding the invitation's tenant scope.
10. **I10 Atomic effects.** The invitation is redeemed, the membership is created if absent, the room grant and the NDA acceptance are recorded, and the audit events are written, all in one transaction.

### Attacks tried and results
| Attack | Test | Result |
|---|---|---|
| Forwarded link redeemed by a second real Keycloak user (verified email, has OTP) | `TestDataPoolE2E` "forwarded link" | 404, not consumed, `IDENTITY_MISMATCH` deny event |
| Rightful invitee without MFA (real Keycloak, password only) | "step-up MFA is required…" | 401 + `WWW-Authenticate: Bearer error="insufficient_user_authentication" … max_age=900`; no membership; invitation not consumed; `STEP_UP_REQUIRED` event |
| Forged/weak claims (local issuer): amr `[pwd]`, no amr, acr=`otp`, stale/missing/future `auth_time` | same | 401 each |
| Unverified email of the invitee | "forwarded link" (local) | 404 |
| Altered token / malformed token | "forwarded link" | 404 / 400 |
| Replay after redemption | "NDA acknowledgment, single use" | 404, `INVITATION_USED` |
| 6 parallel redemptions of one token | "single use under concurrency" | exactly 1 success, 5 × 404 |
| Expired invitation | "token stored only as SHA-256; expired…" | 404, `INVITATION_EXPIRED` |
| Removed guest re-invited | "membership removal is permanent" | 404, `MEMBERSHIP_INACTIVE` |
| Unreconciled, stale or foreign-fingerprint authorization state | "fail closed…" | 503 DEPENDENCY_UNAVAILABLE |
| Direct SQL call as `bb_app` without scope: is the tenant scope left behind? | `TestPoolRedeemFunctionAdversarial` | `bb.current_tenant()` NULL afterwards; 0 rows visible |
| Direct SQL call from a globex-scoped transaction with an acme token | same | scope still globex; no acme rows visible |
| Direct SQL refusal (no step-up) is audited in the right tenant only | same | `STEP_UP_REQUIRED` in acme; nothing in globex |
| Token or email material in any outbox payload | "audit: denials …" | none (regex over every payload of both tenants) |
| 11 redemptions/subject within the window | "rate limits" | 10 × 404, then 429 + Retry-After |

Mutations killed (each run against real PostgreSQL; list in `docs/work/evidence/POOL-SEC-01.md`): the identity and single-use checks (M6), expiry (M7), membership status (M13), step-up in SQL (M12), the deny audit insert (M5) and scope restoration (M15).

### Residual risks (open, need a human decision)
- **R1 The database trusts the API's identity assertion.** `p_subject`, `p_email`, `p_email_verified` and `p_strong_auth` are parameters. An attacker with SQL execution as `bb_app` *and* a valid token can redeem it for any subject, without MFA. The 256-bit token is still required. A real fix needs the database to verify a signed identity assertion, which only helps if the signing key is not held by the API process. That is a design decision for SEC/IAM.
- **R2 Self-signed scope.** The function signs a scope with `bb.scope_key`, which the API process also holds (`db.Scoper`). This is no privilege increase over the API itself, but it is a second signer of scopes and must be part of the human review (OPEN-003).
- **R3 Deny-event volume.** Each refused redemption of a known token writes one event into the inviting tenant. The per-subject and per-address rate limits bound this per process only.
- **R4 Actor id semantics.** Without a membership in the tenant, `actor.id` of a deny event is the `bb.subjects` id, not a membership id. The shared contract does not say which one to use (ARCH).

## `pool.subject_tenant_ids`
- Invariants: it returns tenant ids only (≤ 64), never status, role or slug. Every use is followed by an in-tenant read under RLS (`auth.Load`), and the API selects only among them (`X-BB-Tenant` cannot add a tenant).
- Attacks: a header naming another tenant returns 404, and a removed membership returns 403 (`TestDataPoolE2E` "multi-tenant guest", "membership removal").
- Residual: with SQL injection as `bb_app`, it reveals the tenant ids of any subject id (ids only). Open item 5 of the workstream.

## `pool.authz_ready`
- Invariant: it returns exactly `coalesce(bb.authz_ready(), false)`. `bb_app` still has no EXECUTE on `bb.authz_ready`.
- Attack: aged `reconciled_at`, NULL `reconciled_at` and a wrong fingerprint all deny. A restored database (new fingerprint) denies until reconciliation (`TestPoolRestoreReplaysGuestRevocation`).

## Trigger functions (SECURITY DEFINER)
- `index_invitation_token` / `index_subject_tenant` write only the row derived from NEW, into tables that have no runtime privileges. They take no caller input beyond the inserted row. `bb_app` cannot execute them directly (EXECUTE is revoked, and a direct trigger-function call fails anyway).

## Tracked changes (not functions of this schema, but the pool's privileged paths)
Grant revocation, guest revocation, membership removal, asset tombstone/restore and the retention floor go only through `db.Lifecycle.Op`: `bb.apply_entry` check, then a ledger append, then `apply_entry` live with the receipt. Tests show the ledger entries (`ledgerKinds`). They also show that `bb_app` gets 42501 on a direct `UPDATE` of `bb.grants.revoked_at`, `bb.assets.lifecycle` and `bb.memberships.status`, and that the owner cannot reinstate a removed membership either. After a restore to a pre-revocation backup, the API fails closed. Reconciliation then re-applies the revocation (`TestPoolRestoreReplaysGuestRevocation`, `Applied: 1`).
