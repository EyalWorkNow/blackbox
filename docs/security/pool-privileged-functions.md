# Schema `pool`: privileged functions, review note

- Date: 2026-11-29. Author: Claude (workstream D, POOL track). Migrations `0100_datapool.sql`, `0101_pool_lifecycle.sql`, `0102_pool_principal_ratelimit.sql` (the live definitions of `redeem_invitation` and `subject_tenant_ids`).
- Status: **AI_REVIEWED** (the author, not independent). **Not HUMAN_REVIEWED.** Master directive §9 requires a human review of `pool.redeem_invitation` and every privileged function. This note is the input for that review, not a substitute.
- Every result below comes from a test that ran against real PostgreSQL 18.7 (and real Keycloak 26.8.2 where it says so). Test names are in `services/control/cmd/control/*_integration_test.go`.

## Surface

| Function | SECURITY DEFINER | Runtime (`bb_app`) EXECUTE | Purpose |
|---|---|---|---|
| `pool.redeem_invitation(bytea, boolean, text)` | yes | yes | invitation redemption without a tenant scope; identity only from `pool.principal()` |
| `pool.subject_tenant_ids()` | yes | yes | asserted subject to candidate tenant ids (ids only) |
| `pool.authz_ready()` | yes | yes | wraps `bb.authz_ready()` for the fail-closed check |
| `pool.rate_take(bytea, int, int, bool)` | yes | yes | shared token bucket (rate limiting, not authorization) |
| `pool.principal()` | yes | no | verifies the signed, transaction-bound `bb.principal` assertion |
| `pool.index_invitation_token()` | yes | no (trigger) | maintains `pool.invitation_tokens` |
| `pool.index_subject_tenant()` | yes | no (trigger) | maintains `pool.subject_tenants` |
| `pool.guard_*`, `pool.require_asset`, `pool.freeze_membership_subject` | no | no (trigger) | immutability and reference checks |
| `pool.audit_event`, `pool.audit_deny` | no | no | build `audit.event` payloads |

`TestPoolCatalog` pins this table. It checks that every function uses `search_path = pg_catalog, …, pg_temp`, the SECURITY DEFINER set equals the allowlist, runtime EXECUTE equals `db.PoolFunctions` exactly, no PUBLIC EXECUTE, and the schema owner owns everything. It also checks the fixed table set, ENABLE+FORCE RLS with exactly one permissive and one restrictive tenant policy, an enabled `bb.deny_truncate` guard on every table (and an owner `TRUNCATE … CASCADE` is refused with 42501), unreadable global index tables, the fixed set of four pool triggers on `bb` tables, and no CREATE or PUBLIC USAGE on the schema. It then applies 18 regressions inside rolled-back savepoints, and each is reported. **Finding fixed by this test:** the 0100 trigger functions still had the default PUBLIC EXECUTE. 0101 revokes it.

## `pool.redeem_invitation`

### Invariants
1. **I1 Fail closed.** Without a reconciled authorization state (`bb.authz_ready()`), it raises BB503 before any lookup.
2. **I2 Token knowledge is required.** The tenant comes only from `pool.invitation_tokens`, keyed by SHA-256 of a 256-bit token. The runtime cannot read that table.
3. **I3 Identity binding.** The subject, its email, `email_verified` and the step-up result come only from `bb.principal`: `p1.<subject>.<hex email>.<v>.<s>.<expiry>.<pid>.<xact>.<HMAC-SHA256(scope key, "bb-principal-v1|"…)>`, valid only in the transaction and backend it was signed for and before its expiry (`pool.principal()`). No assertion, a forged/tampered/expired/replayed one: zero rows. The invitee's address must equal the asserted verified email.
4. **I4 Single use, expiry, revocation, room state.** It redeems only when `redeemed_at IS NULL`, `expires_at > now()`, the invitation is not in `pool.invitation_revocations` and the room is not `closed`, under `FOR UPDATE` (revocation takes the same row lock). `pool.guard_invitation` also freezes identity, binding and expiry for every role, and refuses a second redemption.
5. **I5 Permanent removal.** A subject whose membership in that tenant is not `active` cannot redeem. Removal is irreversible under DATA-04.
6. **I6 Step-up.** It redeems only if the assertion's step-up bit is set. The API sets that from the access token (amr/acr plus a fresh `auth_time`, `auth.StepUp`) before signing.
6a. **I6a No escalation.** A new membership is always `guest`; an existing one keeps its role; the grant is always `{metadata, view}` on that room only.
7. **I7 No oracle.** Every refusal returns zero rows, and the API answers NOT_FOUND. A caller without step-up always gets the RFC 9470 challenge, whatever the token.
8. **I8 Audit without secrets.** A refusal of a known token writes one `audit.event` (decision deny, reason code) into the inviting tenant. It never writes the token, its hash or an email.
9. **I9 Scope hygiene.** The self-signed scope is bound to this backend and transaction. On error the sub-block reverts it. On normal exit the caller's previous scope is restored, so the caller never ends up holding the invitation's tenant scope.
10. **I10 Atomic effects.** The invitation is redeemed, the membership is created if absent, the NDA acceptance and the audit events are written by the function; the API then creates the room grant `{metadata, view}` in the SAME transaction through `Lifecycle.CreateGrantTx` (DATA-05 ledger entry), after scoping it to the tenant the function returned (`Scoper.BindTenant`). If anything fails the redemption rolls back and a created grant is abandoned in the ledger.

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
- **R1 (fixed for SQL-only attackers, 0102).** The identity is no longer a parameter. SQL execution as `bb_app` without the scope key cannot redeem for another subject, skip step-up, or enumerate a subject's tenants (`TestPoolRedeemR1Adversarial`). **R1' (open):** the API process holds the scope key, so a compromise of the process itself can still sign any assertion. Closing that needs verification of the IdP token by something that does not share the API's key (SEC/IAM decision).
- **R5 Invitation revocation is not ledgered.** A restore to before the revocation resurrects the invitation until it expires.
- **R6 `pool.rate_take` takes any key.** A SQL caller as `bb_app` can drain another key's bucket (denial of service only).
- **R2 Self-signed scope.** The function signs a scope with `bb.scope_key`, which the API process also holds (`db.Scoper`). This is no privilege increase over the API itself, but it is a second signer of scopes and must be part of the human review (OPEN-003).
- **R3 Deny-event volume.** Each refused redemption of a known token writes one event into the inviting tenant. The per-subject and per-address limits bound this globally (shared buckets in PostgreSQL, `pool.rate_take`); with the limiter down, redemption fails closed (503).
- **0103:** every lookup in `pool.redeem_invitation` names the invitation's tenant explicitly (independent of RLS); the invited address is compared exactly with the asserted one, both in the Go canonical form (trimmed, ASCII A-Z lowered; no locale-dependent `lower()`). `control migrate` refuses a SUPERUSER or BYPASSRLS schema owner, because FORCE RLS on the owner is what confines the definer functions. `bb_app` keeps only `UPDATE (redeemed_at)` on `bb.invitations` (a row lock for revocation; no effective write).
- **R4 Actor id semantics.** Without a membership in the tenant, `actor.id` of a deny event is the `bb.subjects` id, not a membership id. The shared contract does not say which one to use (ARCH).

## `pool.subject_tenant_ids`
- Invariants: it returns tenant ids only (≤ 64), never status, role or slug. Every use is followed by an in-tenant read under RLS (`auth.Load`), and the API selects only among them (`X-BB-Tenant` cannot add a tenant).
- Attacks: a header naming another tenant returns 404, and a removed membership returns 403 (`TestDataPoolE2E` "multi-tenant guest", "membership removal").
- Since 0102 it takes no argument: the subject comes from the signed principal assertion. Without the scope key, SQL as `bb_app` enumerates nothing (`TestPoolRedeemR1Adversarial`).

## `pool.authz_ready`
- Invariant: it returns exactly `coalesce(bb.authz_ready(), false)`. `bb_app` still has no EXECUTE on `bb.authz_ready`.
- Attack: aged `reconciled_at`, NULL `reconciled_at` and a wrong fingerprint all deny. A restored database (new fingerprint) denies until reconciliation (`TestPoolRestoreReplaysGuestRevocation`).

## Trigger functions (SECURITY DEFINER)
- `index_invitation_token` / `index_subject_tenant` write only the row derived from NEW, into tables that have no runtime privileges. They take no caller input beyond the inserted row. `bb_app` cannot execute them directly (EXECUTE is revoked, and a direct trigger-function call fails anyway).

## Tracked changes (not functions of this schema, but the pool's privileged paths)
Grant revocation, guest revocation, membership removal, asset tombstone/restore and the retention floor go only through `db.Lifecycle.CheckTx` + `OpTx` inside the request transaction: `bb.apply_entry` check, then a ledger append, then `apply_entry` live with the receipt. Tests show the ledger entries (`ledgerKinds`). They also show that `bb_app` gets 42501 on a direct `UPDATE` of `bb.grants.revoked_at`, `bb.assets.lifecycle` and `bb.memberships.status`, and that the owner cannot reinstate a removed membership either. After a restore to a pre-revocation backup, the API fails closed. Reconciliation then re-applies the revocation (`TestPoolRestoreReplaysGuestRevocation`, `Applied: 1`).
