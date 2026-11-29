# Security Supervisor core: capabilities, approvals, revocation, kill switch, audit (POLICY / AUDIT)

- Date: 2026-11-29 · Author: Claude (workstream E) · Review: none yet (AI-authored, not HUMAN_REVIEWED)
- Status: **ADVERSARIAL_TESTED** locally against PostgreSQL 18.7. Not SECURITY_APPROVED. ADR: `docs/adr/0009-security-supervisor.md`.
- Code:
  - `services/control/internal/supervisor` (package)
  - `services/control/internal/db/migrations/0200_supervisor.sql` (schema `sup`)
  - `services/control/cmd/bbauditverify` (audit verifier)

## 1. Components

```
approver device (human, OIDC subject, approver key)
        │ signs Approval(request_id, tenant, requester, subject, op_digest, exp)
        ▼
Supervisor (issuer) ── per-tenant Ed25519 issuer keys only ──► capability token (approval embedded)
        │ role: supervisor (request/register/revoke/kill)                       │ handed to the enforcement point,
        ▼                                                                       ▼ never to the agent where avoidable
PostgreSQL schema sup ◄── role: enforcer (consume, log_deny) ── Enforcement point: Verifier.Verify
        ▲ role: admin (approver registry, unkill)                (sandbox broker, secrets broker, key release)
        ▲ role: auditor (SELECT audit) ── bbauditverify
```

## 2. Exact guarantees (each has a test that fails when the check is removed; see the evidence file)

`Verifier.Verify` returns nil only if **all** of the following hold.

**Offline checks:**
1. The token was signed by the issuer key of the verifier's tenant, over the exact bytes received. Strict decoding refuses unknown fields and trailing bytes.
2. The token's tenant, subject, operation and policy version equal the verifier's tenant, the caller identity the enforcement point established, the operation about to run, and the current policy version.
3. `not_before ≤ now < expires_at` on the enforcement point's clock.
4. The resource is in scope:
   - An entry matches exactly, or it ends in `/` and is a prefix of the resource.
   - Resources containing `.` or `..` segments, NUL or invalid UTF-8 are refused.
5. The operation digest recomputed from the **actual** params equals the signed one. Any change to a parameter, the scope, a constraint, the subject, the operation, the tenant or the policy version therefore fails.
6. For a sensitive operation:
   - The embedded approval verifies under an **unrevoked approver key registered in this tenant**.
   - It names the registered subject and has the same digest.
   - The approver differs from both the requester and the subject.
   - The approval is not expired.
   - The capability has `max_uses = 1`, exact-id scope, and does not outlive the approval.

**Online checks:** one PostgreSQL transaction, `sup.consume`.

7. The capability is registered, and the SHA-256 of the presented token equals the registered one. A re-signed token with more uses or a longer life fails.
8. Tenant, subject, operation and digest match the registered row.
9. There is no kill switch on the tenant or the agent.
10. The capability is not revoked. Nothing was revoked by revoke-all for the agent or the tenant after it was issued, judged by the **database** issuance time.
11. `now()` on the **database** clock is before `expires_at`. `not_before` is checked with a 30 s skew allowance.
12. `uses < max_uses`. Then `uses+1` is committed in the same transaction, under a row lock, with a `CHECK (uses <= max_uses)` as a second layer. Concurrent uses never exceed `max_uses`. Tested two ways: 40 concurrent attempts against `max_uses = 3` (exactly 3 succeed), and a deterministic race where 10 consumers are parked inside `sup.consume` (exactly 1 succeeds).
13. The decision (`consume` or `deny` with a reason) is appended to the audit chain in the same transaction.

**Fail closed:** if the database is unreachable, Verify denies. There is no offline acceptance mode.

### Approval protocol
1. `Supervisor.RequestApproval(spec)` stores the request: id, requester, subject, digest, and an expiry of at most 1 h (default 5 min).
2. The request is sent to the approver device. The E2EE `Control` channel is out of scope here. **The device should recompute the digest from what it displays.**
3. The device signs an `Approval`.
4. `Supervisor.Issue(spec, approval)` re-verifies the approval. The database `sup.register_capability` checks independently:
   - a matching, open, unexpired request in the same tenant, used at most once;
   - a registered approver whose key id belongs to that subject;
   - an approver who is neither the requester nor the subject;
   - `max_uses = 1`;
   - no kill switch.
   It then records `approve` and `issue` in the audit log.
5. Each enforcement point verifies the approval again (§2 item 6).

## 3. Revocation and kill switch

| Action | Function (roles) | Effect | Reversible? |
|---|---|---|---|
| Revoke one capability | `sup.revoke_capability` (supervisor, admin) | that id is denied from the next consume | no |
| Revoke all of an agent | `sup.revoke_all(t, subject)` | every capability of the subject issued up to now is denied; new issuance is allowed | no (old capabilities stay dead) |
| Revoke all of a tenant | `sup.revoke_all(t, NULL)` | the same, tenant-wide | no |
| Kill agent / tenant | `sup.kill` (supervisor, admin) | revoke-all **plus** refusal of every new issuance and every consume | lifting: `sup.unkill`, **admin only**; it does not revive capabilities issued before the kill |

**Bound on the kill switch:**
- Kill and revoke-all take an exclusive per-tenant or per-(tenant, subject) advisory lock. Consume takes it shared. The lock queue is fair.
- Once `Kill` returns (its transaction has committed), **every** consume that starts afterwards is denied.
- A consume already in progress either commits before the kill (and is ordered before it in the audit chain) or waits and is then denied.
- So the bound for "all enforcement points deny" is: **the kill's commit, plus each enforcement point's next Verify call.** The enforcement points hold no cache.
- Measured under 8 concurrent consumers on a loaded laptop: Kill returned in **64 to 222 ms** across runs. Zero uses succeeded after it returned. The last `consume` audit seq was below the `kill` seq.
- What this does **not** bound:
  - an action that already passed Verify and is still running (a long deploy or transfer). Interrupting it is the enforcement point's or process supervisor's job (agent-runtime.md §6);
  - effects outside the system (data sent, payments, messages), which cannot be undone;
  - an enforcement point that skips Verify. Isolation must make the broker the only path (agent-isolation.md).

## 4. Trust assumptions
- PostgreSQL and its owner/superuser are trusted for **enforcement**: they hold the use counters, revocations and kills.
  - A database superuser can reset counters, lift kills or rewrite the audit log.
  - The rewrite is **detected** by `bbauditverify` against an exported anchor; it is not prevented.
  - Restoring an old database snapshot revives revoked capabilities that have not yet expired. Mitigations: short expiry (24 h ceiling in the DB; set per spec, default ≤ 5 min for approvals), and the DATA-04 external revocation anchor. **This is not rollback-proof.**
- Enforcement points are trusted to call Verify with the **real** caller subject, operation, resource and params, and to execute only that.
- The approver device and its key are trusted. A stolen approver key can approve anything within its tenant.
- The admin path (approver registry) is trusted. Whoever can register an approver key can create approvers.
- Clocks:
  - Expiry is checked on **both** the enforcement point's and the database's clock, so a skewed clock cannot extend life past the earlier of the two.
  - `not_before` has a 30 s allowance on the database side only.

## 5. What a compromised supervisor can and cannot do
It holds the issuer keys and the `supervisor` database role.

**It can:**
- issue **non-sensitive** capabilities (e.g. `fs.read` on any scope, `secret.use` brokered) to any subject of any tenant whose issuer key it holds;
- revoke or kill (denial of service);
- refuse to issue;
- append misleading `approval.request`, `issue` and `deny` events;
- read the approver **public** keys.

**It cannot:**
- produce a sensitive capability an enforcement point accepts without a genuine approver signature for exactly that digest. This is tested by hand-signing capabilities with the issuer key: no approval, a reused approval with wider params, `max_uses` > 1, and a lifetime beyond the approval are all refused;
- register an approver key, approve as the requester or the subject, or turn one approval into two capabilities. The database refuses these (BB403);
- reset a use count, un-revoke, or lift a kill (no privilege, 42501);
- write or alter the audit table directly, or call the internal append;
- read documents, object keys, the scope key or the ledger key. It has no privilege in schema `bb` (tested). It holds no data key and no secret, and its role is NOSUPERUSER NOBYPASSRLS (`Grant` refuses others);
- make a token for tenant A verify at tenant B (separate issuer keys).

**Limit:** "non-sensitive" is the closed list in `capability.go`. Which operations are sensitive is a policy decision that needs human review (§7).

## 6. Integration API for enforcement points

```go
import "github.com/EyalWorkNow/blackbox/services/control/internal/supervisor"

en := supervisor.PGEnforcer{Pool: enforcerPool}        // pool logs in as a role granted supervisor.RoleEnforcer
v := &supervisor.Verifier{
    Tenant:        tenantID,                           // the one tenant this enforcement point serves
    IssuerKey:     tenantIssuerPub,                    // ed25519.PublicKey, distributed out of band
    Approvers:     en,                                 // approver registry (sup.approver_keys)
    Online:        en,                                 // sup.consume / sup.log_deny
    PolicyVersion: currentPolicyVersion,
}
capab, err := v.Verify(ctx, token, supervisor.Request{
    Subject:   callerFromSocket,                       // established by the broker, never asserted by the agent
    Operation: "secret.use",
    Resource:  "secret:db/prod",
    Params:    map[string]string{"route": "pg-primary"},
})
if err != nil { /* errors.Is(err, supervisor.ErrDenied) — refuse; already audited */ }
// capab.Constraints are the signed constraints to apply. One successful Verify = one use, consumed.
```
- Database roles: `supervisor.Grant(ctx, ownerConn, supervisor.RoleEnforcer, "<login role>")` after `db.Migrate`. The same exists for `RoleSupervisor`, `RoleAdmin` and `RoleAuditor`.
- Audit check: `BLACKBOX_AUDIT_DSN=… bbauditverify [-anchor seq:hash]` prints `OK n entries, head seq:hash`. Keep the head outside the database.

## 7. Open items and decisions for a human
1. **Crypto approval (§18):**
   - Ed25519 for issuer and approver keys.
   - Production approver keys are hardware P-256 (Secure Enclave / StrongBox, per E2EE design §3); the verifier needs an ECDSA-P256 path.
   - Domain-separated JSON payload versus JCS or deterministic CBOR.
2. **The sensitive-operation list and the default TTLs.**
3. **Is a human approving their own agent's request allowed?**
   - Today the approver must differ from the requester and the agent subject.
   - The requester defaults to the agent. A human launcher who also approves is allowed unless the runtime sets them as `Requester`.
4. **Audit:**
   - The chain is global, not per tenant.
   - It has no external anchor yet. Wire it to the DATA-04 ledger or WORM storage.
   - It is single-writer: about 100 to 120 events per second locally.
5. **Offline desktop mode:** the bounded-staleness rule (DATA-04 / E2EE §6) is not implemented. Verify always needs the database.
6. **Not implemented:**
   - Binding to user, device, session or task as separate fields (only `subject`, the policy version and constraints exist; the rest can go into constraints today).
   - A network service for the supervisor (only a Go API).
   - Issuer-key rotation and storage (the keys sit in process memory).
   - Approval UX over E2EE.
