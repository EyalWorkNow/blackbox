# Security Supervisor core: capabilities, approvals, revocation, kill switch, audit (POLICY / AUDIT)

- Date: 2026-11-29, revised 2026-11-30 after independent AI review round 1 (findings 1-10, all fixed; see the evidence file) · Author: Claude (workstream E) · Not HUMAN_REVIEWED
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
PostgreSQL schema sup ◄── role: enforcer, bound to ONE tenant ── Enforcement point: Verifier.Verify
        ▲ role: admin (approver registry, enforcer bindings, unkill)   (sandbox broker, secrets broker, key release)
        ▲ role: auditor (SELECT audit + approver public keys) ── bbauditverify
```

## 2. Exact guarantees (each has a test that fails when the check is removed; see the evidence file)

`Verifier.Verify` returns nil only if **all** of the following hold.

**Offline checks:**
1. The token was signed by the issuer key of the verifier's tenant, over the exact bytes received. Strict decoding refuses unknown fields and trailing bytes, and the payload must be the **canonical** encoding (re-encoding reproduces the bytes). This refuses case-variant duplicate keys, which `encoding/json` matches case-insensitively but the database reads exactly.
2. The token's tenant, subject, operation and policy version equal the verifier's tenant, the caller identity the enforcement point established, the operation about to run, and the current policy version.
3. `not_before ≤ now < expires_at` on the enforcement point's clock.
4. The resource is in scope:
   - An entry matches exactly, or it ends in `/` and is a prefix of the resource.
   - Resources containing `.` or `..` segments, invalid UTF-8, or control/format characters (Unicode Cc and Cf: NUL, bidi overrides and isolates, zero-width characters, BOM) are refused. The same applies to every subject, param and constraint, so an approver's view cannot contain invisible or reordering characters. Homoglyphs, unusual spaces (U+00A0, U+3000), combining marks and U+2028/U+2029 are still allowed; approver UIs must show the exact code points for security-relevant fields. There is no normalisation (NFC); the digest is over the exact bytes.
5. The operation digest recomputed from the **actual** params equals the signed one. Any change to a parameter, the scope, a constraint, the subject, the operation, the tenant or the policy version therefore fails.
6. For a sensitive operation:
   - The embedded approval verifies under an **unrevoked approver key registered in this tenant**.
   - It names the registered subject and has the same digest.
   - The approver differs from the requester, the subject and the verifier's configured `SupervisorID`.
   - The approval is not expired.
   - The capability has `max_uses = 1`, exact-id scope, and does not outlive the approval.

**Online checks:** one PostgreSQL transaction, `sup.consume`.

7. The capability is registered, and the SHA-256 of the presented token equals the registered one. The row was **derived from that token in SQL** at registration (`sup.register_capability(token)`): operation, digest, `max_uses`, `not_before`, `expires_at`, `approval_ref` and approver all come from the signed bytes, never from separate arguments. So the row cannot say anything the token does not. A re-signed token with more uses or a longer life has a different hash and fails.
8. Tenant, subject, operation and approval reference match the registered row. The calling enforcer role must be **bound to that tenant** (`sup.enforcer_bindings`, admin path).
9. There is no kill switch on the tenant or the agent.
10. The capability is not revoked, and no revoke-all or kill for the agent or tenant took its lock after the capability's registration took its own lock. Both times are `clock_timestamp()` read **after** the scope lock, so they follow the lock order, not transaction start times.
11. The **database** clock (`clock_timestamp()` after the locks) is before `expires_at`. `not_before` is checked with a 30 s skew allowance.
12. `uses < max_uses`. Then `uses+1` is committed in the same transaction, under a row lock, with a `CHECK (uses <= max_uses)` as a second layer. Concurrent uses never exceed `max_uses`. Tested two ways: 40 concurrent attempts against `max_uses = 3` (exactly 3 succeed), and a deterministic race where 10 consumers are parked inside `sup.consume` (exactly 1 succeeds).
13. The decision (`consume` or `deny` with a reason) is appended to **the tenant's** audit chain in the same transaction. Offline denials are audited only for tokens whose issuer signature verified. Unauthenticated garbage is never written, so it cannot be used to flood the audit lock.

**Fail closed:** if the database is unreachable, Verify denies. There is no offline acceptance mode.

### Approval protocol
1. `Supervisor.RequestApproval(spec)` stores the request: id, requester, subject, digest, and an expiry of at most 1 h (default 5 min).
2. The request is sent to the approver device. The E2EE `Control` channel is out of scope here. **The device should recompute the digest from what it displays.**
3. The device signs an `Approval`.
4. `Supervisor.Issue(spec, approval)` re-verifies the approval. The database `sup.register_capability(token)` checks independently, from the token and its embedded approval:
   - the operation is in the database's own copy of the closed list (`sup.operation_sensitive`, tested equal to the Go list);
   - a sensitive operation carries an `approval_ref` and an approval, and has `max_uses = 1`. A table CHECK enforces the same rule as a second layer;
   - the request is open, unexpired, in the same tenant, for the same subject and digest, and **unused**. It is marked used, and `request_id` is UNIQUE. So **one approval request backs at most one capability**: re-signing the same approval under a new id or nonce is refused;
   - the approval's claims (request id, tenant, subject, digest, requester) match;
   - the approver is registered with that key id, unrevoked, and is neither the requester nor the subject;
   - the capability does not outlive the approval;
   - no kill switch;
   - a non-sensitive operation carries no approval.
   It then records `approve` (including the approval token) and `issue` (including the token hash) in the audit log.
   - **Limit:** PostgreSQL cannot verify Ed25519, so the database checks the approval's *claims*, not its *signature*.
   - A compromised supervisor can therefore register a capability with a forged approval and cause an `approve` event to be written.
   - Every enforcement point refuses that capability (signature check, §2 item 6).
   - `bbauditverify` reports the event: it verifies every `approve` event's approval signature against the registered key (`approval signature invalid at <tenant> seq N`).
5. Each enforcement point verifies the approval again (§2 item 6).

## 3. Revocation and kill switch

| Action | Function (roles) | Effect | Reversible? |
|---|---|---|---|
| Revoke one capability | `sup.revoke_capability` (supervisor, admin) | that id is denied from the next consume | no |
| Revoke all of an agent | `sup.revoke_all(t, subject)` | every capability of the subject whose registration took the scope lock before this call did is denied; a registration that waits for or follows the revoke is allowed (new issuance is allowed) | no (old capabilities stay dead) |
| Revoke all of a tenant | `sup.revoke_all(t, NULL)` | the same, tenant-wide | no |
| Kill agent / tenant | `sup.kill` (supervisor, admin) | revoke-all **plus** refusal of every new issuance and every consume | lifting: `sup.unkill`, **admin only**; it does not revive capabilities issued before the kill |

**Bound on the kill switch:**
- Kill and revoke-all take an exclusive per-tenant or per-(tenant, subject) advisory lock. Consume takes it shared. The lock queue is fair.
- Once `Kill` returns (its transaction has committed), **every** consume that starts afterwards is denied.
- A consume already in progress either commits before the kill (and is ordered before it in the audit chain) or waits and is then denied.
- So the bound for "all enforcement points deny" is: **the kill's commit, plus each enforcement point's next Verify call.** The enforcement points hold no cache.
- Measured under 8 concurrent consumers on a laptop: Kill returned in **5 to 242 ms** across runs. Zero uses succeeded after it returned. The last `consume` audit seq was below the `kill` seq.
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
- The admin path (approver registry, enforcer bindings) is trusted. Whoever can register an approver key can create approvers.
- **Tenant scope of the roles:**
  - Enforcer roles act only for tenants they are bound to: consume, log_deny and approver-key lookup all check the binding.
  - The **supervisor** and **auditor** roles are global across tenants by design: one supervisor serves all tenants, and the auditor reads every chain and every approver public key.
  - A compromised supervisor can therefore act in every tenant whose issuer key it holds, within §5.
- Clocks:
  - Expiry is checked on **both** the enforcement point's and the database's clock, so a skewed clock cannot extend life past the earlier of the two.
  - `not_before` has a 30 s allowance on the database side only.

## 5. What a compromised supervisor can and cannot do
It holds the issuer keys and the `supervisor` database role.

**It can:**
- issue **non-sensitive** capabilities (e.g. `fs.read` on any scope, `secret.use` brokered) to any subject of any tenant whose issuer key it holds;
- revoke or kill (denial of service);
- refuse to issue;
- append misleading events of these kinds: `approval.request`, `issue`, `revoke.*`, `kill`, and `approve` with a **forged** approval;
  - a forged `approve` is detected by `bbauditverify`;
  - the capability it backs is refused by every enforcement point;
  - it consumes the request, which is denial of service;
- read the approver **public** keys of every tenant.

**It cannot:**
- produce a sensitive capability an enforcement point accepts without a genuine approver signature for exactly that digest. This is tested by hand-signing capabilities with the issuer key: no approval, a reused approval with wider params, `max_uses` > 1, and a lifetime beyond the approval are all refused;
- register an approver key, claim the requester or the subject as approver, register a sensitive capability without a matching open request, or back two capabilities with one approval request. The database refuses these (BB403), tested as `TestPGCompromisedSupervisorRole`, including three re-signings of one approval under new ids and nonces;
- register a row that differs from the token (the row is derived from the token);
- reset a use count, un-revoke, or lift a kill (no privilege, 42501);
- write or alter the audit table directly, or call the internal append. It also cannot write `consume`, `deny` (consume / log_deny are enforcer-only) or `approver.*` / `enforcer.bind` / `unkill` events (admin-only);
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
    SupervisorID:  "supervisor:main",                  // required for sensitive ops; never accepted as approver
    Approvers:     en,                                 // approver registry via sup.approver_key (binding-checked)
    Online:        en,                                 // sup.consume / sup.log_deny
    PolicyVersion: currentPolicyVersion,
}
capab, err := v.Verify(ctx, token, supervisor.Request{
    Subject:   callerFromSocket,                       // established by the broker, never asserted by the agent
    Operation: "secret.use",
    Resource:  "secret:db/prod",
    Params:    map[string]string{"route": "pg-primary"},
})
if err != nil { /* errors.Is(err, supervisor.ErrDenied) — refuse (audited unless the token was unauthenticated) */ }
// capab.Constraints are the signed constraints to apply. One successful Verify = one use, consumed.
```
- Database roles: `supervisor.Grant(ctx, ownerConn, supervisor.RoleEnforcer, "<login role>")` after `db.Migrate`, then `PGAdmin.BindEnforcer(ctx, "<login role>", tenantID)`. The same `Grant` exists for `RoleSupervisor`, `RoleAdmin` and `RoleAuditor`.
- Use one enforcer login role per tenant (or bind one role to several tenants explicitly).
- Audit check: `BLACKBOX_AUDIT_DSN=… bbauditverify [-tenant T -anchor seq:hash]` prints `OK tenant T: n entries, head seq:hash` per tenant. Keep the heads outside the database.
- An enforcement point should also rate-limit callers itself. A holder of one valid token can still make one audited `deny` per replay attempt in its own tenant's chain.

### 6.1 Secrets broker integration (VAULT F1, `services/control/internal/brokerauth`, revised after review round 1)
The secrets broker is wired to the Supervisor in product code, not through a test double:

```go
tenants := brokerauth.Tenants{"tenant-a": {ID: tenantUUID, IssuerKey: tenantIssuerPub}} // broker tenant name -> Supervisor tenant
// Broker process: enforcer role bound with kind "secrets-broker"; no JWT key.
authz := &brokerauth.Authorizer{Tenants: tenants, Online: supervisor.PGEnforcer{Pool: enforcerPool}, PolicyVersion: pv}
broker, _ := secretsbroker.New(secretsbroker.Config{Authz: authz, Identity: secretsbroker.SocketIdentity{Path: sock}, ...})
// Issuer process (cmd/bbidissuer, different OS user): identity role bound with kind "identity";
// sole holder of the agent JWT key (OpenBao auth/jwt-agent).
issuer := &brokerauth.Issuer{Tenants: tenants, Online: supervisor.PGIdentity{Pool: identityPool}, PolicyVersion: pv,
    AgentKey: agentKey, Iss: "blackbox-supervisor", Aud: "openbao", TTL: secretsbroker.MaxJWTTTL,
    Ops: &secretsbroker.JWTIssuer{Key: operatorKey /* different key */, ...} /* optional: lease-admin for Terminate */}
l, _ := brokerauth.Socket{Path: sock, BrokerUID: brokerUID, GID: sharedGID}.Listen() // dir/socket perms + peer uid
// broker side: secretsbroker.SocketIdentity{Path: sock, IssuerUID: issuerUID} checks the server's uid
http.Serve(l, brokerauth.Server(issuer))
```
- Capability: operation `secret.use`; subject = the broker agent id; scope = an exact `secretsbroker.Resource` or a prefix ending in `/` (e.g. `tenant-a/agent-1/db/reporting/`).
- Binding kinds (migration `0201_supervisor_identity.sql`): `sup.enforcer_bindings.kind` ∈ {`enforcer` (default; all existing bindings), `secrets-broker`, `identity`}, set by the admin path `PGAdmin.BindEnforcerKind` (`sup.bind_enforcer_kind`, RoleAdmin). `PGAdmin.BindEnforcer` is unchanged (kind `enforcer`).
- `sup.consume` is replaced with the same checks and audit, and additionally records each use in `sup.capability_uses` (capability, use number, exact resource, consuming role). Behaviour change: it now refuses a missing or > 512-character resource; its only caller, `Verifier.Verify`, already refuses those (`checkResource`), so existing enforcement points are unaffected.
- `RoleIdentity` (new): EXECUTE on `sup.mint_identity`, `sup.log_deny`, `sup.approver_key` only. `sup.mint_identity` requires its caller to be bound `identity` for the tenant, repeats every online check of `sup.consume`, and then requires an unminted use of that capability consumed by a role bound `secrets-broker` **with exactly the requested resource**; it marks that use minted, increments `identities` (CHECK `identities BETWEEN 0 AND uses`) and appends an `identity` audit event (or `deny` with `"at": "identity"`).
- Guarantee: at most one workload JWT per use consumed by the broker role, for that use's exact resource; none after a revocation or kill that committed before the mint; a use consumed by another enforcement point backs no JWT. A vault token minted before a revocation is not revoked by it (`vault.md` §3).
- Stable APIs for other workstreams (web admin console): `Supervisor`, `Verifier`, `PGSupervisor`, `PGEnforcer`, `PGAdmin` (existing methods unchanged), `Grant`. Added: `RoleIdentity`, `PGIdentity`, `PGAdmin.BindEnforcerKind`, `BindEnforcer`/`BindSecretsBroker`/`BindIdentity`.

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
   - One chain per tenant.
   - It has no external anchor yet. Wire it to the DATA-04 ledger or WORM storage.
   - Each tenant chain is single-writer: about 100 to 120 events per second per tenant locally.
   - A whole tenant chain can be deleted by a superuser. Only an anchor for that tenant detects it (`bbauditverify -tenant`).
5. **Offline desktop mode:** the bounded-staleness rule (DATA-04 / E2EE §6) is not implemented. Verify always needs the database.
6. **Not implemented:**
   - Binding to user, device, session or task as separate fields (only `subject`, the policy version and constraints exist; the rest can go into constraints today).
   - A network service for the supervisor (only a Go API).
   - Issuer-key rotation and storage (the keys sit in process memory).
   - Approval UX over E2EE.
