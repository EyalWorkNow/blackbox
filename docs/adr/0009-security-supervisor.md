# ADR-0009: Security Supervisor capabilities, approvals, revocation and kill switch

- Status: **proposed. Needs human SEC approval** (crypto choice and separation-of-powers design; directive §18)
- Date: 2026-11-29
- Deciders: SEC (approver), ARCH. Drafted by a Claude agent (workstream E, POLICY track).
- Tasks: POLICY (capabilities), AGENT (approval broker), AUDIT (log, kill switch)
- Design and guarantees: `docs/security/supervisor.md`. Evidence: `docs/work/evidence/SUPERVISOR.md`.

## Context
- Directive §4: the agent runtime is untrusted. It must not widen its permissions, change policy or approve its own requests.
- Directive §8: every sensitive approval must be bound to the exact action, its parameters and target, the policy version, an expiry, a nonce and a use count. Replay, post-approval parameter changes and reuse for another action must fail.
- Directive §11: kill switch, revocation and an audit log protected against modification.
- `docs/security/agent-runtime.md` (PR #13, DESIGNED) defines the approval-capability fields and the race rule "revocation wins unless execution had already started". It left the canonical encoding and the action vocabulary to POLICY.
- `docs/security/e2ee-protocol.md` (PR #12): approvals travel on the E2EE `Control` channel and are additionally signed by the device identity key. The channel is transport, not proof.
- `docs/security/secrets-architecture.md` (PR #11): brokered use first; enforcement points must not become confused deputies.
- The supervisor must not become an unrestricted universal authority.

## Decision (proposed)
1. **Capability = signed token.** Ed25519 (Go stdlib `crypto/ed25519`) over the exact JSON payload bytes, with a domain-separation prefix. It holds: id, tenant, subject, operation (closed enum), scope (exact ids or `/`-terminated prefixes), constraints, operation digest, policy version, not_before, expires_at, max_uses, approval_ref, the embedded approval, and a 128-bit nonce. Strict decoding: unknown fields and trailing data are refused.
2. **Operation digest.** SHA-256 over canonical JSON of tenant, subject, operation, sorted scope, exact params, constraints and policy version. Strings must be valid UTF-8 without NUL. Map keys are sorted by the encoder.
3. **Tenant-scoped issuer keys.** One issuer key per tenant. An enforcement point is configured with one tenant and that tenant's public key only.
4. **Sensitive operations need a human approval.** The approval is signed by an approver key registered to an OIDC subject in that tenant, over the request id, tenant, requester, subject and the operation digest. The approval is embedded in the capability. **Every enforcement point re-verifies it** against the approver registry, so the issuer key alone cannot authorise a sensitive operation. The approver must differ from both the requester and the subject. Sensitive capabilities are single-use, exact-scope only, and expire no later than their approval.
5. **Online consume in PostgreSQL** (schema `sup`, migration `0200_supervisor.sql`).
   - **Registration takes the signed token and derives the row from it in SQL**, so the row cannot differ from the token.
   - The database holds its own copy of the sensitive-operation list. One approval request backs at most one capability.
   - `sup.consume` runs every online check and the `uses+1` in one transaction: registered token hash, tenant (enforcer role bound to it), subject, operation, approval reference, kill switch, revocation (capability, agent, tenant), not_before and expiry **on the database clock** (`clock_timestamp()` after the locks), and use count.
   - There is no offline-only acceptance: an unreachable database means deny.
6. **Kill switch and revocation ordering.** Kill and revoke-all take an exclusive transaction advisory lock per tenant or per (tenant, subject). Consume and registration take it shared. Heavyweight locks queue fairly, so a kill is not starved by a stream of consumers, and no consume can commit after a kill commits.
7. **Separation of powers by database role.**
   - supervisor: request, register, revoke, kill. No approver-key writes, no unkill, no direct table writes, nothing in schema `bb`.
   - enforcer: consume and log denials only.
   - admin (human administration): approver registry, lift a kill.
   - auditor: SELECT on the audit table only.
   The database re-checks approvals at registration (matching open request, registered approver, approver differs from requester and subject, single use), as a second layer behind the Go checks.
8. **Audit.**
   - Append-only table, written only from inside the `sup` functions in the same transaction as the decision.
   - **One hash chain per tenant**: `sha256(prev || uuid(tenant) || int8send(seq) || payload)`.
   - It is verified by a separate tool (`cmd/bbauditverify`) that holds no key, against an exported per-tenant anchor (seq:hash).
   - The tool also verifies the approver signature inside every `approve` event, because the database cannot.

## Alternatives considered
- **JWS/JWT library.** Rejected for now: no extra dependency is needed for one fixed algorithm. Algorithm agility is a known JWT foot-gun. The token is equally simple to port later.
- **Biscuit / macaroons (attenuable tokens).** Attenuation by the holder is not needed: the agent should never hold or derive capabilities. Biscuit adds a Datalog policy language and a dependency. Revisit if delegation between brokers becomes a requirement.
- **OPA / Cedar as the decision engine.** They are policy evaluators, not capability, approval or replay stores. A later policy layer can sit in front of `Supervisor.Issue`. They do not replace the signed, consumed capability. Review is pending under directive §12.
- **Supervisor signs approvals itself** (approval = a DB row). Rejected: a compromised supervisor could then approve anything. That is the "universal authority" the brief forbids.
- **FOR SHARE row locks for kill ordering** (first implementation). Rejected after measurement: a kill under 8 concurrent consumers took **8.5 s**, because the exclusive row lock was starved. With advisory locks it took **5 to 242 ms** across runs.
- **Offline-only verification with short expiry.** Rejected for this design: kill and revocation would be bounded only by the expiry. It may come back as an explicit, documented degraded mode for an offline desktop (open question).

## Consequences
- **Positive:**
  - An agent cannot forge, widen, replay or cross-tenant a capability.
  - A compromised supervisor cannot authorise a sensitive operation without a real approver signature. Each real approval backs exactly one single-use capability.
  - A compromised supervisor cannot lift a kill, write consume or deny events, or rewrite the audit log undetected.
  - It **can** write an `approve` event carrying a forged approval, which `bbauditverify` reports, and it can issue non-sensitive capabilities freely.
  - Review round 1 found that one approval could be replayed into unlimited sensitive capabilities and that DB rows were not bound to tokens. Both are fixed and covered by mutations.
- **Negative:**
  - Every use is a database round trip plus a serialized audit append. Local measurement: about 100 to 120 consumes per second in total.
  - The supervisor and auditor roles are global across tenants (enforcer roles are tenant-bound).
  - The approver key is a software Ed25519 key in the prototype. Production devices use hardware P-256 keys (E2EE design), which is an open item.
- **Reversible:** the token format is versioned (`bbcap1.` / `bbapr1.`, `v: 1`).
- **Revisit when** the Desktop Supervisor (Rust) needs the same verifier, an offline mode is required, or approval throughput becomes a bottleneck.

## Verification
- `docs/work/evidence/SUPERVISOR.md`: unit, PostgreSQL integration and adversarial tests, plus one mutation per key check.
