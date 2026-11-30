# SUPERVISOR evidence: Security Supervisor core (POLICY + AUDIT tracks, workstream E)

- Date: 2026-11-29, review round 1 fixes 2026-11-30 · Author: Claude (workstream E) · Branch `supervisor/core` (merged with `origin/main` f181808; PR #20 now targets `main`)
- Evidence level: **ADVERSARIAL_TESTED (local: PostgreSQL 18.7 in Colima/Docker, Go 1.27.4 darwin/arm64)**.
  - Independent AI review round 1 found 2 HIGH, 3 MEDIUM and 5 LOW findings. All 10 are fixed, each with a test and a mutation (section "Review round 1"). A re-review has not happened yet.
  - Not HUMAN_REVIEWED.
  - The crypto choice needs SEC approval (ADR 0009).
- Design, guarantees and limits: `docs/security/supervisor.md`. Decision: `docs/adr/0009-security-supervisor.md`.

## Status per item
| # | Item | Status |
|---|---|---|
| 1 | Capability model (signed Ed25519, closed op enum, scope, constraints, nbf/exp, max_uses, approval_ref, nonce); offline verify + online check; the supervisor holds no data key, no secret, no `bb` access, no superuser | ADVERSARIAL_TESTED |
| 2 | Approval bound to the operation digest, the approver's OIDC subject (≠ requester, ≠ subject) and an expiry; approval → capability; any parameter change invalidates it | ADVERSARIAL_TESTED |
| 3 | Scoping, expiry (dual clock), revocation (one / agent / tenant), replay (atomic PG consume), kill switch (bound documented), hash-chained audit and a separate verifier | ADVERSARIAL_TESTED |
| 4 | Separation of powers (4 DB roles; no self-approval; issuer key ≠ audit; tenant-scoped issuer keys; no document access) | ADVERSARIAL_TESTED |
| 5 | Unit + PG integration + adversarial tests, mutations | done (see below; 2 mutations survive because of a second layer, explained) |
| 6 | ADR 0009, `supervisor.md`, this file, a Go client API (`Verifier.Verify`) | DESIGNED / documented |

## Commands
```
make lint && make test
# Integration (own prefix/ports). See "Integration runs" for the Makefile readiness flake.
make integration IT=bb-e-it IT_PG_PORT=56432 IT_S3_PORT=56434 IT_ARGS='-run TestPG -v'
```

## Observed output, round 0 (verbatim excerpts, 2026-11-29, before the review fixes)
```
make lint      → exit 0 (gofmt, go vet, staticcheck); staticcheck -tags integration ./services/control/... → exit 0
make test      → ok .../internal/supervisor 1.671s (and every other package ok)

full integration, all packages, own containers bb-e-mut-pg:56437 / bb-e-mut-s3:56438:
ok  github.com/EyalWorkNow/blackbox/services/control/internal/db          160.815s
ok  github.com/EyalWorkNow/blackbox/services/control/internal/supervisor   52.349s
pg_integration_test.go:216: audit: approver.register,issue,consume,deny,approval.request,approve,issue,consume,deny
pg_integration_test.go:240: 40 concurrent uses of a max_uses=3 capability: 3 succeeded
pg_integration_test.go:360: kill committed in 150.981834ms under load; last consume seq 30 < kill seq 31; 0 uses after kill
--- PASS: TestPGIssueConsumeReplayAudit · TestPGConcurrentReplayIsAtomic · TestPGRevocation · TestPGKillSwitch ·
          TestPGExpiryUsesDatabaseClock · TestPGFailClosedWhenOffline · TestPGCompromisedSupervisorRole ·
          TestPGTokenSubstitutionAndCrossTenant · TestPGTamperedAuditDetected · TestPGReplayRaceDeterministic
pg_integration_test.go:588: bbauditverify: FAIL: audit: hash mismatch at seq 2 (entry modified) (exit status 1)
pg_integration_test.go:603: bbauditverify -anchor: FAIL: audit: chain ends at seq 1, anchor is at 4 (truncated or rolled back) (exit status 1)
```

## Adversarial coverage (test → what the attacker tries)
- **Unit tests** (`supervisor_test.go`, in-memory registry and online check):
  - `TestForgedAndWidenedCapabilities`:
    - a payload edited to widen the scope while keeping the signature;
    - a capability signed with the agent's own key;
    - a tenant-B token at tenant A;
    - a tenant-A-signed token claiming tenant B;
    - unknown fields or trailing JSON;
    - a truncated token.
  - `TestHappyPathAndScope`: sibling prefix (`proj/` vs `project-secret/`), parent, `..`, `.`, NUL, empty, exact-as-prefix.
  - `TestBindingSubjectOperationParamsPolicyTime`: another agent, another operation, a param changed or added, policy version bumped, expiry, nbf, wrong-tenant verifier, case-changed operation.
  - `TestApprovalBinding`:
    - replay of an approved delete;
    - param, target, subject, operation or constraints changed after approval (refused at issuance);
    - execution params differing from the approved ones (refused at the enforcement point).
  - `TestApprovalSeparationOfPowers`:
    - no approval;
    - the agent approves itself with a key registered to its own subject;
    - the supervisor's own key;
    - a registered key id with a foreign signature;
    - alice's key claiming bob;
    - a tenant-A approval for tenant B;
    - an expired approval.
  - `TestCompromisedIssuerCannotSkipApproval`: the issuer key is used directly for a sensitive capability with no approval, a genuine approval reused for wider params, `max_uses = 100`, and a life beyond the approval.
  - `TestCanonicalisation`: order independence; invalid UTF-8 in values, keys or subject; duplicate scope; a prefix scope for a sensitive op; a non-canonical tenant; TTL above the maximum.
  - `TestAuditChainVerification`: edit, delete, truncation below the anchor, rewritten history.
- **PG integration tests:**
  - Replay: sequential, 40 concurrent attempts, and a deterministic race with 10 consumers parked inside `sup.consume` while the audit lock is held.
  - Revocation: one, agent, tenant, with no effect on other agents or tenant B.
  - Kill under load: no use after `Kill` returns; the supervisor cannot unkill (42501); unkill does not revive old capabilities; a tenant kill leaves tenant B unaffected.
  - DB-clock expiry with the enforcement point's clock stuck.
  - Fail closed when the database is unreachable.
  - The supervisor role going around the Go code (BB403 / 42501):
    - approver = requester;
    - approver = agent;
    - unregistered approver;
    - another approver's key;
    - wrong digest;
    - `max_uses` 5;
    - one request becoming two capabilities;
    - direct table writes to uses, revocation, approver keys and audit;
    - the internal audit append;
    - enforcer-only and admin-only functions;
    - `bb.assets`, `bb.asset_versions`, `bb.scope_key`, `bb.ledger_key`.
  - The enforcer and auditor roles cannot kill, issue or reset uses.
  - `Grant` refuses a superuser role.
  - The same capability id re-signed for more uses and a longer life (token hash differs); a tenant swap at consume; an unregistered id.
  - Audit: the owner cannot UPDATE or DELETE (trigger BB409). A superuser edit is detected by `VerifyChain` and by the real `bbauditverify` binary (exit 1). Tail truncation is detected only with the exported anchor.

## Mutation checks, round 0 (2026-11-29; the SQL function signatures changed in round 1, but the same checks still exist)
- Each mutation was applied by a script, confirmed with `git diff --stat` (one file changed every time), run, and reverted with `git checkout`.
- Unit mutations run `go test ./services/control/internal/supervisor`. SQL mutations run the PG tests against the own container on 56437.

| # | Mutation | Result |
|---|---|---|
| M1 | capability/approval signature check skipped | KILLED: `want ErrDenied (bad signature), got <nil>` |
| M2 | scope check removed | KILLED: `other tree: "secret:db/prod" allowed` |
| M3 | prefix boundary dropped (`proj` matches `project-secret`) | KILLED: `sibling prefix … allowed` |
| M4 | dot-segment check removed | KILLED (scope test) |
| M5 | op-digest comparison removed in the verifier | KILLED (binding test) |
| M6 | verifier skips the approval for sensitive ops | KILLED: `want ErrDenied (without a single-use approval), got <nil>` |
| M7 | approver ≠ requester/subject removed (Go) | KILLED: `want ErrDenied (differ from the requester), got <nil>` |
| M8 | tenant check removed (verifier) | KILLED: `verifier of tenant B: allowed` |
| M9 | expiry check removed (verifier) | KILLED: `after expiry: allowed` |
| M10 | UTF-8 validation removed from `checkString` | first run SURVIVED (the test only used a bad *value*, caught by a separate check). Test extended to keys and subject → KILLED: `invalid UTF-8 subject/key accepted` |
| M11 | audit hash comparison removed | KILLED (detected only as a broken link at the next seq; the modified entry itself was not flagged) |
| M12 | approval-digest binding removed | KILLED: `param changed after approval: issued` |
| S1 | consume: use-count check removed | KILLED by the second layer: `CHECK (uses <= max_uses)` violation → deny; the concurrent test still saw 3 |
| S2 | consume: kill checks removed | KILLED: reason became `agent capabilities revoked`. A kill also sets `revoked_before`, so old capabilities stay denied (second layer). New issuance is still refused at register |
| S3 | per-capability revocation ignored | KILLED: `want ErrDenied (capability revoked), got <nil>` |
| S4 | agent revoke-all ignored | KILLED: `want ErrDenied (agent capabilities revoked), got <nil>` |
| S5 | DB-clock expiry removed | KILLED: `want ErrDenied (expired), got <nil>` |
| S6 | registered-token hash check removed | KILLED: `want ErrDenied (token differs), got <nil>` |
| S7 | consume tenant check removed | KILLED: `want ErrDenied (another tenant), got <nil>` |
| S8 | register: approver = requester check removed | KILLED: `self-approval (approver = requester): want BB403, got <nil>` |
| S9 | register: request single-use check removed | KILLED: `one approval request became two capabilities` |
| S10 | consume: no `FOR UPDATE` on the capability row | **SURVIVED**: the `CHECK (uses <= max_uses)` turns the lost update into an error (deny) |
| S10b | S10 **and** the CHECK removed | KILLED: `max_uses=1 but 8 parked concurrent uses succeeded` (deterministic race test) |
| S11 | kill takes no exclusive lock | KILLED: `consume at seq 39 is after kill at seq 27`. This test is **probabilistic**: an earlier run with no real load passed vacuously, so the test now requires ≥ 20 uses before the kill |
| S12 | audit append-only trigger removed | KILLED: `owner update: <nil>` |
| S13 | supervisor role also granted `register_approver` | KILLED: `supervisor role: register approver: want 42501, got <nil>` |

**Not mutation-tested:**
- the READ COMMITTED guard in `sup.lock_scope`;
- the 24 h / 1 h expiry ceilings in SQL;
- the `uuid`/`nonce` format checks in the verifier;
- `revoke_approver`.

## Integration runs
- After merging `origin/main`, the Makefile readiness check uses TCP (#22). The flake seen in the first round is gone.
- Review-round run: `make integration IT=bb-e-it IT_PG_PORT=56432 IT_S3_PORT=56434 IT_ARGS='-v'` → rc=0:
```
ok  github.com/EyalWorkNow/blackbox/services/control/internal/db          47.748s
ok  github.com/EyalWorkNow/blackbox/services/control/internal/supervisor   35.614s
pg_integration_test.go:254: 40 concurrent uses of a max_uses=3 capability: 3 succeeded
pg_integration_test.go:375: kill committed in 242.188458ms under load; last consume seq 32 < kill seq 33; 0 uses after kill
pg_integration_test.go:792: forged approve event: audit: approval signature invalid at 11111111-1111-4111-8111-111111111111 seq 3 (supervisor: bad signature)
```
- Mutation runs used an own container `bb-e-mut-pg` on 56437.
- Migration `0200_supervisor.sql` was **edited in place** for round 1. It has never been merged or applied outside throwaway test databases.
- Personal-data pre-commit check: clean (blocking, before every commit).

## Review round 1 (independent AI reviewer) → fixes, tests, mutations
| # | Sev | Finding | Fix | Test | Mutation → result |
|---|---|---|---|---|---|
| 1 | HIGH | One approval could be replayed into unlimited sensitive capabilities: re-sign with a new id/nonce and register with `p_request = NULL` | The DB knows the sensitive list (`sup.operation_sensitive`, cross-checked with Go). Register refuses a sensitive op without `approval_ref` + approval + `max_uses = 1` (plus a table CHECK). The request is marked used, and `request_id` is UNIQUE. Consume checks `request_id = token.ApprovalRef` | `TestPGCompromisedSupervisorRole` (approval_ref NULL; no approval; 3 re-signings of one approval → BB403; the registered one works once), `TestPGSensitivityListMatchesGo` | R1a function check off → caught by the table CHECK (2nd layer). R1b + CHECK off → KILLED `more than one use: want BB403, got <nil>`. R1f every op treated as non-sensitive + CHECK off (the original bug) → KILLED. R1c used_by + UNIQUE off → KILLED `replay 0: one approval request became two capabilities`. R1d used_by only → KILLED (same). R1e consume approval-ref check off → KILLED `want ErrDenied (approval reference mismatch), got <nil>` |
| 2 | HIGH | The DB row's max_uses/nbf/exp/op were supervisor-supplied, not bound to the token | `sup.register_capability(token)` parses the token in SQL and derives every column. Consume compares the token hash | `TestPGRowDerivedFromToken` (row == token for a non-sensitive and an approved capability) | R2 row `max_uses` ≠ token → KILLED (CHECK violation on the approved capability; the test fails) |
| 3 | MED | Supervisor could write a fake `approve` event | Honest option: the DB cannot verify Ed25519. The `approve` event carries the approval token, and `bbauditverify` / `VerifyApprovals` verify the signature against the registry | `TestPGForgedApprovalIsAudited`: the DB accepts (documented), Verify denies `bad signature`, and the audit check reports `approval signature invalid … seq 3`. A genuine approval passes | R3 decode the approval without verifying → KILLED `forged approval not flagged: <nil>` |
| 4 | MED | Junk tokens → log_deny → global audit lock → cross-tenant DoS | Offline denials are audited only after the issuer signature verifies. Audit chains and the audit lock are **per tenant** | unit `TestForgedAndWidenedCapabilities` (junk not reported); PG `TestPGEnforcerBoundToTenant` (50 junk tokens add 0 audit entries) | R4 audit all denials → KILLED `unauthenticated tokens were audited`. Per-tenant lock **not mutation-tested** (no deterministic cross-tenant contention test) |
| 5 | MED | revoke_all/kill/register used `now()` (transaction start) | `clock_timestamp()` after the scope lock in register, revoke_all, kill and consume | `TestPGRevokeAllOrderedByLockNotTxStart`: a revoke transaction started before a registration but locked after it still revokes it; consume in a transaction started before expiry is refused after it | R5a revoke_all `now()` → KILLED `want ErrDenied (agent capabilities revoked), got <nil>`. R5b consume `now()` → KILLED `consume in an old transaction after expiry: "ok"` |
| 6 | LOW-MED | Enforcer role global across tenants | `sup.enforcer_bindings` (admin `bind_enforcer`). consume, log_deny and `sup.approver_key()` require the binding. The enforcer lost direct SELECT on approver_keys | `TestPGEnforcerBoundToTenant`, `TestPGTokenSubstitutionAndCrossTenant` | R6 binding check off → KILLED `want ErrDenied (not bound to this tenant), got <nil>` |
| 7 | LOW | Negative anchor seq → panic | `ParseHead` and `VerifyChain` refuse seq < 0 | `TestAuditChainVerification` | R7 → KILLED `negative seq accepted` |
| 8 | LOW | Verifier did not refuse the supervisor as approver | `Verifier.SupervisorID` (required for sensitive ops) | `TestCompromisedIssuerCannotSkipApproval` (key registered to the supervisor id by mistake) | R8 → KILLED `want ErrDenied (supervisor cannot be an approver), got <nil>` |
| 9 | LOW | Control/bidi/zero-width characters allowed | Refuse Unicode Cc and Cf in every subject, resource, param key/value and constraint. No NFC: the digest stays exact | `TestCanonicalisation` (U+202E, U+200B, U+2066, tab, newline, BOM refused; Hebrew/accents accepted) | R9 Cf allowed → KILLED `control/format character accepted … "del\u202eexe.txt"` |
| 10 | LOW | Default privileges / search_path | Round 1 used `ALTER DEFAULT PRIVILEGES IN SCHEMA`, which has no effect on PUBLIC EXECUTE (re-review); replaced by explicit revokes + `TestPGNoPublicExecuteInSup` (catalog check over every sup function, allowlist: `operation_sensitive`); every function uses `search_path = pg_catalog, pg_temp` | TestPGNoPublicExecuteInSup | mutation: GRANT a sup function to PUBLIC → test fails |
| + | — | Found while fixing 2: `encoding/json` matches keys case-insensitively (last duplicate wins) but SQL reads exact keys, so Go and SQL could see different ops | Verifier requires the canonical encoding (re-encode == bytes) | unit: `"OP"` duplicate key and leading whitespace → `malformed` | R10 → KILLED, but only by the reason assertion: the forged variants were still denied by other checks (sensitivity / op mismatch). This is defence in depth |
| + | — | Audit rows could be relabelled to another tenant's chain | The tenant uuid is hashed into each link | unit "chain moved to another tenant still verifies" | R11 → KILLED |

**Fakeable audit events by a compromised supervisor role** (corrected):
- It can write `approval.request`, `issue`, `revoke.capability`, `revoke.subject`, `revoke.tenant`, `kill`, and `approve` with a forged approval (`bbauditverify` detects the forgery).
- It cannot write `consume`, `deny`, `approver.register`, `approver.revoke`, `enforcer.bind` or `unkill`.

## Bugs found and fixed while testing
1. **Kill starvation.** With `FOR SHARE` row locks, a kill under 8 consumers took 8.47 s, and 1001 uses were consumed while it waited. Advisory locks queue fairly; it now takes 5 to 242 ms.
2. **Clock skew.** The `not_before` check on the DB side failed when the Docker VM clock was slightly behind the host, because the issuer's seconds are truncated. Fixed with a 30 s allowance on `not_before` only. Expiry stays strict on both clocks.

## Open findings / limitations
See `supervisor.md` §4, §5 and §7. In short:
- Ed25519 software approver keys versus hardware P-256 (needs SEC approval).
- The audit chain has no external anchor yet. It is per tenant and single-writer per tenant (about 100 to 120 events per second per tenant locally). A superuser can delete a whole tenant chain; only an exported anchor for that tenant detects it.
- The supervisor and auditor roles are global across tenants.
- A DB snapshot restore revives unexpired revoked capabilities (no rollback protection).
- No offline mode.
- No network service and no issuer-key storage or rotation.
- Session, task and device are bound only through constraints.
