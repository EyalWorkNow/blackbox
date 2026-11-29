# SUPERVISOR evidence: Security Supervisor core (POLICY + AUDIT tracks, workstream E)

- Date: 2026-11-29 · Author: Claude (workstream E) · Branch `supervisor/core` (based on DATA-04 head 7851fb8)
- Evidence level: **ADVERSARIAL_TESTED (local: PostgreSQL 18.7 in Colima/Docker, Go 1.27.4 darwin/arm64)**.
  - Not AI_REVIEWED by an independent reviewer and not HUMAN_REVIEWED.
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

## Observed output (verbatim excerpts, 2026-11-29)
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

## Mutation checks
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
- `make integration` on ports 56432/56434 failed **intermittently before any test ran**: `failed to connect … unexpected EOF` / `the database system is starting up`.
  - Cause: the Makefile's `pg_isready` loop can succeed against the postgres image's temporary init-phase server, which then restarts. This happens more often on a loaded host.
  - This is not caused by this change, and the Makefile is not changed here.
  - The final full run therefore used own containers on 56437/56438, waiting for a TCP `psql` connection, with the same environment variables as the Makefile.
  - Earlier `make integration IT=bb-e-it …` runs of all packages passed: `ok …/internal/db 71.707s`, `ok …/internal/supervisor 25.921s`.
- Personal-data pre-commit check: clean (blocking, before every commit).

## Bugs found and fixed while testing
1. **Kill starvation.** With `FOR SHARE` row locks, a kill under 8 consumers took 8.47 s, and 1001 uses were consumed while it waited. Advisory locks queue fairly; it now takes 64 to 222 ms.
2. **Clock skew.** The `not_before` check on the DB side failed when the Docker VM clock was slightly behind the host, because the issuer's seconds are truncated. Fixed with a 30 s allowance on `not_before` only. Expiry stays strict on both clocks.

## Open findings / limitations
See `supervisor.md` §4, §5 and §7. In short:
- Ed25519 software approver keys versus hardware P-256 (needs SEC approval).
- The audit chain has no external anchor, is global across tenants, and is single-writer (about 100 to 120 events per second locally).
- A DB snapshot restore revives unexpired revoked capabilities (no rollback protection).
- No offline mode.
- No network service and no issuer-key storage or rotation.
- Session, task and device are bound only through constraints.
