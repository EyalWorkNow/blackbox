# VAULT-F1 evidence: capability-bound workload identity for the Secrets Broker

- Date: 2026-11-30 · Author: Claude (workstream A2) · Branch `sec/vault-capability-binding` from `main` 42c0448
- Evidence level: **IMPLEMENTED · UNIT_TESTED · INTEGRATION_TESTED · ADVERSARIAL_TESTED** (local: OpenBao 2.7.3 pinned by digest + PostgreSQL 18.7). Not AI_REVIEWED (an independent reviewer audits the PR). Not HUMAN_REVIEWED.
- Finding: VAULT F1 (`docs/work/evidence/VAULT.md`, open findings). Design, guarantee G15 and residuals: `docs/security/vault.md` §2, §3, §4, §9. Supervisor side: `docs/security/supervisor.md` §6.1. Decision: ADR-0007 addendum 2026-11-30.

## What changed
| Piece | Change |
|---|---|
| `services/secretsbroker/broker.go` | `Authorizer.Verify(ctx, Grant)`; `Resource(w, r)` encodes the vault scope (`<tenant>/<agent>/db/<alias>/<query>#h`, `<tenant>/<agent>/kv/<secret>/<target>#h`); `ParseResource` is its strict inverse; the same `Grant` goes to the Authorizer and the IdentitySource; query names are validated as resource segments in `New`. |
| `services/secretsbroker/identity.go` | `IdentitySource.Token(ctx, w, Grant)`; `JWTIssuer.Token` refuses agent-op; `JWTIssuer.Sign(w, Binding)` embeds `jti`=`<cap id>.<random>`, `bb_cap`, `bb_tenant_id`, `bb_op`, `bb_resource`, `bb_device`; `exp` = min(now + TTL, capability expiry); refuses a binding whose resource is not exactly `w`'s scope. |
| `services/secretsbroker/provision.go` | `agent-op` JWT role: glob `bound_claims` require a UUID-shaped `bb_cap` and `bb_op` ∈ {db.query, http.call}; `claim_mappings` add `cap`, `op` to token metadata. Other roles unchanged. |
| `services/control/internal/brokerauth` (new) | `Authorizer` (Supervisor `Verifier` + `PGEnforcer`, in the broker) and `Issuer` (capability-verifying `IdentitySource`, outside the broker, holds the JWT key). |
| `services/control/internal/supervisor/pg.go` | `RoleIdentity`, `PGIdentity` (online check = `sup.mint_identity`). |
| `migrations/0201_supervisor_identity.sql` | `sup.capabilities.identities` (CHECK `0 ≤ identities ≤ uses`), `sup.mint_identity` (all `sup.consume` checks + consumed-use-without-identity), revoked from PUBLIC. |
| `Makefile` | `secrets-broker-it` runs `SB_PKGS` (secretsbroker, brokerauth), each against fresh containers; `SB_IT`/`SB_BAO_PORT`/`SB_PG_PORT` overridable as before. |

## Commands
```
make lint
make test
make secrets-broker-it SB_IT=bb-a2 SB_BAO_PORT=57350 SB_PG_PORT=57351
make secrets-broker-it SB_IT=bb-a2 SB_BAO_PORT=57350 SB_PG_PORT=57351 SB_PKGS=./services/control/internal/brokerauth/
make integration IT=bb-a2-it IT_PG_PORT=57352 IT_S3_PORT=57353 IT_BAO_PORT=57354 IT_ARGS='-run TestPG'   # supervisor PG suite incl. migration 0201
```

## Step 1: regression test fails on main
Commit a3c9d86 adds `f1_compromised_broker_cannot_mint_identity_without_capability` to `TestOpenBaoSecretsBroker` against the code of `main` 42c0448. The attacker holds the broker's `Config` (its `IdentitySource`, the OpenBao address) and no capability for the requested scopes. Verbatim:
```
=== RUN   TestOpenBaoSecretsBroker/f1_compromised_broker_cannot_mint_identity_without_capability
    broker_bao_test.go:511: F1: compromised broker obtained an OpenBao token for another agent (agent-2), no capability without any capability: GET database/creds/tenant-a.agent-2.reporting -> 200
    broker_bao_test.go:511: F1: compromised broker obtained an OpenBao token for uncovered scope (agent-1 kv) without any capability: GET kv/data/tenant-a/billing-token -> 200
    broker_bao_test.go:511: F1: compromised broker obtained an OpenBao token for another tenant (agent-9) without any capability: GET database/creds/tenant-b.agent-9.reporting -> 200
--- FAIL: TestOpenBaoSecretsBroker (29.19s)
    --- FAIL: TestOpenBaoSecretsBroker/f1_compromised_broker_cannot_mint_identity_without_capability (0.93s)
```
In the fix commit the subtest moves to `brokerauth` (`TestOpenBaoF1CapabilityBoundIdentity/f1_compromised_broker_cannot_mint_identity_without_capability`), because `services/secretsbroker` cannot import the real issuer (Go `internal`). There it is extended with confused-deputy and substitution cases.

## Step 2–3: observed output after the fix (verbatim excerpts, clean tree at 614462a)
```
=== brokerauth
    f1_bao_test.go:378: refused (another agent (agent-2), no capability): brokerauth: denied
    f1_bao_test.go:378: refused (uncovered scope (agent-1 kv), no capability): brokerauth: denied
    f1_bao_test.go:378: refused (another tenant (agent-9), no capability): brokerauth: denied
    f1_bao_test.go:378: refused (confused deputy: agent-1's grant, agent-2 scope): brokerauth: denied
    f1_bao_test.go:378: refused (confused deputy: agent-1's grant, kv scope): brokerauth: denied
    f1_bao_test.go:378: refused (substitution: agent-1's cap for tenant-b): brokerauth: denied
    f1_bao_test.go:378: refused (substitution: agent-1's cap for its kv scope): brokerauth: denied
    f1_bao_test.go:378: refused (rotator identity): brokerauth: denied
    f1_bao_test.go:378: refused (substitution: agent-1's cap for agent-2 resource): brokerauth: denied
    f1_bao_test.go:457: JWT for capability c4a52e19-9ed9-44a9-979e-20aa4b10b8af: 5 over-scope probes x 2 logins -> 403; own scope -> 200
    f1_bao_test.go:615: refused (agent-1 prefix vs agent-10) / (foreign supervisor key) / (dot segment) / (extra segment) /
                        (op/resource kind mismatch) / (cap subject differs) / (capability for fs.read) / (cross-tenant resource) /
                        (tenant-b cap for tenant-a) / (exact scope is not a prefix) / (db prefix does not cover kv): brokerauth: denied
    f1_bao_test.go:630: refused (expired): brokerauth: denied
--- PASS: TestOpenBaoF1CapabilityBoundIdentity (111.61s)
    positive_controls · f1_compromised_broker_cannot_mint_identity_without_capability ·
    openbao_confines_bound_jwt_to_capability_scope · replay_and_skipped_consume · concurrent_identity_requests_mint_one ·
    revoked_killed_or_stale_capability · cross_tenant_scope_expansion_expiry_and_issuer_mismatch ·
    broker_end_to_end_denials · role_separation · no_secret_in_logs                         (10/10 PASS)
ok  github.com/EyalWorkNow/blackbox/services/control/internal/brokerauth 112.714s
=== secretsbroker (unchanged guarantees G1–G14, with the new resource format and the bound agent-op role)
    broker_bao_test.go:550: 26 over-scope probes denied; positive controls allowed
    broker_bao_test.go:723: terminate completed in 908ms
    broker_bao_test.go:923: checked 34 secret values against 7034 bytes of broker logs+responses: 10 allow, 12 deny
--- PASS: TestOpenBaoSecretsBroker (108.57s)       (all subtests PASS, incl. forged_or_misused_identity_tokens_rejected with 4 new binding cases)
ok  github.com/EyalWorkNow/blackbox/services/secretsbroker 109.686s
```
The host was heavily loaded by other workstreams during these runs (load average 70–170); two earlier runs of the unchanged `provision_refuses_tampered_preexisting_state` subtest hit the test's 15 s OpenBao HTTP timeout and passed on re-run. No test was changed to absorb this.

### lint, unit, supervisor integration
```
make lint                       # gofmt + vet + staticcheck: clean (also staticcheck -tags vault / -tags integration on touched packages: clean)
make test                       # go test -count=1 -race ./...: 15 packages ok, 0 FAIL
make integration IT=bb-a2-it IT_PG_PORT=57352 IT_S3_PORT=57353 IT_BAO_PORT=57354 IT_ARGS='-run TestPG -v'
    --- PASS: TestPGIssueConsumeReplayAudit · TestPGConcurrentReplayIsAtomic · TestPGRevocation · TestPGKillSwitch ·
              TestPGExpiryUsesDatabaseClock · TestPGFailClosedWhenOffline · TestPGCompromisedSupervisorRole ·
              TestPGTokenSubstitutionAndCrossTenant · TestPGTamperedAuditDetected · TestPGReplayRaceDeterministic ·
              TestPGSensitivityListMatchesGo · TestPGRowDerivedFromToken · TestPGForgedApprovalIsAudited ·
              TestPGRevokeAllOrderedByLockNotTxStart · TestPGEnforcerBoundToTenant · TestPGNoPublicExecuteInSup
    ok  github.com/EyalWorkNow/blackbox/services/control/internal/supervisor 132.033s
```
`TestPGNoPublicExecuteInSup` covers the new `sup.mint_identity` (revoked from PUBLIC). A first run under load average ~70 failed `TestPGExpiryUsesDatabaseClock` (unchanged test; its 1 s capability expired before registration committed: `capability expiry out of range`); it passed on re-run at lower load.

### Adversarial cases (all in `TestOpenBaoF1CapabilityBoundIdentity` unless noted)
| Case | How | Result |
|---|---|---|
| Compromised broker, no capability | `cfg.Identity.Token` for agent-2, agent-1's KV scope, tenant-b's agent-9 | refused (`malformed token`) |
| Confused deputy | agent-1's consumed grant, broker names agent-2's workload or agent-1's KV workload | refused before the online step (`requested workload is not the capability's scope`); the same grant then still yields exactly one JWT for its own scope |
| Capability substitution | agent-1's capability presented with agent-2's, tenant-b's or agent-1's KV resource | refused (`capability is for another subject`, `bad signature`, `resource outside scope`) |
| Replay | same capability twice via the broker; at the issuer after its use; `max_uses = 2` asked for a third identity | 2nd broker use refused; issuer `identity already minted ... (replay)`; third identity refused |
| Skipped consume | fresh capability straight to the issuer | refused (`not consumed by the enforcement point`) |
| Concurrency | 16 concurrent identity requests for one consumed use | exactly 1 JWT |
| Stale | capability signed under policy version 2, verifier at 3 | refused |
| Revoked / concurrent revocation | revoked before use; revoked **after the broker consumed and before the issuer minted** (hooked Authorizer) | both refused; the in-flight op returns `backend refused` |
| Kill mid-flight | `sup.kill(tenant, agent-2)` between consume and mint | refused |
| Cross-tenant | tenant-A capability for a tenant-b resource; tenant-B capability naming a tenant-a resource | refused (`bad signature`: per-tenant issuer keys) |
| Scope expansion | exact scope used as a prefix; `db/` prefix for a KV scope; `tenant-a/agent-1` (no `/`) vs agent-10; dot segment; extra segment; op/kind mismatch | all refused |
| Audience / issuer mismatch | correctly bound JWT signed with the right key but `aud=other` or `iss=evil` | OpenBao refuses the login |
| Foreign supervisor key / other operation | capability signed by an unknown key; capability for `fs.read` | refused |
| Expired | capability consumed in time, identity asked after its `exp` | refused; a 20 s capability yields a JWT with `exp` ≤ the capability's |
| OpenBao confines a minted JWT | JWT for capability C replayed directly to OpenBao twice | both logins work (no `jti` check, residual); each token: 5 over-scope probes → 403, own scope → 200; token metadata `cap` = C, `op` = db.query |
| OpenBao refuses unbound JWTs (`secretsbroker`) | right key, but `bb_cap` absent / not UUID-shaped, `bb_op` absent / not brokered | login refused; a positive control with the same template logs in |
| Role separation | identity role calls `sup.consume`, enforcer role calls `sup.mint_identity`, identity role reads `sup.audit` | all refused |

## Step 4: mutations
Each mutation was applied by a script that requires exactly one match, confirmed with `git diff --stat`, run, then reverted with `git checkout` (worktree confirmed clean). Integration mutations ran `make secrets-broker-it SB_IT=bb-a2 SB_BAO_PORT=57350 SB_PG_PORT=57351 SB_PKGS=<pkg> IT_ARGS='-run …'`.

| # | Mutation | Result |
|---|---|---|
| U1 | `JWTIssuer.Token` stops refusing agent-op | **survived**: `Sign` still refuses (no binding → `ErrUnbound`). Defence in depth, see U1b/U1c |
| U1b | `Sign` binding check reduced to the parse error | `TestJWTIssuerBinding`: `no capability id: signed`, `capability id shape: signed`, `other agent resource: signed`, `other scope resource: signed`, `op mismatch: signed` (first variant did not compile, unused vars; re-run as U1b) |
| U1c | U1 + `Sign` binding check removed entirely | same 5 failures; the Token assertion still passes because a zero `NotAfter` makes `exp ≤ now` (third layer) |
| U2 | JWT `exp` not capped at the capability expiry | `expired capability: signed`; `JWT exp 1.80000006e+09 outlives the capability` |
| U3 | `ParseResource` accepts extra segments | `accepted "tenant-a/agent-1/db/reporting/q/x#…"` |
| U4 | `brokerauth.Authorizer.Verify` returns nil (stub) | `TestAuthorizerChecks`: `unserved tenant: <nil>`, `non-canonical: <nil>`, `exact scope as prefix: <nil>`; issuer tests fail (`own scope afterwards: denied`) |
| U5a | issuer pre-online workload check removed | `mismatched workload reached the online step` |
| U7 | `Issuer.LeaseAdmin` gate removed | `lease-admin without LeaseAdmin: <nil>` |
| M5b | workload binding removed in all three layers (issuer pre-check, issuer post-check, `Sign`) | IT: `F1: confused deputy: agent-1's grant, agent-2 scope: compromised broker obtained an OpenBao token` |
| M6 | issuer skips capability verification (fabricated capability) | IT: `F1: another agent (agent-2), no capability: compromised broker obtained an OpenBao token` (+ 5 more F1 lines), `16 identities minted for one consumed use`, `revoked capability accepted`, `capability of an old policy version accepted`, `capability revoked mid-flight still produced a result`, `agent killed mid-flight still produced a result` |
| S1 | `mint_identity`: replay line (`identities >= uses`) removed | IT `replay_and_skipped_consume` fails (`replay at the issuer` refused for the wrong reason). A second identity is still refused by the table CHECK `identities BETWEEN 0 AND uses` (second layer; `concurrent_identity_requests_mint_one` passes) |
| S1b | S1 + the CHECK constraint removed | `second identity for one consumed use`; `16 identities minted for one consumed use (16 concurrent requests)` |
| S2 | `mint_identity`: `uses = 0` ("not consumed") line removed | IT fails: `unconsumed capability at the issuer` refused for the wrong reason. Still refused by the replay line (`identities(0) >= uses(0)`): second layer. (First attempt hit a container-name race in the make target, fixed by waiting for `--rm` removal; re-run.) |
| S3 | `mint_identity`: revoked check removed | `capability revoked mid-flight still produced a result` (first attempt timed out in provisioning under host load; re-run) |
| S4 | `mint_identity`: agent kill line removed | **survived**: `sup.kill` also sets `revoked_before`, so the "agent capabilities revoked" line still refuses. See S4b |
| S4b | S4 + agent revoke-all line removed | `agent killed mid-flight still produced a result` |
| P1 | OpenBao `agent-op` role without `bb_cap`/`bb_op` bound claims | `no capability binding (bb_cap absent): login succeeded`, `bb_cap not capability-id shaped: login succeeded`, `no brokered operation (bb_op absent): login succeeded`, `bb_op not a brokered operation: login succeeded` |

**Not mutation-tested:** the Verifier's own checks (signature, tenant, subject, scope, digest, expiry, policy version): they belong to `supervisor` and are mutation-tested there (`docs/work/evidence/SUPERVISOR.md`); here they are exercised end to end. The tenant-kill line of `mint_identity` (same overlap as S4 with tenant `revoked_before`). The `claim_mappings` of `cap`/`op` into token metadata (observed by the test, no mutation).

## Changes to existing tests
- `secretsbroker` tests: `Resource(tenant, agent, r)` calls became `resOf(...)` (same registries; HTTP targets map to `billing-token`). The test `IdentitySource` is `testIssuer`, which binds agent-op JWTs to a made-up capability id **without verifying** (the binding is tested in `brokerauth`). This is stated in the test file.
- `forged_or_misused_identity_tokens_rejected`: the claim template now carries `bb_cap`/`bb_op`, so every existing negative case is refused for its one change (a positive control now proves the template itself logs in).
- The F1 regression subtest was moved from `secretsbroker` to `brokerauth` (reason above). No assertion was weakened.

## Residual risk (also vault.md §3 "F1 residuals")
- The issuer is trusted (it holds the JWT key and the identity DB role). F1 removed the broker's power to choose the workload, not the issuer's.
- A compromised broker can spend the capabilities agents hand it, once each, for their own vault scope, and may then run other read-only SQL with those DB credentials (query binding is broker-side only).
- JWT replay to OpenBao within ≤ 60 s (and ≤ capability expiry) is not prevented; each replay reaches only the same scope.
- A revocation after the mint does not revoke the vault token already issued (bounded by the 10 s op timeout + 60 s token TTL; `Terminate` is the in-flight stop).
- `lease-admin` (Terminate) is not capability-bound (`Issuer.LeaseAdmin`): denial of service only.
- No device binding is present in today's broker capabilities (passed through when a `device` constraint exists).
- Not done: a network transport between broker and issuer (the issuer is a Go `IdentitySource`; the process boundary is a deployment item), TLS in tests, per-tenant operator identities.
