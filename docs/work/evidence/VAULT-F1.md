# VAULT-F1 evidence: capability-bound workload identity for the Secrets Broker

- Date: 2026-11-30 · Author: Claude (workstream A2) · Branch `sec/vault-capability-binding` from `main` 42c0448
- Evidence level: **IMPLEMENTED · UNIT_TESTED · INTEGRATION_TESTED · ADVERSARIAL_TESTED** (local: OpenBao 2.7.3 pinned by digest + PostgreSQL 18.7). Independent AI review round 1 answered (last section); fixes not yet re-reviewed, so not AI_REVIEWED. Not HUMAN_REVIEWED.
- Sections up to "Step 4" record the state at 35f2e2d; the last section (review round 1, af7b3fe and later) supersedes them where they differ (two JWT mounts, per-use pairing, issuer process, no `bb_device`).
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

## Independent review round 1 (PR #31 @ 35f2e2d) → fixes (commit af7b3fe)
| # | Finding | Fix | Test / mutation |
|---|---|---|---|
| F-A High | One JWT mount, one key: the rotator's key could sign agent-op JWTs; `JWTIssuer.Sign` verified nothing | Agent roles `agent-db`/`agent-kv` on `auth/jwt-agent` whose only key is the issuer process's; operator roles on `auth/jwt` with another key; `Provision` refuses equal or missing keys; `JWTIssuer` signs operator roles only; `AgentClaims` builds claims without a key | `operator_key_cannot_sign_agent_op` (operator-key agent-op JWT refused by OpenBao, positive control with agent key accepted, agent-key lease-admin refused); forged cases `operator (rotator) key signs agent-op`, `agent key signs lease-admin`; KI1 (agent mount trusts operator key) → `F-A: OpenBao accepted an agent-op JWT signed with the operator (rotator) key`; K6, K7 |
| F-B Med | OpenBao bound only tenant/agent/db/kv; weak globs; bb_op not tied to db vs kv | One role per op: exact `bb_op`, required `db` (agent-db) or `kv` (agent-kv) claim; docs state OpenBao checks shape only and the guarantee rests on F-A | forged `db claims on the kv role`, `db role without db claim`; KI4b → `db role without db claim: login succeeded`; KI5b → `bb_op absent / not a brokered operation: login succeeded` |
| F-C Med | Prefix capability: mint did not compare the resource the broker consumed | `sup.consume` records each use's resource and consumer (`sup.capability_uses`); `sup.mint_identity` pairs one unminted use with exactly the requested resource | `prefix_capability_binds_the_consumed_resource`; KI2 → `F-C: identity minted for a resource the broker did not consume` |
| F-D Med | "Issuer outside the broker" had no code | `cmd/bbidissuer`; `brokerauth.Server` + `ListenUnix` (peer uid via SO_PEERCRED/LOCAL_PEERCRED, socket 0600); `secretsbroker.SocketIdentity`; key files must be 0600; production refuses broker uid == issuer uid. The IT builds and runs the binary as a separate process; the broker uses only the socket | `issuer_process_boundary` (broker → process works; process for another uid refuses; 0644 key refused at start), unit `TestIssuerSocketPeerCheck`, `TestLoadPrivateKeyRefusesLoosePermissions`; K1, K2. Limit: same OS user in tests, so OS isolation itself is not shown |
| F-E | TTL not capped | `MaxJWTTTL` = 60 s enforced in `AgentClaims` and `JWTIssuer` | `TestAgentClaimsBinding`, `TestJWTIssuerOperatorOnly`, `TestIssuerTTLCap`; K3 |
| F-F | `bb_device` passed through, not enforced | removed from claims and docs | — |
| F-G | "neither component alone" overstated; any enforcer could satisfy mint | Binding kinds (`enforcer`/`secrets-broker`/`identity`, admin path `sup.bind_enforcer_kind`); mint requires caller `identity` and a use consumed by `secrets-broker`; docs rewritten (vault.md §9 "What each counter does") | `only_the_broker_enforcer_enables_a_mint`; KI3 → `F-G: identity minted for a use consumed by a non-broker enforcer`; broker role cannot change kinds (role_separation) |
| F-H | lease-admin unbound (cross-tenant DoS); mint-then-sign burns a use | lease-admin only via a separate operator key (`Issuer.Ops`, must differ from the agent key), rate-limited (default 6/min) and logged; config/TTL/key checked before the mint; residual DoS documented strongly; capability-bound Terminate left for a human (needs a new operation in the closed vocabulary) | `TestIssuerRoles`; K4 → `third lease-admin within a minute (limit 2): <nil>`; K5b → `lease-admin signed with the agent key: <nil>`; `TestIssuerTTLCap` (refused config does not spend the use) |

### Observed output (verbatim, af7b3fe)
```
make lint                       -> clean (staticcheck also with -tags vault on touched packages)
make test                       -> 15 packages ok
make secrets-broker-it SB_IT=bb-a2 SB_BAO_PORT=57350 SB_PG_PORT=57351
    broker_bao_test.go:576: 27 over-scope probes denied; positive controls allowed
--- PASS: TestOpenBaoSecretsBroker (45.37s)        ok services/secretsbroker 46.434s
    f1_bao_test.go:478: JWT for capability 6c427bc0-…: 5 over-scope probes x 2 logins -> 403; own scope -> 200
    f1_bao_test.go:789: refused world-readable key: bbidissuer: brokerauth: key file …/agent.pem must be a regular file with mode 0600 or stricter
--- PASS: TestOpenBaoF1CapabilityBoundIdentity (52.63s)   14/14 subtests incl. operator_key_cannot_sign_agent_op ·
    prefix_capability_binds_the_consumed_resource · only_the_broker_enforcer_enables_a_mint · issuer_process_boundary
ok  services/control/internal/brokerauth 53.698s
make integration IT=bb-a2-it IT_PG_PORT=57352 IT_S3_PORT=57353 IT_BAO_PORT=57354 IT_ARGS='-run TestPG -v'
ok  services/control/internal/supervisor 163.989s   (16/16 TestPG*, sup.consume replaced in 0201)
gitleaks v8.30.1 git --redact --log-opts=HEAD .     -> no leaks found (history reachable from this branch)
```

### Mutations (round 2; same harness, each reverted, worktree clean)
Killed: K1 (peer uid check), K2 (key-file mode check), K3 (TTL cap), K4 (lease-admin rate limit), K5b (operator key may equal agent key; first variant did not compile, re-run), K6 (Provision equal keys), K7 (JWTIssuer signs agent-op), KI1 (agent mount trusts the operator key), KI2 (mint ignores resource), KI3 (mint ignores consumer kind), KI4b (agent role without db/kv claim), KI5b (agent role without bound bb_op); KI4/KI5 first variants did not compile and were re-run as b.
Not mutation-tested: the mint caller-kind check (`identity` binding); the role lacks EXECUTE anyway, so a test needs a RoleIdentity-granted role bound with another kind.

## Independent re-review (PR #31 @ d6d5af3) → fixes (round 2)
| # | Finding | Fix | Test / mutation |
|---|---|---|---|
| 1 Med | Socket 0600 owned by the issuer: a broker under another uid could not connect | `brokerauth.Socket`: directory owned by the issuer with no access for others (checked), socket `0660` with group `BLACKBOX_IDISSUER_SOCKET_GROUP` (issuer and broker are members), peer uid checked per connection | `make brokerauth-two-uid-it` (real users in a Linux container, see below); unit `TestIssuerSocketPeerCheck` (dir 0755 refused, socket mode 0660); Q2, Q7, Q8 |
| 2 Low | Equal-uid refusal only in production | Refused by default; `BLACKBOX_IDISSUER_ALLOW_SAME_UID=dev-only` (refused in production); broker uid 0 always refused | `TestCheckBrokerUID`; Q3, Q4 |
| 3 Low | Client did not authenticate the server; stale socket | `SocketIdentity.IssuerUID` (required, non-root) checked via the same peer-cred API; existing path: replaced only if it is our socket and nobody listens, otherwise refused | `TestIssuerSocketPeerCheck` (client expects another issuer uid; live socket not replaced; regular file not replaced; stale socket replaced); two-uid case "broker expecting another issuer uid refuses the server"; Q1, Q5 |
| 4 Low | Provision compared PEM strings | Keys parsed (PKIX Ed25519) and compared with `Equal` | `TestProvisionAndRotatorTransport` (same key with different PEM text refused; non-PEM refused); Q6 |
| 5 Low | Agent roles could carry the other scope claim | Policies split: `agent-db` has only the DB path, `agent-kv` only the KV path (bound claims cannot forbid an extra claim) | `forged_or_misused_identity_tokens_rejected`: agent-db token with an extra kv claim → KV 403; agent-kv token with an extra db claim → DB creds 403; Q9 → `agent-db token with an extra kv claim read KV: 200` |
| 6 Low | `sup.consume` now refuses empty/>512 resources | Only caller is `Verifier.Verify`, which already refuses those (`checkResource`); searched all `Consume(` / `sup.consume` callers; documented in vault.md §9 and supervisor.md §6.1 | — |
| 7 Doc | ADR item 15 still listed `bb_device`; lease-admin limiter/log | Removed; limiter is in memory per process and logs to stderr, not the per-tenant Supervisor chain (documented as such) | — |

### Observed output (verbatim, round 2)
```
make brokerauth-two-uid-it SB_IT=bb-a2
=== RUN   TestTwoUID
    twouid_test.go:107: socket /run/bbid/issuer.sock mode -rw-rw---- uid 1000 gid 1000
    twouid_test.go:129: broker (in group) gets a JWT and cannot read the key: OK jwt; key: permission denied; dir list: <nil>
    twouid_test.go:129: broker expecting another issuer uid refuses the server: REFUSED Post "http://bbidissuer/v1/token": secretsbroker: identity socket is not served by the issuer uid
    twouid_test.go:129: outsider (not in group) cannot connect: REFUSED Post "http://bbidissuer/v1/token": dial unix /run/bbid/issuer.sock: connect: permission denied
    twouid_test.go:129: outsider in the group is refused by the peer-uid check: REFUSED Post "http://bbidissuer/v1/token": read unix @->/run/bbid/issuer.sock: read: connection reset by peer
--- PASS: TestTwoUID (1.10s)
make secrets-broker-it SB_IT=bb-a2 SB_BAO_PORT=57350 SB_PG_PORT=57351
--- PASS: TestOpenBaoSecretsBroker (39.55s)        ok services/secretsbroker 40.618s
--- PASS: TestOpenBaoF1CapabilityBoundIdentity (27.93s)   ok services/control/internal/brokerauth 29.065s
make lint -> clean (also vet -tags twouid GOOS=linux, staticcheck -tags vault); make test -> 15 packages ok
```
(The `uid 1000 gid 1000` line: in the container `groupadd bbsock` ran before `useradd bbissuer`, so both got id 1000; the test asserts the socket's gid is the bbsock gid.)

### Mutations (round 3; same harness, each reverted)
Killed: Q1 client skips the server-uid check → `client expects another issuer uid: err=<nil>`; Q2 dir-permission check removed → `socket in a world-accessible directory`; Q3 root broker allowed; Q4 same uid allowed by default; Q5 live socket replaced → `socket path of a live issuer replaced`; Q6 PEM-text comparison → `same key, different PEM text` accepted; Q7 listener peer-uid check removed → two-uid `outsider in the group … OK jwt`; Q8 socket group not set → two-uid `socket ownership/mode wrong`; Q9 agent-db policy with a KV path → `agent-db token with an extra kv claim read KV: 200`.
