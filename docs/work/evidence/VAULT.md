# VAULT evidence: Secrets Broker product integration (workload identity, scoped credentials, revocation, rotation)

- Date: 2026-11-29 · Author: Claude (workstream F, VAULT) · Branch `vault/broker-integration` (based on `vault/architecture`, PR #11, with `main` merged in)
- Evidence level: **IMPLEMENTED · UNIT_TESTED · INTEGRATION_TESTED · ADVERSARIAL_TESTED** (local: OpenBao 2.7.3 pinned by digest + PostgreSQL 18.7). Independent AI review round 1 has been answered (see the end of this file); the fixes are not re-reviewed. **Not HUMAN_REVIEWED.** ADR-0007 stays *proposed*.
- The first sections record the round-0 run at `ecec88f`. The section "AI review round 1" supersedes them where they differ (14 subtests now; lease-admin policy; shipped provisioning).
- Guarantees and limits: `docs/security/vault.md`. Decision: ADR-0007 addendum.

## Commands
```
make test                                   # unit tests incl. services/secretsbroker
make lint                                   # gofmt + vet + staticcheck
make secrets-broker-it                      # OpenBao + PG on network bb-f-net, loopback ports 56600/56601
make secrets-broker-it IT_ARGS='-run TestOpenBaoSecretsBroker/terminate'
```
The make target generates the OpenBao root token and the PG owner password per run (`openssl rand`). Both live only in that shell and in the `--rm` containers.

## Observed output (verbatim excerpts, 2026-11-29, clean tree)
```
broker_bao_test.go:226: OpenBao 2.7.3
broker_bao_test.go:404: broker used dynamic PostgreSQL user v-jwt-tena-tenant-a-RFaVSAUOTVNtekhtIfDK-1795989050
broker_bao_test.go:504: 26 over-scope probes denied; positive controls allowed
broker_bao_test.go:585: renew requested 3600s, granted 6s (max_ttl 6s)
broker_bao_test.go:609: OBSERVED: creds with a token whose JWT role was deleted -> HTTP 200
broker_bao_test.go:647: terminate completed in 41ms
broker_bao_test.go:720: old root password after rotate-root: SQLSTATE 28P01
broker_bao_test.go:764: checked 32 secret values against 6845 bytes of broker logs+responses: 11 allow, 11 deny
--- PASS: TestOpenBaoSecretsBroker (8.98s)
    db_query_with_dynamic_credentials_revoked_after_use · http_call_injects_bearer_and_never_returns_it ·
    capability_is_required_and_bound · leaked_agent_token_reaches_only_its_one_scope ·
    leaked_db_credentials_are_bounded_by_postgres · misconfigured_role_cannot_use_other_tenant_connection ·
    forged_or_misused_identity_tokens_rejected · lease_ttl_expires_and_renew_is_capped ·
    observation_role_delete_does_not_revoke_tokens · terminate_revokes_tokens_leases_and_identity ·
    operator_identities_cannot_use_secrets_or_escalate · rotation_old_credentials_stop_working ·
    no_secret_in_broker_logs_or_responses                                         (13/13 PASS)
ok  github.com/EyalWorkNow/blackbox/services/secretsbroker 10.023s
```
- `make test`: all packages ok.
- `make lint`: clean.
- The prototype's `make vault-it` still passes: `TestOpenBaoBrokeredSecrets` 11/11.

Over-scope probes must return exactly **403**, not just any error code. That way a malformed probe cannot pass as a denial. One probe first returned 400 because of a path-shape problem; its path was fixed, and it now returns 403.

## Adversarial cases covered
- **Agent tries to read the raw secret.** It asks for `kv.read` or `database.creds`, or sends free SQL, a URL field, or a tenant field: these are refused before any identity is requested. An upstream that reflects the bearer is scrubbed.
- **Agent uses another tenant's path.** It tries a capability for another tenant, agent, query or argument set. With a leaked broker token it tries the other tenant's KV and DB creds and another agent's DB creds; with leaked DB credentials it tries `tenant_b.orders`. A misconfigured role tries the other tenant's connection.
- **Agent reuses a revoked token or lease.** Covered cases: a single-use capability replayed; a per-operation token after use (the DB role is dropped); after `Terminate`, an in-flight token, a token unknown to the broker, dynamic credentials and a live session; a stale broker replica; a token from a deleted role after explicit revoke.
- **Agent uses credentials after rotation.** Old DB root password → 28P01. Old bearer → 401 upstream.
- **Agent escalates its policy.** A leaked agent token writes the policy, JWT role or JWT config, creates a token, creates an entity alias, revokes prefixes, renews, mounts, or uses `lookup-self`. The operator identities `lease-admin` and `rotator` try to read secrets or set entity policies or metadata. Forged JWTs are tried with an attacker key, wrong aud/iss, expired or not-yet-valid times, a cross-role token, and `alg:none`.

## Mutation checks (each applied with a script that checks exactly one match, confirmed with `git diff --stat`, then reverted with `git checkout`)
| # | Mutation | Result |
|---|---|---|
| M1 | Authorizer check in `Do` replaced by `if false` | unit: `identity requested 6 times before authorization`; integ: `no capability: 200`, `reused single-use capability: 200`, `other tenant's resource: 200`, … |
| M2 | KV policy path tenant segment → `+` | `OVER-SCOPE not denied by ACL: GET kv/data/tenant-b/billing-token -> 200` (the first attempt hit a PG start-up race, fixed in the Makefile by `pg_isready -h 127.0.0.1`, then re-run) |
| M3 | DB policy path agent+db → `*` | `GET database/creds/tenant-a.agent-2.reporting -> 200` (+2) |
| M4 | `Terminate` skips revoke-accessor | `in-flight broker token still valid after terminate: 200` |
| M5 | `Terminate` skips revoke-prefix | `dynamic credentials of the terminated agent still log in`; `live DB session … survived` |
| M6 | `Terminate` skips entity disable | `unknown token of the terminated identity still mints credentials: 200`; `stale replica after terminate: <nil>` |
| M7 | per-operation `revoke-self` skipped | `dynamic user v-jwt-… still exists after the operation (lease not revoked)` |
| M8 | upstream-body scrub made a no-op | `credential reflected by upstream reached the agent`; `secret value (len 43) leaked into broker logs/responses` (the first variant did not compile because of an unused import, so it was re-run as M8b) |
| M9 | `pg_terminate_backend` removed from revocation statements | `live DB session of the terminated agent survived` |
| M10 | `token_no_default_policy: false` | `GET auth/token/lookup-self -> 200`, `POST auth/token/renew-self -> 200` |
| M11 | `allowed_parameters` removed from the lease-admin entity path | `OPERATOR OVER-SCOPE not denied by ACL: POST identity/entity/id/… -> 204` (×2: policies, metadata) |
| M12 | `Workload.Validate` returns nil | `accepted {… Tenant:tenant-a/../tenant-b …}`, `accepted {… Tenant:* …}`, `accepted {… DB:{{identity.entity.id}} …}` … (the first variant rejected everything and was not a valid mutation; re-run as M12b) |
| M13 | Resource argument hash without length framing | `argument boundaries not bound into the resource` |

**Not mutation-tested:**
- the `withToken` re-check of the kill flag after login (a race between Terminate and an op that is mid-login; no deterministic test);
- `CheckRedirect` disabling redirects (no redirecting upstream in the test);
- JWT `bound_issuer`/`bound_audiences` individually. They are covered by the forged-token cases, but the config was not mutated.

## Changes to existing files
- `Makefile`: new `secrets-broker-it` target. The existing `vault-it` is unchanged.
- `docs/security/secrets-architecture.md`: O2 and the "not covered" line now point to `vault.md`.
- Prototype and its tests are untouched.

## Open findings
- **F1 (Med):** the `IdentitySource` signs any valid workload the broker asks for. A compromised broker can therefore get JWTs for every agent it serves. The issuer must bind each JWT to a capability it has just verified (Supervisor side). **Update 2026-11-30:** addressed on branch `sec/vault-capability-binding` (IMPLEMENTED · UNIT_TESTED · INTEGRATION_TESTED · ADVERSARIAL_TESTED, not yet AI_REVIEWED); see `VAULT-F1.md` and `docs/security/vault.md` §9.
- **F2 (Low):** redaction is exact-value only (encoded reflections pass).
- **F3 (Low):** entity disable only covers scopes that have logged in at least once. A terminated agent id must never be reused.
- **F4 (Info):** OpenBao JWT auth has no `jti` replay protection inside the 60 s JWT lifetime.
- Still open from secrets-architecture.md §11: O3 audit-device content, O4 ledger kinds, O5 Network broker, O7 shared capability store. TLS everywhere, namespaces combined with JWT templating, and HA are also untested.

## AI review round 1 (PR #18 @ ecec88f) → fixes (2026-11-30)
Finding-by-finding table: `docs/security/vault.md` §6. The policies, roles, provisioning and rotation now ship as product code (`bao/*.hcl`, `provision.go`, `rotate.go`), and the integration test uses only that code.

### Observed output (verbatim, clean tree)
```
broker_bao_test.go:448: 26 over-scope probes denied; positive controls allowed
broker_bao_test.go:530: renew requested 3600s, granted 6s (max_ttl 6s)
broker_bao_test.go:554: OBSERVED: creds with a token whose JWT role was deleted -> HTTP 200
broker_bao_test.go:596: terminate completed in 57ms
broker_bao_test.go:656: OBSERVED: login for a disabled entity is refused (jwt login refused)
broker_bao_test.go:719: old root password after rotate-root: SQLSTATE 28P01
broker_bao_test.go:765: checked 31 secret values against 6901 bytes of broker logs+responses: 10 allow, 12 deny
--- PASS: TestOpenBaoSecretsBroker (7.09s)        14/14 subtests (new: terminate_covers_scope_that_never_logged_in)
ok  github.com/EyalWorkNow/blackbox/services/secretsbroker 8.119s
unit: TestNewRejectsUnsafeConfig, TestOpenBaoRedirectNotFollowed, TestUpstreamClientHardening, TestScrubBeforeTruncation,
      TestTerminateKeepsFailedAccessorsAndWithholdsResult, TestBrokerValidatesNamesBeforeVault (+5 existing) — all PASS
```
`make lint` is clean, `make test` passes for all 8 packages, and the prototype `make vault-it` passes.

### Mutations (same harness: one exact match, `git diff --stat` shown, reverted with `git checkout`)
| # | Mutation | Result |
|---|---|---|
| R1 | lease-admin `allowed_parameters "disabled" = []` | `lease-admin re-enabled a terminated identity: 204`; `unknown token … still mints credentials: 200`; `stale replica after terminate: <nil>` |
| R2 | Terminate revoke-accessor loop removed | `in-flight broker token still valid after terminate: 200` (checked before the op is unblocked) |
| R3 | shipped `bao/agent-op.hcl` KV tenant template → `+` | `OVER-SCOPE not denied by ACL: GET kv/data/tenant-b/billing-token -> 200` (shows the shipped file is what is tested) |
| R4a | `Validate` removed from `withToken` | `identity requested 1 times for an invalid workload` |
| R4b | `Validate` removed from `Terminate` | `Terminate: unit: no identity` (reached the identity source instead of `ErrBadWorkload`) |
| R4c | registry validation removed from `New` | `tenant with traversal / agent wildcard / db alias with slash / secret name template / http target missing: got <nil>, want ErrConfig` |
| R5a | `CheckRedirect` removed | `redirect followed: sink received 1 request(s) carrying the vault token` |
| R5b | https requirement removed | `plain http OpenBao: got <nil>`, `plain http upstream: got <nil>` (the first variant did not compile because of an unused variable, so it was re-run) |
| R6 | Terminate drops every accessor, including failed ones | `failed accessor dropped from Outstanding: []` |
| R7 | Provision does not create the entity alias | `never-used scope of a terminated agent still mints credentials: 200`; `stale replica after terminate: <nil>` |
| R8 | kill re-check after the operation removed | `result of an op that finished after terminate was returned: <nil>` |
| R9a | `Proxy = nil` removed | `upstream transport may use an environment proxy` (a structural check, see below) |
| R9b | truncation before scrub | `partial secret leaked at the truncation boundary (len 65536, tail "AAbbcanary-f")` |
| R10 | lease-admin regains renew + update-by-name | `lease-admin can create/update entities by name: 200`; `POST sys/leases/renew -> 400` (no longer 403) |

Found while fixing (not in the review):
- Updating an entity by name creates a missing entity, so lease-admin now uses read-by-name plus update-by-id.
- The rotator's generalized KV path allows overwriting any tenant secret. This is accepted and documented (integrity/DoS, not disclosure).

**Not done / limits (also in vault.md §3):**
- Per-tenant operator identities.
- `token_num_uses` and `token_bound_cidrs`, with reasons given in vault.md.
- The proxy protection has only a structural test: Go ignores proxies for loopback, so a behavioural test is not possible locally.
- The kill flag is in memory; the durable kill is the disabled entity.
- F1 (issuer binds the JWT to a capability) is still open.

## AI review round 2 (PR #18 @ e1bf9de) → fixes (2026-11-30)
Finding table: `docs/security/vault.md` §7.

### Observed output (verbatim, clean tree)
```
broker_bao_test.go:219: provision ran twice: ok (registry includes two HTTP targets sharing one secret)
broker_bao_test.go:459: 26 over-scope probes denied; positive controls allowed
broker_bao_test.go:673: OBSERVED: login for a disabled entity is refused (jwt login refused)
broker_bao_test.go:703: terminate refused: entity tenant-a.agent-y.db.reporting does not hold alias tenant-a/agent-y/db/reporting on the jwt mount
broker_bao_test.go:767: old root password after rotate-root: SQLSTATE 28P01
--- PASS: TestOpenBaoSecretsBroker (7.09s)     15/15 subtests (new: terminate_refuses_entity_without_the_scope_alias)
ok  github.com/EyalWorkNow/blackbox/services/secretsbroker 8.119s
```
- Unit tests: 13 PASS. New: `TestProvisionAndRotatorTransport` and `TestRotatorPolicyIsPerSecret`; `TestNewRejectsUnsafeConfig` gains DSN and jwt-accessor cases.
- `make lint` is clean, `make test` passes for 8/8 packages, and `make vault-it` passes.

### Mutations
| # | Mutation | Result |
|---|---|---|
| S1a | entity read-before-create removed | `provision re-run: … err entity tenant-a.agent-1.db.reporting: no id` |
| S1b | kv mount always created | `provision re-run: … err POST sys/mounts/kv: HTTP 400` |
| S1c | scope de-duplication removed | `entities disabled: [… kv.billing-token … kv.billing-token]` |
| S2 | rotator KV path → `kv/data/+/+` | `OPERATOR OVER-SCOPE not denied by ACL: POST kv/data/tenant-a/other-secret -> 200` |
| S3b | Terminate alias check skipped | `terminate reported <nil> for an entity that does not hold the scope's alias` (the first variant, S3, could not trigger and **survived**; re-run as S3b) |
| S4a | Provision uses the caller's client unwrapped | `redirect followed by Provision/Rotator: 6 request(s) reached the redirect target` |
| S4b | Rotator https check removed | `Rotator over http: Post "http://bao.internal/v1/auth/jwt/login": …` |
| S5 | `ALTER DEFAULT PRIVILEGES` removed | `table created after provisioning not readable: … (SQLSTATE 42501)` |
| S6 | DSN check in `New` disabled | `DB sslmode=disable / require / missing / key=value DSN: got <nil>, want ErrConfig` |
| S7 | any sslmode accepted | `DB sslmode=disable: got <nil>`; `Provision DB connection without verify-full: …` |
| S8 | Provision foreign-alias check removed | `provision with a pre-existing foreign alias: <nil>` |

**Limits** (vault.md §3):
- Default privileges cover only tables created by the role that ran the tenant SQL.
- `Provision` adds scopes but never removes them.
- Operator identities are still global, not per tenant.
- F1 is still open.

## AI review round 3 (PR #18 @ 5f41ff4) → fixes (2026-11-30)
Finding table: `docs/security/vault.md` §8.

### Observed output (verbatim, clean tree)
```
refused (preset token_period on the agent-op JWT role): auth/jwt/role/agent-op differs from its expected definition in [token_period]
refused (groups_claim preset on lease-admin): auth/jwt/role/lease-admin differs from its expected definition in [groups_claim]
refused (renew statements preset on a DB role): database/roles/tenant-a.agent-1.reporting differs from its expected definition in [renew_statements]
refused (extra policy on an agent entity): entity tenant-a.agent-1.db.reporting carries policies [rotator] / groups []; …
refused (agent entity in a group): entity tenant-a.agent-1.db.reporting carries policies [] / groups [<id>]; …
refused (disabled entity still in the registry): entity tenant-a.agent-1.db.reporting is disabled (terminated agent still in the registry)
refused (allowed_roles=* on a DB connection): database/config/tenant-a differs from its expected definition
refused (extra ACL policy): unexpected ACL policy "evil" present
refused (extra JWT role): unexpected JWT role "evil" present
refused (extra DB role): unexpected database role "tenant-a.evil.reporting" present
refused (extra auth mount): unexpected auth mount "userpass/" present
--- PASS: TestOpenBaoSecretsBroker (11.64s)     16/16 subtests (new: provision_refuses_tampered_preexisting_state)
ok  github.com/EyalWorkNow/blackbox/services/secretsbroker 12.665s
```
- Unit tests: 13 PASS, with new DSN cases `sslmode=verify-full&sslmode=disable`, `sslmode=verify-full&ssl=true`, `ssl=true` and a repeated-sslmode Provision URL.
- `make lint` is clean, `make test` passes for 8/8 packages, and `make vault-it` passes.

### Mutations
| # | Mutation | Result |
|---|---|---|
| T1a | query-string layer reduced to `q.Get("sslmode") == "verify-full"` | **survived**: the pgconn layer still rejects (last value `disable` gives no TLS; `ssl=true` gives require, i.e. InsecureSkipVerify) |
| T1b | pgconn TLS layer removed | **survived**: the query-string layer still rejects |
| T1c | both layers removed | `DB sslmode repeated, last disable: got <nil>`; `DB ssl=true after verify-full: got <nil>` |
| T2 | role field comparison off | `preset token_period …: Provision returned <nil>`; also groups_claim and renew_statements |
| T3 | entity policies/groups check off | `extra policy on an agent entity: … <nil>`; `agent entity in a group: … <nil>` |
| T4 | disabled-entity check off | `disabled entity still in the registry: … <nil>` |
| T5 | DB connection read-back off | `allowed_roles=* on a DB connection: … <nil>` |
| T6 | unexpected-object check off | `extra ACL policy / extra JWT role / extra DB role: … <nil>` |
| T7 | unexpected auth mount check off | `extra auth mount: Provision returned <nil>` |

T1a and T1b show defence in depth: removing one DSN layer alone does not open the hole.

**Not mutation-tested:** the JWT auth-config read-back. Provision rewrites that config in full every run, so a tamper of the checked fields is repaired before the read-back; there is no killing test, and this is documented in vault.md §3.

personal-data pre-commit check: clean
