# Secrets Broker on OpenBao: guarantees and limits (VAULT track)

- Status: **IMPLEMENTED · UNIT_TESTED · INTEGRATION_TESTED · ADVERSARIAL_TESTED** (local OpenBao 2.7.3 + PostgreSQL 18.7) for the scope in §2 only. AI-authored. Independent AI review rounds 1–3 have been answered (§6–§8); the round-3 fixes are not yet re-reviewed. **Not HUMAN_REVIEWED, not SECURITY_APPROVED.** Backend choice is still PROPOSED (ADR-0007).
- **VAULT F1 (2026-11-30): status IMPLEMENTED · UNIT_TESTED · INTEGRATION_TESTED · ADVERSARIAL_TESTED, not AI_REVIEWED.** Every agent-op workload JWT is now bound to a Supervisor capability that the issuer verified and counted itself (§9, G15). Evidence: `docs/work/evidence/VAULT-F1.md`.
- Product code (`services/secretsbroker/`):
  - `broker.go`: Broker, Authorizer hook, Terminate.
  - `identity.go`: Workload, Grant, IdentitySource, Binding, JWT signer (refuses unbound agent-op JWTs).
  - `services/control/internal/brokerauth/`: the Supervisor binding (F1): `Authorizer` (Supervisor Verifier in the broker) and `Issuer` (capability-verifying workload-identity issuer). Migration `0201_supervisor_identity.sql` adds `sup.mint_identity`.
  - `provision.go`: shipped OpenBao and PostgreSQL provisioning.
  - `rotate.go`: Rotator.
  - `bao/*.hcl`, `bao/postgres-tenant.sql`: shipped policies and DB prerequisites, embedded.
- The integration test provisions **only** through `Provision.Run`, `TenantDBSQL`, `JWTRole` and `DBRole`, and it rotates only through `Rotator`. What is tested is what ships.
  - The only test-local OpenBao writes are seeding the KV bearer, one extra short-TTL DB role, and the D1 observation role. All three are marked PROVISIONING.
- Tests: `broker_test.go` and `broker_fake_test.go` (unit, `make test`); `broker_bao_test.go` (build tag `vault`, `make secrets-broker-it`).
- Design background: `docs/security/secrets-architecture.md`. Evidence: `docs/work/evidence/VAULT.md`.

## 1. What changed from the prototype (`prototypes/vault`)
| Prototype | Product package |
|---|---|
| AppRole with a static secret-id held by the broker | **JWT workload identity.** For each operation, the `IdentitySource` (the Security Supervisor in production) issues an EdDSA JWT (60 s) for one `(tenant, agent, scope)`. The broker exchanges it at `auth/jwt/login`. The broker holds no static vault credential and no signing key. |
| Policies written in test code | Shipped `bao/*.hcl` policies plus `Provision.Run`. Entities and aliases are pre-created for every registry scope. |
| One namespace per tenant, static policy per role | One ACL policy `agent-op`, **templated on entity-alias metadata** (`tenant`, `agent`, `db` or `kv`, all from signed claims). Per-tenant namespaces remain the second layer described in secrets-architecture.md §7, but this test does not exercise them. |
| Transit sign | **db.query** (dynamic PostgreSQL credentials, allow-listed SQL) and **http.call** (KV bearer injected into a request to a fixed https destination). Only results are returned. |
| Ed25519 capability checked inside the broker | `Authorizer.Verify(ctx, Grant)`, implemented by `brokerauth.Authorizer` = the Supervisor `Verifier` with `PGEnforcer` (online consume). The `IdentitySource` verifies the same capability again (F1, §9). |
| Revocation: kill flag + secret-id destroy + accessor revoke | Per-operation `revoke-self` (this revokes the lease). `Terminate` = kill flag + revoke-accessor + `revoke-prefix` + disable the pre-created entity of every registry scope, run as `lease-admin`. |
| — | `Rotator`: `RotateDBRoot`, `RotateSecret`, run as the `rotator` identity. |

## 2. Guarantees (each backed by a test that fails when the protection is removed; see the evidence file)
| ID | Guarantee | Enforced by | Test (subtest of `TestOpenBaoSecretsBroker` unless unit) |
|---|---|---|---|
| G1 | No operation returns a stored secret. The request cannot carry SQL, URLs, vault paths or tenant ids. | closed op set; registry-only targets; `DisallowUnknownFields` | unit `TestDeniedBeforeIdentity`, `TestHandlerRejectsUnknownFields`; `capability_is_required_and_bound` |
| G2 | Every operation needs a capability that the `Authorizer` accepts for exactly that operation and resource (tenant, agent, target, query, length-framed argument hash). The check runs before any identity is requested. | `Do` | unit `TestDeniedBeforeIdentity`; `capability_is_required_and_bound` |
| G3 | A DB-scoped broker token reaches **one DB role of one agent of one tenant** (`database/creds/<tenant>.<agent>.<db>`). A KV-scoped token reaches **one secret of one tenant** (`kv/data/<tenant>/<secret>`). The KV path is *not* agent-bound: any agent of that tenant whose registry entry has an HTTP target using the secret can obtain that scope. Even a leaked token cannot reach other tenants, other agents' DB roles, KV from a DB token (or the reverse), or root DB config, and cannot escalate. | templated ACL (`bao/agent-op.hcl`) + `token_no_default_policy` | `leaked_agent_token_reaches_only_its_one_scope` (26 probes, each exactly **403**) |
| G4 | The dynamic DB credential lives only for the operation. The token is revoked after use, its lease is revoked with it, and the PostgreSQL role is dropped. | `withToken` defer `revoke-self`; shipped revocation statements | `db_query_with_dynamic_credentials_revoked_after_use` |
| G5 | Even a leaked dynamic DB credential is bounded by PostgreSQL. It is read-only, reaches only its own tenant schema, and cannot `SET ROLE` to the engine root. | `bao/postgres-tenant.sql` | `leaked_db_credentials_are_bounded_by_postgres` |
| G6 | A misconfigured role cannot use another tenant's DB connection. | `allowed_roles = <tenant>.*` | `misconfigured_role_cannot_use_other_tenant_connection` |
| G7 | Only JWTs from the configured issuer key are accepted, with the right iss/aud/exp/nbf and the right `bb_role`. `alg:none` is rejected. | `Provision` jwt config + `JWTRole` | `forged_or_misused_identity_tokens_rejected` |
| G8 | TTLs are enforced. Credentials die at `max_ttl` without any revocation call, and renew cannot exceed `max_ttl`. | `DBRole` TTLs | `lease_ttl_expires_and_renew_is_capped` (renew is called by root to OBSERVE; no broker identity can renew) |
| G9 | `Terminate(agent)` covers all of the following. | revoke-accessor; revoke-prefix + `pg_terminate_backend`; disable entities pre-created by `Provision`; kill re-check in `Do` | `terminate_revokes_tokens_leases_and_identity`, `terminate_covers_scope_that_never_logged_in`, unit `TestTerminateKeepsFailedAccessorsAndWithholdsResult` |
| | (a) An in-flight broker token is revoked. This is checked *before* the operation finishes. | | |
| | (b) Tokens unknown to the broker stop working, and so do live DB sessions and dynamic credentials. | | |
| | (c) The entity `Provision` pre-created for each registry scope is disabled, but only after `Terminate` has checked that it holds that scope's alias on the jwt mount; if it does not, `Terminate` returns an error. What the test shows:<br>- agent-z (never logged in): a later login is refused;<br>- agent-k: an existing token of a disabled entity can no longer mint credentials;<br>- agent-y (alias on an auto-created entity): `Terminate` fails instead of reporting success. | | `terminate_refuses_entity_without_the_scope_alias` |
| | (d) A stale broker replica is refused. | | |
| | (e) The result of an operation that finishes after termination is withheld. | | |
| | (f) Accessors whose revocation failed stay in `Outstanding` for retry, and `Terminate` returns an error. | | |
| | (g) `lease-admin` cannot re-enable the identity. | | |
| G10 | Operator identities are least privilege. `lease-admin` can revoke accessors, revoke `database/creds/*` lease prefixes, read entities by name, and set `disabled=true` by entity id. It cannot re-enable, create entities, set entity policies or metadata, read secrets, mint credentials, renew, look up entities, or write policies. `rotator` can rotate DB roots and overwrite **exactly the registry KV secrets** (one path per secret, generated by `Provision`; no wildcard). It cannot read, delete or destroy secrets, and cannot write any other path. | `bao/lease-admin.hcl`, `bao/rotator.hcl` | `operator_identities_cannot_use_secrets_or_escalate` |
| G11 | Rotation retires old credentials. After `Rotator.RotateDBRoot` the old root password fails (28P01) and is never returned on config read. After `Rotator.RotateSecret`, the broker uses the new bearer and the old one is rejected upstream. | `rotate.go` | `rotation_old_credentials_stop_working` |
| G12 | No secret value reaches broker logs or agent responses, including when an upstream reflects the bearer and when the bearer straddles the 64 KiB response limit. | allow-listed log fields; scrub **before** truncation | `http_call_injects_bearer_and_never_returns_it`, `no_secret_in_broker_logs_or_responses`, unit `TestScrubBeforeTruncation` |
| G13 | Transport hygiene. `New`, `Provision.Run` and `Rotator` each refuse `http://` OpenBao URLs, and `New` also refuses `http://` upstream URLs, unless `AllowInsecureTransport` is set (dev/test). DB DSNs (broker) and DB connection URLs (`Provision`) must contain `sslmode=verify-full` exactly once and no `ssl=` key. pgx keeps the *last* repeated value and maps `ssl=true` to `require`. In addition, `pgconn.ParseConfig` must yield a TLS config with verification on, a `ServerName`, and no plaintext fallback. These two layers are independent. Both rules are relaxed only when the same flag is set. The broker's OpenBao and upstream clients, and the clients used by `Provision` and `Rotator`, never follow redirects; caller-supplied clients are wrapped. This matters because Go would resend `X-Vault-Token` to the redirect target. `LoginJWT`/`Call` use whatever client they are given. The upstream transport ignores environment proxies. Invalid registry names are refused in `New`, `withToken`, `Terminate` and `Provision`. | `New`, `noRedirects`, `checkURL`, `checkDSN`, `Validate` | unit `TestNewRejectsUnsafeConfig`, `TestOpenBaoRedirectNotFollowed`, `TestUpstreamClientHardening`, `TestProvisionAndRotatorTransport`, `TestBrokerValidatesNamesBeforeVault` |
| G15 | **(F1, revised after review round 1)** Agent-op JWTs are verified by OpenBao on their **own auth mount** `auth/jwt-agent`, whose only validation key is held by the capability-verifying issuer process (`cmd/bbidissuer`, `brokerauth.Issuer`). Operator identities (`lease-admin`, `rotator`) use `auth/jwt` with a **different** key; `Provision` refuses equal keys. So whoever holds the operator key (the rotator, the lease-admin signer) cannot produce an agent-op JWT OpenBao accepts (tested by OpenBao). The issuer signs only after it verified a Supervisor capability for exactly the brokered operation and resource, and only for the workload that resource names. The resource *is* the vault scope (`<tenant>/<agent>/db/<alias>/<query>#h` or `<tenant>/<agent>/kv/<secret>/<target>#h`), so a JWT for capability C carries claims for C's scope only, and OpenBao's templated ACL confines it there even when replayed directly to OpenBao. `sup.mint_identity` pairs each JWT with **one** use consumed by the role bound as `secrets-broker`, for **exactly** the same resource, that has no JWT yet (atomic under the capability row lock), and re-checks revocation, kill and expiry on the database clock. JWT `exp` ≤ min(now + 60 s, capability expiry); TTL > 60 s is refused in code. | `brokerauth.Issuer`, `ListenUnix` (peer uid), `sup.mint_identity`, `secretsbroker.AgentClaims`, `Provision` (two mounts), `JWTRole(agent-db/agent-kv)` | `brokerauth` `TestOpenBaoF1CapabilityBoundIdentity` (14 subtests); unit `TestAgentClaimsBinding`, `TestJWTIssuerOperatorOnly`, `TestParseResourceStrict`, `TestProvisionAndRotatorTransport`, `brokerauth` unit tests; `forged_or_misused_identity_tokens_rejected` (8 binding/key cases) |
| G14 | `Provision.Run` is idempotent, and it **never trusts pre-existing state**. It refuses (returns an error) instead of repairing in all of these cases: | `provision.go` | `provision_refuses_tampered_preexisting_state` (11 tamper cases, each refused, then reverted and re-provisioned); provision runs twice with a shared-secret registry; `terminate_refuses_entity_without_the_scope_alias` |
| | - A JWT role or DB role differs, in any field, from a reference role written from the same definition at a scratch name. This catches leftovers of partial updates such as `token_period`, `groups_claim` and `renew_statements`. | | |
| | - A DB connection's plugin, `connection_url`, username, `allowed_roles` or root-rotation statements differ. The connection is never overwritten, so a rotated root password is kept. | | |
| | - A scope's entity carries policies or groups, or is disabled. | | |
| | - A scope's alias is bound to another entity. | | |
| | - An auth mount other than `token/` and `jwt/` exists, an ACL policy other than `default`, `root` and the three shipped ones exists, a JWT role other than the three shipped ones exists, or a DB role outside the registry exists. | | |
| | Scopes are de-duplicated. ACL policies and the JWT auth config are complete documents, so they are rewritten in full; the config is also read back. | | |

**Root token separation.** `Provision` receives the provisioning token. `Config` has no token field, and no broker code path accepts one.

## 3. Limits (what is NOT guaranteed)
- **D1 (observed, re-checked every run): deleting a JWT role does not revoke tokens already issued from it.** Removing an agent always means `Terminate`, never role deletion.
- **In-flight side effects:** an operation already past the vault step when `Terminate` runs may still reach its target. The query runs, or the upstream call is made. Only its result is withheld. The window is bounded by the operation timeout (10 s).
- **Exact-value redaction only:** encoded reflections of the bearer (base64, URL-encoding) are not scrubbed.
- **Termination is permanent per agent id and depends on provisioning.** Only scopes provisioned by `Provision` have a pre-created entity. `Terminate` fails loudly when an entity is missing; it does not skip it. The kill flag is in memory per replica, and the durable kill is the disabled entity. Re-enabling needs the provisioning token. A restarted agent gets a new id.
- **F1 residuals.** The issuer process is trusted: it holds the agent JWT key and its own database role. Whoever controls the *issuer* can sign any agent workload. F1 removed the broker's (and the operator key holder's) power to choose the workload, not the issuer's.
  - **What OpenBao itself checks** on an agent-op JWT: signature by the agent mount key, `iss`, `aud`, time, `bb_role` = the role, `bb_op` = the role's operation (`agent-db` → db.query, `agent-kv` → http.call), presence of the `db` (or `kv`) claim, and a `bb_cap` of *shape* `*-*-*-*-*` (glob only: `----` would pass). It does not check that the capability exists, is unrevoked or matches `bb_resource`/`bb_tenant_id`; those claims are informational (audit). The independent guarantee rests on the key separation; the claim checks are shape checks.
  - The broker sees every capability an agent hands it. A compromised broker can spend such a capability itself (once per use, for the exact resource it consumes) instead of performing the agent's operation. With a prefix capability it chooses which resource under the prefix it consumes.
  - Scope granularity at OpenBao is the vault scope (one DB role, one KV secret), not the query. A JWT minted for `db.query count_orders` yields DB credentials that can run *any* read-only SQL the tenant reader role allows; query and argument binding is enforced by the broker only.
  - **JWT replay within its lifetime** (≤ 60 s, enforced in code, and ≤ the capability's expiry) is not prevented by OpenBao (no `jti` enforcement in its JWT auth; observed: two logins with one JWT both succeed). Each replayed login reaches only the same capability's scope. Lowering the TTL further is a human decision.
  - A capability revoked or killed **after** the JWT was minted does not revoke the vault token: the token lives until the operation's `revoke-self` or its 60 s TTL. `Terminate` (kill flag + accessor revoke) is the in-flight stop.
  - **`lease-admin` is not capability-bound.** The issuer process signs it with the operator key when configured (`Issuer.Ops`), rate-limited (default 6 per minute) and logged. Its token is global for its ≤ 60 s life: it can revoke any `database/creds/*` lease and disable any agent entity, i.e. **cross-tenant, persistent denial of service** (a disabled entity stays disabled until re-provisioned). A compromised broker can obtain it within the rate limit. Requiring a Supervisor capability for `Terminate` needs a new operation in the closed vocabulary and is left as a human decision. Rotator identities are never signed by `brokerauth.Issuer`; the operator key holder (rotator) can sign lease-admin JWTs.
  - If signing fails **after** the mint (the capability expired in the moment between, or `crypto/rand` failed), that consumed use has no JWT. Configuration errors (key, TTL) are checked before the mint.
  - **Process boundary (deployment, review round 2).** The issuer (`cmd/bbidissuer`) and the broker run as **different OS users**; equal uids are refused unless `BLACKBOX_IDISSUER_ALLOW_SAME_UID=dev-only` (refused in production), and broker uid 0 is always refused. The socket's directory is owned by the issuer with no access for others (checked); the socket is `0660` with group `BLACKBOX_IDISSUER_SOCKET_GROUP` (both issuer and broker are members); every connection is checked for the broker uid, and the broker checks that the server is the configured issuer uid (`SocketIdentity.IssuerUID`). The agent key file must be `0600` and owned by the issuer user, so the OS keeps it from the broker. A stale socket is replaced only if it is ours and nobody listens. Tested across real users in a Linux container (`make brokerauth-two-uid-it`): broker gets a JWT and gets `permission denied` on the key; an outsider not in the group gets `connect: permission denied`; an outsider in the group is dropped by the peer-uid check; a broker expecting another issuer uid refuses the server. On one host user (the OpenBao integration test) only the mechanism is exercised.
  - No device binding: the claims carry no device field (removed in review round 1).
- **Operator identities are global, not per tenant.**
  - `lease-admin` may revoke any `database/creds/*` lease (denial of service across tenants).
  - `rotator` may rotate any tenant's DB root and overwrite any tenant's *registry* KV secret. That is an integrity and denial-of-service risk, not a disclosure.
  - Per-tenant operator identities would need templating on operator metadata and are not done.
- **`token_num_uses` and `token_bound_cidrs` are not set** on `agent-op` tokens.
  - num_uses: each operation needs 2–3 requests. A limit would also revoke the token, and with it the lease, as soon as it is exhausted mid-operation. It needs per-operation tuning.
  - bound_cidrs: in the test topology the broker's source address is a Docker gateway, not a stable address.
  - Both are worth revisiting in a fixed deployment topology.
- **Default privileges cover only tables created by the role that ran the tenant SQL.** Tables created by any other role need an explicit grant to `<schema>_reader`.
- **`Provision` with a changed registry** adds new scopes. It does not delete scopes, roles or entities removed from the registry; a stale DB role then makes it fail with "unexpected database role". Removing an agent means `Terminate` and then removing its role. A changed TTL in a role definition also makes it fail ("differs"): definition changes need an explicit migration (delete the role, re-run).
- **Provision does not repair tampering.** It fails, and an operator must remove the tampered object.
  - Exceptions: ACL policies and the JWT auth config are rewritten in full on every run. The config read-back is a sanity check with no killing test, because the full rewrite already removes a tamper of the checked fields.
- **Provision's scope:** it checks only what it manages, plus auth mounts, ACL policies, JWT roles and DB roles. It does not inspect other secret mounts, identity groups that are not attached to a scope entity, or audit devices.
- **Capability use counts** are now in PostgreSQL (`sup.consume` for the broker, `sup.mint_identity` for the issuer), shared by replicas. The `grantAuthorizer` in `secretsbroker` tests remains an in-memory test double.
- **Not covered:** TLS in the test (`AllowInsecureTransport` on loopback, `sslmode=disable`), per-tenant namespaces combined with JWT templating, HA, audit-device content (O3), ledger wiring of revocation and rotation (O4), restore resurrection (V12), and performance.

## 4. What a compromised broker can do
- **Can (after F1):** spend each capability an agent hands it, once, for that capability's vault scope (it may run other read-only SQL with those DB credentials, or call the target with the KV bearer). It can also replay that one JWT to OpenBao within its lifetime.
- **Cannot (after F1, tested):** obtain a JWT for an agent, scope or tenant for which it holds no valid, unconsumed-at-the-issuer capability; substitute one agent's capability for another agent's workload; widen a capability's scope; mint more JWTs than uses it consumed; use a revoked, killed, expired or stale-policy capability; use a capability of another tenant.
- **Before F1 (historical):** it could obtain JWTs for every agent registered to it, across the tenants it served (regression test `f1_compromised_broker_cannot_mint_identity_without_capability`, failing on main at 42c0448).
- **Can:** use `lease-admin` to revoke leases and disable identities. This is denial of service, not disclosure.
- **Cannot:** change policies, JWT config or roles; mint tokens; read DB root passwords; re-enable or create entities; attach policies to entities; or escape the PostgreSQL reader role.
- **Cannot:** keep access after the issuer stops signing for it. Tokens and leases last at most 120 s.

## 5. OpenBao vs HashiCorp Vault licensing note
OpenBao (Linux Foundation fork of Vault 1.14) is **MPL-2.0**. It was chosen because we may bundle or host the backend. HashiCorp Vault ≥ 1.15 is **BSL 1.1**, with an Additional Use Grant that restricts competitive hosted or embedded offerings. The APIs used here are, as far as these tests go, API-compatible with Vault. This is an engineering note, **not a legal conclusion** (OSS-04, counsel).

## 6. Independent AI review round 1 (PR #18 @ ecec88f) → fixes
| # | Finding | Fix | Test / mutation |
|---|---|---|---|
| 1 Med | `allowed_parameters {"disabled"=[]}` allowed `disabled=false` (re-enable) | `[true]`, by entity id only | re-enable probe → 403 (R1) |
| 2 Med | G9 did not prove revoke-accessor (the op's own revoke-self ran first) | accessor checked before unblocking | R2 |
| 3 Med | policies and roles existed only in test code | shipped `bao/*.hcl`, `Provision`, `Rotator`; test uses them | R3 (mutating the shipped HCL fails the test) |
| 4 Med | `Validate` not called on broker paths | `New`, `withToken`, `Terminate` | R4a–c |
| 5 Low/Med | redirects followed; http allowed | `noRedirects`; https unless `AllowInsecureTransport` (named `AllowInsecureHTTP` in round 1) | R5a, R5b |
| 6 Low | failed revocations dropped | kept in `Outstanding` | R6 |
| 7 Low | never-used scopes not disabled | entities pre-created, all scopes disabled | R7 |
| 8 Low | result returned after kill | re-check, withhold | R8 |
| 9 Low | upstream: proxy, truncation before scrub | `Proxy=nil`, scrub before truncate, https | R9a, R9b |
| 10 Low | operator policies broad | lease-admin: renew and lookup removed, no entity create; per-tenant scoping, num_uses and bound_cidrs not done (see §3) | R10 |
| 11 Doc | G3 overstated agent binding for KV | G3 corrected | — |

While fixing #1, the new probes found two more problems:
- Updating an entity by name **creates** a missing entity. lease-admin was therefore moved to read-by-name plus update-by-id; the probe now returns 403.
- The generalized rotator path can overwrite any KV secret. This is kept by design and documented in §3. The probes now check that rotator cannot read, delete or destroy secrets.

## 7. Independent AI review round 2 (PR #18 @ e1bf9de) → fixes
| # | Finding | Fix | Test / mutation |
|---|---|---|---|
| N1 Med | `Provision.Run` one-shot; shared-secret registry broke alias creation | read-before-create everywhere; de-duplicated scopes; foreign alias → error | provision twice with a shared-secret registry; S1a, S1b, S1c, S8 |
| N2 Low/Med | rotator `kv/data/+/+` regression | per-registry-secret paths generated by `Provision`; negative probe restored | S2 |
| N3 Low/Med | Terminate did not check the alias on the named entity | alias (Subject, jwt accessor) verified, otherwise error | `terminate_refuses_entity_without_the_scope_alias`; S3b (the first S3 variant could not trigger, because that entity has no aliases, and survived; it was re-run as S3b) |
| N4 / 5 | `Provision` kept a caller's redirecting client; no https check in `Provision`/`Rotator` | always `noRedirects`; `checkURL` | `TestProvisionAndRotatorTransport`; S4a, S4b |
| 3 | no default privileges for later tables | `ALTER DEFAULT PRIVILEGES` (owner-created tables; limit in §3) | later-table read; S5 |
| 9 | DB DSN TLS not enforced | `sslmode=verify-full` unless `AllowInsecureTransport` | S6, S7 |
| Docs | G13 redirect claim, G9(c) wording | G13 rewritten to name each client; G9(c) states exactly what the test proves | — |

## 8. Independent AI review round 3 (PR #18 @ 5f41ff4) → fixes
| # | Finding | Fix | Test / mutation |
|---|---|---|---|
| N5 Low | `checkDSN` read the first `sslmode` but pgx uses the last; `ssl=true` maps to require | single `sslmode=verify-full`, no `ssl=`; `pgconn.ParseConfig` must give verified TLS and no plaintext fallback; same check for Provision connection URLs | unit DSN cases; T1a/T1b each layer removed alone → still caught by the other (defence in depth); T1c both → fails |
| N6 Low/Med | Provision trusted pre-existing config | reference-role field comparison; DB connection read-back; entity policies/groups/disabled; unexpected auth mounts, policies, JWT roles and DB roles fail | `provision_refuses_tampered_preexisting_state`; T2–T7 |
| Doc | G14 wording | G14 rewritten (above) | — |

## 9. VAULT F1: capability-bound workload identity (2026-11-30, revised after review round 1)
Finding (VAULT evidence, open findings): the `IdentitySource` signed a JWT for any valid workload the broker asked for, so a compromised broker could act as every agent it served.

**Design.** Two enforcement points verify the same Supervisor capability (operation `secret.use`), each with its own database role and binding kind:

| Step | Component (role, binding kind) | What it checks |
|---|---|---|
| 1 | Broker `Do` | channel agent in registry, op, target, registered query, then `Resource(w, r)` |
| 2 | `brokerauth.Authorizer` in the broker (`RoleEnforcer`, bound `secrets-broker`) | Supervisor `Verifier` (tenant issuer key, subject = agent in the resource, operation, policy version, expiry, scope, op digest); then `sup.consume` (atomic use; records use number, exact resource and consuming role) |
| 3 | broker → issuer | `secretsbroker.SocketIdentity` (checks the server's peer uid = issuer uid) → Unix socket of `cmd/bbidissuer`; `brokerauth.Socket.Listen` (dir owned by the issuer, no other access; socket 0660 with the shared group) accepts only the configured broker uid (SO_PEERCRED / LOCAL_PEERCRED) |
| 4 | `brokerauth.Issuer` in `bbidissuer` (`RoleIdentity`, bound `identity`; sole holder of the agent key, file mode 0600 enforced) | `ParseResource` must name exactly the workload the broker asked for (before any online step); Supervisor `Verifier` again; `sup.mint_identity`: all online checks of consume + one unminted use consumed by a `secrets-broker` role for exactly this resource |
| 5 | `secretsbroker.AgentClaims` + `SignJWT` (agent key) | `jti` = `<cap id>.<random>`, `bb_cap`, `bb_tenant_id`, `bb_op`, `bb_resource`, `bb_role`, `tenant`/`agent`/`db`|`kv` from the resource, `iss`, `aud`, `exp` = min(now + TTL ≤ 60 s, capability expiry) |
| 6 | OpenBao `auth/jwt-agent` (roles `agent-db`, `agent-kv`; only the agent key) | signature, iss/aud/time; glob bound claims (shape only, see §3); `claim_mappings` put `tenant/agent/db/kv` into the templated ACL and `cap`/`op` into token metadata |

`auth/jwt` (roles `lease-admin`, `rotator`) has a different key. `secretsbroker.JWTIssuer` signs operator roles only.

**What each counter does (precise).** `sup.consume` counts uses (≤ `max_uses`). `sup.mint_identity` pairs each JWT with one recorded use whose consumer is bound `secrets-broker` and whose resource is identical, so: JWTs ≤ uses consumed by the broker role; a JWT's resource is a resource the broker role consumed; a use consumed by any other enforcement point cannot back a JWT. This does **not** mean "neither component alone can produce a vault token": a compromised broker that holds a capability can consume it and then obtain a JWT for that capability's resource (that is the intended path). What neither the broker nor the operator key holder can do alone is produce a JWT for a resource no capability they hold covers.

**Policies.** The single templated `agent-op` policy is split into `agent-db` (only `database/creds/<tenant>.<agent>.<db>`) and `agent-kv` (only `kv/data/<tenant>/<kv>`), one per JWT role, so a scope claim of the other kind on a token reaches nothing (tested: agent-db token with an extra kv claim → KV 403; agent-kv token with an extra db claim → DB creds 403).

**`sup.consume` behaviour change (0201).** It now also refuses a missing or > 512-character resource (`resource missing or too long`) and records each use. Its only caller is `supervisor.Verifier.Verify`, which already refuses an empty resource or one over 512 bytes (`checkResource`), so no existing enforcement point sees a different result (checked by searching the tree for `Consume(` / `sup.consume` callers: only `PGEnforcer` via the Verifier, and the broker/issuer).

**lease-admin logging.** The limiter is in memory per issuer process and the log goes to the process's stderr; it is not written to the Supervisor audit chain (chains are per tenant and lease-admin is global). Centralised logging of that stream is a deployment item.

**Not changed:** DB roles, `Terminate` logic, `Rotator` logic.
