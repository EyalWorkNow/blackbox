# Secrets Broker on OpenBao: guarantees and limits (VAULT track)

- Status: **IMPLEMENTED · UNIT_TESTED · INTEGRATION_TESTED · ADVERSARIAL_TESTED** (local OpenBao 2.7.3 + PostgreSQL 18.7) for the scope in §2 only. AI-authored. **Not AI_REVIEWED, not HUMAN_REVIEWED, not SECURITY_APPROVED.** Backend choice is still PROPOSED (ADR-0007).
- Code: `services/secretsbroker/` (`broker.go`, `identity.go`, `bao.go`). Tests: `broker_test.go` (unit, `make test`) and `broker_bao_test.go` (build tag `vault`, `make secrets-broker-it`).
- Design background: `docs/security/secrets-architecture.md` (tiers, capability fields, ledger wiring). Evidence: `docs/work/evidence/VAULT.md`.

## 1. What changed from the prototype (`prototypes/vault`)
| Prototype | Product package |
|---|---|
| AppRole with a static secret-id held by the broker | **JWT workload identity**: per operation, the `IdentitySource` (the Security Supervisor in production) issues an EdDSA JWT with a 60 s lifetime for one `(tenant, agent, scope)`. The broker exchanges it at `auth/jwt/login`. The broker holds no static vault credential and no signing key. |
| One namespace per tenant, with a static policy per role | One ACL policy `agent-op`, **templated on entity-alias metadata** (`tenant`, `agent`, `db` or `kv`, from signed claims). A token can reach exactly one path: `database/creds/<tenant>.<agent>.<db>` or `kv/data/<tenant>/<secret>`. Per-tenant namespaces remain the second layer described in secrets-architecture.md §7, but they are not exercised by this test. |
| Transit sign | **db.query** (dynamic PostgreSQL credentials, allow-listed SQL) and **http.call** (bearer token from KV injected into a request to a fixed destination). Only results are returned. |
| Ed25519 capability checked inside the broker | `Authorizer` interface `Verify(capability, operation, resource) error`, the hook for the Supervisor (`supervisor/core`, not imported). The test implementation uses single-use grants. |
| Revocation: kill flag + secret-id destroy + accessor revoke | Per-operation `revoke-self` (this revokes the credential lease too). `Terminate` = kill flag + revoke-accessor + `revoke-prefix` of the agent's DB lease roles + **entity disable**, run as a `lease-admin` identity. |

## 2. Guarantees (each backed by a test that fails when the protection is removed; see the evidence file)
| ID | Guarantee | Enforced by | Test (subtest of `TestOpenBaoSecretsBroker` unless unit) |
|---|---|---|---|
| G1 | No operation returns a stored secret. The request cannot carry SQL, URLs, vault paths or tenant ids. | closed op set; registry-only targets; `DisallowUnknownFields` | unit `TestDeniedBeforeIdentity` (kv.read, database.creds, free SQL), `TestHandlerRejectsUnknownFields`; `capability_is_required_and_bound` |
| G2 | Every operation requires a capability that the `Authorizer` accepts for exactly that operation and resource (tenant, agent, target, query, argument hash). The check runs before any identity is requested or the vault is contacted. | `Do` | unit `TestDeniedBeforeIdentity` (identity calls = 0); integ `capability_is_required_and_bound` (none, reused, other query/args/tenant/agent) |
| G3 | The broker's vault token reaches one secret of one agent of one tenant. Even a leaked token cannot read other tenants, other agents, other DB roles, KV from a DB-scoped token, root DB config, or escalate (policies, JWT role/config, token create, entity alias, mounts, leases). | templated ACL + `token_no_default_policy` | `leaked_agent_token_reaches_only_its_one_scope` (26 probes, each must return **403**) |
| G4 | The dynamic DB credential lives only for the operation. The token is revoked after use, its lease is revoked with it, and the PostgreSQL role is dropped. | `withToken` defer `revoke-self`; revocation statements | `db_query_with_dynamic_credentials_revoked_after_use` |
| G5 | Even a leaked dynamic DB credential is bounded by PostgreSQL. It is read-only, reaches only its own tenant schema, and cannot `SET ROLE` to the engine's root or alter itself. | per-tenant reader role, CREATEROLE root without superuser | `leaked_db_credentials_are_bounded_by_postgres` |
| G6 | A misconfigured role cannot use another tenant's DB connection. | `allowed_roles = <tenant>.*` | `misconfigured_role_cannot_use_other_tenant_connection` |
| G7 | Only JWTs signed by the configured issuer key are accepted, with the right `iss`/`aud`, within `exp`/`nbf` (leeway 1 s), and only for the JWT role their `bb_role` claim names. `alg:none` is rejected. | `auth/jwt` config + `bound_claims` | `forged_or_misused_identity_tokens_rejected` |
| G8 | TTLs are enforced. Credentials die at `max_ttl` without any revocation call, and renew cannot exceed `max_ttl`. | database role TTLs | `lease_ttl_expires_and_renew_is_capped` |
| G9 | `Terminate(agent)` stops in-flight broker tokens, tokens the broker does not know about (lost replica or leak), live DB sessions and dynamic credentials. A stale broker replica that never heard of the termination is still refused by OpenBao. Other agents keep working. | revoke-accessor; revoke-prefix + `pg_terminate_backend` in the revocation statements; entity `disabled=true` | `terminate_revokes_tokens_leases_and_identity` |
| G10 | Operator identities are least privilege. `lease-admin` can revoke and disable but cannot read secrets, mint credentials, set entity policies or metadata (`allowed_parameters`), or write policies. `rotator` can rotate but cannot read. | ACL policies | `operator_identities_cannot_use_secrets_or_escalate` |
| G11 | Rotation retires old credentials. After `rotate-root` the old DB root password fails (28P01) and the password is never returned on config read. After the KV bearer rotates, the broker uses the new value and the old one is rejected upstream. | OpenBao database engine; rotator identity | `rotation_old_credentials_stop_working` |
| G12 | No secret value reaches broker logs or agent responses. This covers canaries, the root token, DB root passwords, dynamic passwords, vault tokens and JWTs, and includes an upstream that reflects the bearer. | allow-listed log fields; exact-value scrub of upstream body | `http_call_injects_bearer_and_never_returns_it`, `no_secret_in_broker_logs_or_responses` |

**Root token separation.** The root token appears only in the test's `bootstrap()` (provisioning). The other uses are marked `PROVISIONING`/`OBSERVE`/`MISCONFIGURATION` steps of the test. `Config` has no token field, and no broker code path accepts one.

## 3. Limits (what is NOT guaranteed)
- **D1 (observed, re-checked every run): deleting a JWT role does not revoke tokens already issued from it.** The token still mints DB credentials (HTTP 200) until it is revoked explicitly. Removing an agent therefore always means `Terminate`, never role deletion (`observation_role_delete_does_not_revoke_tokens`).
- **In-flight window:** an operation already past the vault step when `Terminate` runs may complete (the upstream call in the test completes). Bounded by the operation timeout (10 s).
- **Exact-value redaction only:** if the upstream reflects an *encoded* form of the bearer (base64, URL-encoding, split across chunks), it is not scrubbed. The Network broker (O5) should hold an allow-list of response fields.
- **Entity disable is coarse and permanent per subject:** a terminated agent id must not be reused. If an agent has never logged in for a scope, no entity exists to disable. A later login for that scope would then create an enabled entity, which only the broker kill flag and the issuer refusing to sign would block.
- **The issuer is trusted.** Whoever can obtain JWTs from the `IdentitySource` can act as any workload the issuer will sign. In production the Supervisor must mint a JWT only for an operation it has just authorized (bind the JWT to the capability). That binding is not implemented here (open finding F1).
- **JWT replay within its lifetime:** OpenBao's JWT auth does not enforce `jti` single use. A JWT stolen inside its 60 s lifetime can log in again. JWTs never leave broker memory.
- **Capability state is per broker process** (the test `Authorizer` is in-memory). Single-use across replicas needs the Supervisor's shared store (O7).
- **Not covered:** TLS on any link (test uses loopback HTTP, `sslmode=disable`), per-tenant namespaces combined with JWT templating, HA/replication, audit-device content (O3), ledger wiring of revocations and rotations (O4), restore resurrection (V12), and performance.

## 4. What a compromised broker can do
The broker is a high-value component. If its process is fully compromised, an attacker:
- **can** obtain, for as long as the compromise lasts, any workload JWT the issuer will sign for it. With those it can read every secret and mint DB credentials for every agent registered to that broker, across every tenant that broker serves. Per-tenant broker deployments and issuer-side binding of JWTs to authorized capabilities (F1) are what narrow this.
- **can** use the `lease-admin` identity to revoke tokens and disable entities. This is denial of service, not disclosure.
- **cannot** change policies, JWT config or roles, mint root or orphan tokens, read DB root passwords, attach policies to entities, or escape the per-tenant PostgreSQL reader role (G3, G5, G10).
- **cannot** keep access after its identity is cut off at the issuer and its entities are disabled. Tokens last at most 120 s and DB leases at most 120 s.

## 5. OpenBao vs HashiCorp Vault licensing note
OpenBao is a Linux Foundation fork of Vault 1.14, licensed **MPL-2.0**. It was chosen because we may need to bundle or host the backend (ADR-0007). HashiCorp Vault ≥ 1.15 is under the **Business Source License 1.1** with an Additional Use Grant that restricts competitive hosted or embedded offerings. The APIs used here (JWT auth, database engine, KV v2, identity, leases) are API-compatible with Vault in our tests' usage. This is an engineering note, **not a legal conclusion**. Licence fit for any distribution model needs counsel (OSS-04).
