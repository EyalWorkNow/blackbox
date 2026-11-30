# Integration registry (shared contracts across workstreams)

Owner: chief integration engineer (orchestrator). Baseline: main `42c0448`. Any change to an item below must be
announced in the PR body under "Shared contracts changed" and is checked before merge. After every
security-sensitive merge the affected suites are re-run on the merged main (see §9).

## 1. API contracts
- OpenAPI: `packages/contracts/openapi.yaml`; audit event schema: `packages/contracts/audit-event.schema.json`;
  rules: `packages/contracts/SHARED-CONTRACTS.md` (contract tests: `packages/contracts/contracts_test.go`).
- Control API (`services/control/cmd/control`): `/v1/healthz`, `/v1/me`, `/v1/invitations/redeem`, data-pool routes
  registered via `pool.Service` (`MutatingActions()` is the authoritative list of mutating routes; each must emit an audit action).
- Key-release authority (`services/control/cmd/bbkasdecide`): `POST /v1/kas/capability`, `POST /v1/kas/recheck`,
  `POST /v1/kas/admin-token`, `POST /v1/admin/grants/revoke`, public `GET /jwks`, `GET /.well-known/openid-configuration`.
- New endpoints must be added to `openapi.yaml` in the same PR.

## 2. Database migrations (`services/control/internal/db/migrations`, applied in name order, checksummed, non-superuser owner)
| Number | Owner | Status |
|---|---|---|
| 0001–0006, 0008 | core / DATA-05 / TDF-GW | on main |
| 0007 | (reserved, unused) | — |
| **0009** | A1 `sec/membership-binding` (membership.create ledger) | in PR #33 (A1) |
| **0010** | C `desk/product-completion` (device enrollment, if a schema change is needed) | reserved |
| **0011** | F-anchor `rollback/anchor-wiring` (if needed) | reserved |
| 0100–0103 | POOL | on main |
| **0104–0109** | D `pool/web-ui` (backend additions for the web app/admin console) | reserved |
| 0200 | Supervisor | on main |
| **0201–0205** | A2 `sec/vault-capability-binding` | 0201 `0201_supervisor_identity.sql` used (enforcer_bindings.kind, capability_uses, identities, consume replaced, mint_identity, bind_enforcer_kind); 0202–0205 unused |
Rule: never edit a migration that is on main; add a new one. A migration that changes privileges must update `db.GrantApp`
and the catalog tripwire test in the same PR.

## 3. Authentication flows
- End users: Keycloak OIDC Authorization Code + PKCE (S256), DPoP-bound access tokens (`cnf.jkt`), azp allow-list
  (`BBKD_IDP_CLIENTS`, `BLACKBOX_OIDC_ALLOWED_AZP`). Desktop: system browser + loopback `127.0.0.1/callback`, nonce-framed login line.
- Services: mTLS between gateway ↔ bbkasdecide; KAS trusts only the bbkasdecide capability issuer (ADR-0011).
- Workloads (agents): Supervisor capabilities (Ed25519) → secrets-broker workload JWT. **A2 (`sec/vault-capability-binding`,
  revised after review round 1):** agent-op JWTs are signed only by the issuer process `cmd/bbidissuer` (`brokerauth.Issuer`) after it
  verified the capability and `sup.mint_identity` paired the JWT with one use the broker role consumed for the exact resource.
  OpenBao: agent roles `agent-db`/`agent-kv` on mount `auth/jwt-agent` (only the issuer's key); operator roles `lease-admin`/`rotator`
  on `auth/jwt` (different key; `Provision` refuses equal keys; new field `Provision.AgentKeyPEM`). Broker ↔ issuer: Unix socket,
  peer-uid checked (`secretsbroker.SocketIdentity`, `brokerauth.ListenUnix`). Claims `jti=<cap id>.<rand>`, `bb_cap`, `bb_tenant_id`,
  `bb_op`, `bb_resource`, `exp ≤ min(cap exp, 60 s)`; no `bb_device`. Go API changes: `IdentitySource.Token(ctx, w, Grant)`,
  `Authorizer.Verify(ctx, Grant)`, `Resource(w, r)`, `LoginJWT` picks the mount by role; `JWTIssuer` signs operator roles only.
  New env prefix use: `BLACKBOX_IDISSUER_*` (existing BLACKBOX_ prefix): SOCKET, SOCKET_GROUP, BROKER_UID, AGENT_KEY_FILE,
  OPS_KEY_FILE, PG_DSN, TENANTS_FILE, POLICY_VERSION, ISSUER, ALLOW_SAME_UID (=dev-only; refused in production).
  Deployment contract (review round 2): issuer and broker are different OS users (uid 0 refused); socket dir owned by the
  issuer, no other access; socket 0660 with the shared group; broker sets `SocketIdentity.IssuerUID`. OpenBao policies
  `agent-db` / `agent-kv` replace `agent-op`. `lease-admin` stays unbound (rate-limited, stderr-logged).
- Step-up: `BLACKBOX_REDEEM_STEPUP_*` for invitation redemption.

## 4. Authorization semantics (authoritative boundaries — do not redefine without coordination)
- Key release = `Lifecycle.AccessAllowedAs(tenant, issuer, subject, asset, membership, action)` AND online ledger facts
  (`ledgerPermits`): exactly one matching `grant.create`/`grant.adopt`, no revoke, minimum expiry (later of host and DB clock),
  membership not removed, exactly one matching `membership.create`/`membership.adopt` for the grantee membership bound to the
  decided person (tenant, id, issuer, subject, role; A1/DATA-06), rollback anchor snapshot verified (unless DisableAnchor in dev).
- Every tracked change goes through `Lifecycle.Op/OpTx` with a ledger receipt; grants only via `CreateGrant[Tx]`.
- Memberships only via `Lifecycle.CreateMembership[Tx](tenant, MembershipSpec{Issuer, Subject, Role, DisplayName})` (A1/DATA-06;
  `bb_app` has no INSERT on `bb.memberships`). Owner-side SQL that inserts a membership must be followed, in the same
  transaction, by `LedgerStagedMembershipTx(tenant, membership, issuer, subject, role)` with the verified token identity; on a
  failed transaction resolve the outcome first (`Lifecycle.ResolveLostMembership`), never abandon blindly. `bb.stage_grant`
  refuses grants for pending memberships. Role is immutable. Pre-0009 memberships: `control adopt` then `control close-adoption`.
- API actions taken as a membership (every `pool.Service` tenant route): `auth.Load` requires a ledger-created row and
  `Lifecycle.VerifyActorTx(tenant, token issuer, token subject, membership)` must pass (online ledger check of the actor's
  membership.create/adopt incl. role, anchor snapshot verified unless DisableAnchor; A1/DATA-06 R1/R2). A new tenant-scoped
  endpoint outside `pool.Service.tenant` must call it too. Ledger unreachable → every tenant request fails closed (503).
- Agent/privileged operations: Supervisor `Verifier.Verify(capability, op, resource)` with online consume; sensitive ops need a
  human approval bound to the operation digest; one approval → one capability.
- Secrets broker (A2): capability op `secret.use`, subject = broker agent id, resource = `secretsbroker.Resource(w, r)`
  (`<tenant>/<agent>/db/<alias>/<query>#<argshash>` or `<tenant>/<agent>/kv/<secret>/<target>#<argshash>`; scope may be a
  `/`-terminated prefix). Enforcer binding kinds (0201): `enforcer` (default, all existing), `secrets-broker`, `identity`
  (`PGAdmin.BindEnforcerKind`, admin only). `sup.consume` (replaced in 0201, same checks) records each use's resource and consumer;
  `sup.mint_identity` (RoleIdentity, caller bound `identity`) needs an unminted use consumed by a `secrets-broker` role for the
  exact resource. Supervisor Go APIs (`Supervisor`, `Verifier`, `PGSupervisor`, `PGEnforcer`, `PGAdmin`, `Grant`) unchanged;
  added `RoleIdentity`, `PGIdentity`, `PGAdmin.BindEnforcerKind`, binding-kind constants.
- Client-side (web/desktop) checks are usability only; the backend is the boundary.

## 5. Ledger kinds and event schemas
- Ledger kinds (closed set, `internal/ledger/ledger.go`): asset.tombstone, asset.restore, asset.purge, asset.hold, asset.retention,
  version.object_deleted, grant.create, grant.adopt, grant.revoke, grant.expiry, membership.status, device.state,
  tenant.offboard, tenant.adoption_close, membership.create, membership.adopt, tenant.membership_adoption_close (A1/DATA-06).
  Others must be requested here. A new kind that targets a tenant, membership, asset or grant must also be added to the known-kind
  lists of `ledgerPermits` and `memberPermits` (`internal/db/lifecycle.go`): unknown kinds deny every decision (fail closed).
- Detail alphabet `^[a-z0-9_]{0,32}$`. Audit events: `audit-event.schema.json`; outbox via `bb.outbox` (at-least-once).
  Supervisor audit: per-tenant hash chain verified by `cmd/bbauditverify`.

## 6. Configuration variables (by component)
- control: `BLACKBOX_*` (ENV, PG_DSN, PG_OWNER_DSN, LEDGER_*, SCOPE_KEY_FILE, OIDC_*, DATAPOOL, AUDIT_DSN, RECONCILE_EVERY,
  ROLLBACK_ANCHOR, TRUSTED_PROXY_CIDRS, REDEEM_STEPUP_*, LISTEN_ADDR, APP_ROLE, LEDGER_STATE_KEY_FILE [A1: required with
  DATAPOOL=enabled and for `control ledger-init`]). The Data Pool server's reader Anchor (#30, `anchorwire`) also
  serves A1's per-request actor check (`VerifyActorTx`).
  Operator commands: migrate, ledger-init, member-create, adopt, close-adoption, reconcile, anchor-bootstrap.
- bbkasdecide: `BBKD_*` (TLS/CA, APP/OWNER/SUPER DSN, LEDGER_{DSN,ID,KEY,STATE_KEY}, SCOPE_KEY, IDP_{ISSUER,AUDIENCE,JWKS,CLIENTS},
  CAP_ISSUER, KAS_AUDIENCE, GATEWAY_URL, PUBLIC_LISTEN, RECONCILE_EVERY, ROLLBACK_ANCHOR).
- gateway: `BBKASGW_*`. desktop/helper: `BB_*` (AUTH_ENDPOINT, TOKEN_ENDPOINT, CLIENT_ID, KAS_URL, PLATFORM_URL, CA_FILE,
  CONTROL_URL, LOGIN_NONCE, SESSION). sandbox: `BB_PROXY_SOCK`, `BB_SESSION`, `BBINIT_REPORT`.
- Known inconsistency: three prefixes (BLACKBOX_, BBKD_, BB_). Do not add a fourth; E (ops) documents the full table with
  required/optional, defaults and production constraints. `*_ENV`/`BLACKBOX_ENV` other than `dev`/`test` (canonical production value: `prod`) must refuse dev escape hatches
  (`*_ROLLBACK_ANCHOR=disabled-dev-only`, AllowInsecureTransport).
- Test-only variables (`BLACKBOX_TEST_*`, `BB_*_PASSWORD`, `BB_TENANT_*`, `BB_RL_*`) must never be read by product code paths.

## 7. Shared dependencies
- Go: single root `go.mod` (+ `services/bbhelper`, `services/sandbox`, `services/secretsbroker` modules where separate). Bump
  shared deps (jwx, pgx, aws-sdk, opentdf sdk) only in a dedicated PR. Pins ≥14 days old (qualification rule; not waived).
- Images pinned by digest in CI/dev stacks (E is closing remaining tag-only pins).
- Rust (desktop, e2ee-proto) and npm (desktop, datapool-web) lockfiles committed.

## 8. Security assumptions (must hold for the guarantees in docs/security)
- Ledger DB administered separately from the main DB; ledger state key never in the main DB.
- WORM/KMS in a separate administrative domain (local stand-ins prove behaviour only).
- Hosts running bbkasdecide/control are trusted; a fully compromised authorized endpoint is out of scope.
- Containers + Landlock are the agent sandbox boundary on Linux; not an absolute boundary (ADR-0012).

## 9. Post-merge verification (run on the exact merged main commit)
`make lint && make test && make integration && make ent-demo && make secrets-broker-it` plus sandbox integration
(`cd services/sandbox && go test -tags integration ./...`), desktop `apps/desktop/scripts/e2e-real.sh`, and the E2E
environment (`make e2e` — target added by the E2E workstream, branch `integration/e2e-env`; not on main yet). Results recorded in `docs/work/evidence/MAIN-VERIFICATION.md` per commit.
