# E2E evidence: one reproducible integration run of the 13-step lifecycle

- Date: 2026-11-30 · Author: Claude (integration agent) · Branch `integration/e2e-env-r2` (clean branch from main 42c0448; replaces `integration/e2e-env`, see "Failures met")
- Evidence level: **INTEGRATION_TESTED (local dev stack: Colima/Docker on macOS arm64, Ubuntu 24.04 VM kernel 6.8, Go 1.27.4) · ADVERSARIAL_TESTED for the new adapters (unit mutants U1, C1, C2; e2e mutants E1, E4, E5 on an earlier revision)**. Not AI_REVIEWED, not HUMAN_REVIEWED, not SEC-approved. Dev-stack demonstration only.
- Directive: MASTER_DIRECTIVE follow-up §5 as refined by the owner (§4 lifecycle). Rebased on main d20a4a9 (#30 anchor, #33 membership binding, #34 device binding, #27 ops, #29 DPoP on the control API). Steps 1 and 8 are PARTIAL; steps 3, 6, 11, 13 changed for this base and have **not** been through a full run (the coordinator runs `make e2e` on final main).
- **Latest full clean run (main d20a4a9 + this branch):** [`E2E-run.txt`](E2E-run.txt) — 109 `PASS [` lines, `ALL STEPS PASSED`,
  `--- PASS: TestE2E (124.76s)`, `e2e: exit 0`; JSON summary `passed: true, complete: true, blocked: null, failed_step: null`;
  statuses 1 PARTIAL, 2–7 IMPLEMENTED, 8 PARTIAL, 9–13 IMPLEMENTED. Includes 13b: joint DB+ledger restore → `deny DEPENDENCY_UNAVAILABLE`,
  newest checkpoint undeletable. (The run used the working tree that was committed immediately after; JWTs in enrollment output
  are redacted in the evidence copy, and the test now prints only the enrollment fields.)
- Root cause of the coordinator's run failure at step 6 (`HTTP 404`): the document's asset existed only in `bb.assets` (dev
  bootstrap) with no Data Pool metadata (`pool.asset_meta`), so the control API's `loadAsset` cannot see it. Fixed by creating the
  asset through the control API as erin (dataset + asset), registering it in the OpenTDF policy (`bbent-admin provision`), and
  granting the uploader through the API. Regression assertion: the bootstrap-only asset is `404` to the control API.
  A second fix: after revocation the key release now reports `ACCESS_REVOKED` (more specific than `ACCESS_DENIED`); step 12 asserts it.

## One command
```
make e2e                       # = bash infra/dev/e2e/run.sh ; exit code = result of the executed checks
make e2e-mutation              # E1, E4, E5: each a full clean run; MUTANTS=E1 for a subset
BB_E2E_KEEP=1 make e2e         # leave the stack up afterwards (tear it down yourself: shared host)
```
Names/ports: project and containers `bb-x-*`, ports 57100–57193 (control API 57193) (`BB_E2E_NAME`, `BB_E2E_PORT_BASE`). Wall time is dominated by
the Keycloak boot (about 5 min on an idle host; up to 40 min on the shared host today).

`run.sh`, from a clean state, with every secret generated per run (`openssl rand`; kept only in the gitignored
`infra/dev/e2e/.state/` and in containers removed at the end):
1. OpenBao 2.7.3 dev server (pinned digest) on 127.0.0.1:57191 and RustFS 1.0.6 (document store) on 127.0.0.1:57190;
2. the existing Enterprise stack `infra/dev/opentdf/up.sh` (Keycloak 26.4 + DPoP, OpenTDF platform/KAS v0.31, BLACKBOX
   gateway, `bbkasdecide`, PostgreSQL 15, TLS on every hop), unchanged;
3. `go test -tags e2e -run TestE2E ./services/control/e2e/`, then teardown.

Outputs: raw log `infra/dev/e2e/.state/e2e-run.log`; machine-readable `infra/dev/e2e/.state/e2e-summary.json`
(`commit`, `dirty_tree`, `passed`, `complete`, `blocked`, per-step `{step,status,note}`, `failed_step`; written on failure too).
`passed` = every executed check passed; `complete` additionally requires no BLOCKED step.

No component is duplicated: the test runs the real binaries (`bbhelper`, `bbent-browser`, `bbent-fixture`, `bbauditverify`,
`bbkasdecide` in containers) and real packages (`services/sandbox`, `services/secretsbroker`, `internal/supervisor`,
`internal/db`, `internal/ledger`).

## Steps (owner §4 lifecycle, executed in this order)
IMPLEMENTED = real component, real check, passing. PARTIAL = real but incomplete (stated). SIMULATED parts are named.
BLOCKED-ON-DEPENDENCY = needs a track that is not on main; the observed behaviour is printed, never counted as a pass.

| # | Step | Status | Evidence (fragments of the run log) | Simulated / limits / dependency |
|---|---|---|---|---|
| 1 | Create tenant | PARTIAL | tenant C created (bb.tenants + workspace, scoped owner transaction); RLS A/B/C = [1 0 0]; tenant administrators dave and erin: role admin with a ledger `membership.create` bound to the person | No tenant-creation API; administrators come from the bootstrap path (CreateMembershipTx); tenant C has no IdP users/OpenTDF values. |
| 2 | Authenticate user | IMPLEMENTED | `access token is DPoP-bound: cnf.jkt (…) equals the thumbprint of the client's proof key`; without `code_verifier` → `400 invalid_grant`; wrong password → no code | Scripted browser (`bbent-browser`) on the real Keycloak form; no MFA. |
| 3 | Register an authorized device | IMPLEMENTED (pending full run) | `bbhelper enroll` (device DPoP key) → pending; bob (member) approves → refused; dave (tenant admin, own login + DPoP, admin mTLS path) approves → `change`; ledger `device.state`; key release then needs it: never-enrolled key → deny, enrolled-but-unapproved key → deny | `BBKD_DEVICE_BINDING=required` from the stack (#34). Keys are generated by the test (the viewer would keep them in the OS keystore). |
| 4 | Upload + encrypt | IMPLEMENTED | `bbhelper protect` (OpenTDF SDK); `uploaded s3://bb-x-docs/<tenant>/<asset>/<sha>.blackbox` | The RustFS upload is done by the driver (no document-upload API). |
| 5 | Protected file | IMPLEMENTED | object fetched back: byte-identical, plaintext marker/header absent; manifest policy names tenant A + asset A; KAO → gateway | — |
| 6 | Document-specific authorization | IMPLEMENTED (pending full run) | control API `POST /v1/assets/{id}/grants` with `BLACKBOX_DPOP=required`: no token → 401, proof from another key → 401, bob (member) → 403, carol (tenant B) → refused, **erin (tenant-A admin, DPoP-bound token + TOTP step-up) → 201**; ledger `exactly one grant.create` | Actor verified against the ledgered membership (VerifyActorTx, #33). erin is a dev user with a TOTP credential provisioned for the e2e; her admin membership is created through the ledger at setup. |
| 7 | Request + release key | IMPLEMENTED | `bob … -> allow`; control log `"capability issued"` with `cnf_jkt`; plaintext sha256 equal; audit check | Direct-KAS bypass / compromised-gateway probes are in `make ent-demo` (TDF-GW.md). |
| 8 | Open via the desktop viewer | PARTIAL (viewer app BLOCKED on this host) | real `bbhelper open --session-stdin` with `BB_LOGIN_NONCE`: open #1 fresh login + session returned; open #2 reuses the session, 0 logins | Tauri app / `e2e_real_helper.rs` not run: no Rust toolchain on this host. Headless, nothing rendered, no OS keystore. |
| 9 | Authorized agent in the sandbox | IMPLEMENTED (agent + approver device SIMULATED) | workspace read OK; outside file / direct TCP / non-allowlisted → denied; share.external: no capability, issuance without approval, issuer-key-minted capability, compromised-supervisor registration, wider target → refused; approved → partner receives once; replay → denied | Agent = scripted workload; approver = in-process Ed25519 key registered to alice's OIDC subject; request body not bound by the digest. |
| 10 | Narrowly scoped secret via broker | IMPLEMENTED | agent → sandbox broker → Secrets Broker (`brokerauth.Authorizer`) → `bbidissuer` over a Unix socket (re-verifies the capability, signs a capability-bound JWT) → OpenBao `auth/jwt-agent` + KV → upstream `200 … quarterly-figures`; the credential is nowhere the agent can see; cross-tenant capability refused | Uses VAULT F1 from main (8665c88). DEV: OpenBao dev server over loopback HTTP; issuer and broker run as the same OS user (`ALLOW_SAME_UID=dev-only`), so the two-uid boundary is covered by `make brokerauth-two-uid-it`, not here. |
| 11 | Revoke | IMPLEMENTED (pending full run) | bob on the revoke route → refused; erin (DPoP + TOTP) `POST /v1/grants/{id}/revoke` → 200; ledger `grant.revoke`; `sup.revoke_capability` | — |
| 12 | Subsequent denial | IMPLEMENTED | bob → `ACCESS_DENIED`; **bob's cached viewer session → deny**; alice still allowed; revoked capability → 403; after kill → `capability_denied` | KAS honours an already-issued capability ≤ 60 s (ADR-0011 R5); not re-shown. |
| 13 | Restore without resurrection | IMPLEMENTED (pending full run) | B0 = `pg_dump -Fc` of both DBs while bob was granted; newest signed WORM checkpoint covers the revocation; **13a** single-DB restore: row active, deny, reconciler re-revokes; **13b** joint DB+ledger restore: deny ×3, reconciler refuses (rollback), deleting the newest checkpoint → `AccessDenied`; **13c** audit rollback detected | Anchor wired by the stack (#30), also in the control API (`BLACKBOX_ROLLBACK_ANCHOR=worm`). Local WORM + dev signer held by one operator (simulation of a separate domain). Denial is fail-closed. |
| — | Audit integrity throughout | IMPLEMENTED | `bbauditverify` + ledger chain/MAC verification after steps 7, 10 and before the restore (`A`); supervisor event kinds; outbox `asset.tombstoned idem_key=ledger:<asset>:<seq>` | Grant/device changes emit no outbox rows (ledger facts); outbox shown for an asset tombstone. Audit heads are not anchored outside the test. |

## Running unchanged on main (owner rule)
No branch-specific switches; `make e2e` uses `infra/dev/opentdf` as on main plus RustFS (documents) and OpenBao.
Changes to shared dev files made here, all additive:
- `provision-keycloak.sh`: **restores user `dave` and `BB_DAVE_SUB`** — main d20a4a9's devbootstrap requires `BB_DAVE_SUB`, but
  the provisioning lines added by `desk/product-completion` (9739e1d) did not survive the #34 squash, so the ent stack cannot
  bootstrap on main as is. Adds user `erin` (TOTP credential, for the control-API step-up) and the AMR references of the browser
  flow; `bb-portal` becomes DPoP-bound with the `bb-control` audience, the `amr` claim and a loopback redirect.
- `up.sh`: generates `BB_ERIN_PASSWORD` / `BB_ERIN_OTP_SECRET` once per state dir.
- control: optional `BLACKBOX_OIDC_CA_FILE` (IdP behind a private CA).
No new bbkasdecide endpoint (the earlier admin grant endpoint was removed after review).

## Product code changed (minimal)
- `services/control/internal/supervisor/authorizers.go`: `SandboxAuthorizer` (sandbox `Authorizer`: route → operation map,
  subject = the agent the launcher started, HTTP method bound as a parameter). It calls `Verifier.Verify` (signature, scope,
  digest, approval re-verification, online consume) with a 5 s context. Test `TestSandboxAuthorizer`. (An earlier
  `SecretsAuthorizer` was dropped in favour of main's `internal/brokerauth`, VAULT F1.)
- `services/control` (control API): optional `BLACKBOX_OIDC_CA_FILE`; when set, OIDC discovery and JWKS trust ONLY that CA
  (`oidcClient`, test `TestOIDCClientTrustsOnlyTheCAFile`; `TestLoadDataPool` extended). Needed because the dev IdP uses the
  stack's private CA and Go on macOS ignores `SSL_CERT_FILE`.
- The control API now runs in the E2E (same database, ledger and Keycloak); grants are created and revoked by the tenant admin.

## Mutations
Unit mutants (package `go test`, restored after each):
```
U1 method not bound: KILLED  authorizers_test.go:17: granted request refused: supervisor: denied: operation digest mismatch (parameters changed)
C1 IdP CA ignored (InsecureSkipVerify instead of RootCAs): KILLED  oidcca_test.go:66: a server NOT signed by the configured CA was trusted
C2 PEM parse result ignored: KILLED  oidcca_test.go:44: CA file without a PEM certificate accepted
```
(U2/U3 targeted the dropped `SecretsAuthorizer`, U4/U5 the removed anchor configuration, U6/U7 the removed bbkasdecide grant endpoint; all were KILLED before removal.)

E2E mutants (full clean `run.sh` each; exact-count replacement, diff printed, sources compared byte-for-byte after).
These ran on the previous revision of the test (same checks; old step numbers 8 = secret, 9 = approval, 11 = denial):
```
mutation E1 (sup.consume ignores capability revocation): 0200_supervisor.sql
    <     WHEN c.revoked_at IS NOT NULL THEN 'capability revoked'
    >     WHEN false THEN 'capability revoked'
mutation E1: KILLED at step 11 (FAIL [11] agent uses the REVOKED secret.use capability -> OK status 200 …quarterly-figures…)
mutation E3 (enforcement point alone skips the approval re-verification): supervisor/verifier.go
mutation E3: SURVIVED (rc=0)
mutation E4 (sandbox Authorizer adapter ignores the Supervisor verdict): supervisor/authorizers.go
    > 		Params: map[string]string{"method": method}}); err = nil
mutation E4: KILLED at step 8 (FAIL [8] sandbox broker route without its net.connect capability -> OK status 200 …)
mutation E5 (approval removed at issuance: Go issuer + sup.register_capability `v_sens := false`)
mutation E5: KILLED at step 9 (FAIL [9] the supervisor refuses to issue share.external without an approval -> register capability:
    ERROR: new row for relation "capabilities" violates check constraint "capabilities_check3" (SQLSTATE 23514))
```
- E3 survived by design: the approval is enforced in four places (Go issuer, `sup.register_capability`, the table CHECK, and
  `sup.consume`, where an unregistered capability is "unknown"). It is not in the default `make e2e-mutation`.
- E5 was killed by the *error type*; the table CHECK still refused the row. `mutation.sh` now also neutralises that CHECK; that
  three-site version and the renumbered targets (E1→12, E4→9, E5→9) have **not** been re-run (host overloaded).
- A rollback-anchor mutant (anchor disabled → joint restore gives bob the key: `FAIL [12b] … -> decision=allow`) was KILLED
  against a branch-local anchor wiring that has since been removed (anchor wiring belongs to `rollback/anchor-wiring`).

## Failures met (honest log)
- pgx parses `+` in a DSN query as a literal plus: the CA path (spaces) broke the first run → encoded as `%20`.
- 13a first raced the reconciler (it re-revoked within 2 s) → the reconciler is paused for the observation, then restarted.
- Keycloak boots took 25–40 min on the shared host (load average up to ~186); two full runs failed in stack start-up
  (`stack failed to start`, once `keycloak admin call failed: HTTP 401` → provisioning token refresh above; once
  `bbent-admin: identity provider unavailable … Client.Timeout exceeded` while provisioning OpenTDF policy).
- Run 14: the joint-restore precondition raced the running reconciler → the reconciler is stopped during the joint restore.
- After the anchor override was dropped, RustFS was no longer started (nothing depended on it): `CreateBucket … connection
  refused` → RustFS is now a plain `docker run` in `run.sh`, and `up.sh`/`down.sh` are unchanged from main.
- Editing `run.sh` while it ran corrupted the running bash (syntax error at teardown) → `run.sh` is now one function parsed
  before it runs.
- The first pushed branch `integration/e2e-env` contained a commit that tripped gitleaks `generic-api-key` (a false positive on
  environment-variable names in the anchor configuration). That branch was deleted; this branch was rebuilt from main without it,
  and the anchor wiring was dropped (owned by `rollback/anchor-wiring`).

## Limitations / open
- Everything is a local dev simulation: one operator controls all containers, the OpenBao root token and the stores.
- RustFS, OpenBao and the secrets-broker upstream are reached over plain HTTP on loopback / the compose network.
- No API for tenant creation or document upload; the driver uses the DB bootstrap path and S3 directly.
- Approval device/UI and its E2EE channel are not implemented (simulated key). The body of an approved request is not bound.
- Not re-run here: direct-KAS bypass and compromised-gateway probes (`make ent-demo`), the sandbox adversarial matrix, the full
  secrets-broker matrix.
