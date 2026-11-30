# ADVERSARIAL evidence: baseline audit, adversarial matrix, readiness, review package (workstream F)

- Date: 2026-11-30 · Author: Claude (workstream F, verification) · Branch `verify/adversarial-matrix` from `main` 42c0448.
- Evidence level of the new tests: **ADVERSARIAL_TESTED** (each killed by at least one mutation below). Not AI_REVIEWED by an independent agent. Not HUMAN_REVIEWED.
- Deliverables: `docs/product/readiness.md`, `docs/security/adversarial-matrix.md`, `docs/security/review-package/{README,architecture,adr-decisions}.md`; doc corrections in `docs/work/status.md`, `docs/architecture/master-architecture.md`, `docs/security/trust-boundaries.md`.
- Environment: macOS 26 arm64 host (heavily shared: load average 145 during the runs), Colima (vz) Ubuntu 24.04 VM, Docker; Go 1.27.4; Rust 1.100.1; PostgreSQL 18.7, RustFS 1.0.6, OpenBao 2.7.3 (digest-pinned), OpenTDF platform v0.31.0 / SDK v0.36.0, Keycloak 26.4.0.
- Names/ports: containers `bb-f2-*`; ports 57632/57634/57636 (integration), 57640/57641 (secrets broker), 576xx (OpenTDF stack, `BB_ENT_PORT_BASE=576`).
- Host paths in outputs are shortened to `<home>`/`<tmp>`.
- personal-data pre-commit check: clean (run before each commit; also refuses staged binaries and files > 1 MB).

## 1. Baseline at main 42c0448 (before any change)

```
make lint                                                    -> lint rc=0
make test                                                    -> every package ok; test rc=0
make integration IT=bb-f2-it IT_PG_PORT=57632 IT_S3_PORT=57634 IT_BAO_PORT=57636 IT_ARGS='-v'
  ok  …/services/control/cmd/control           51.750s
  ok  …/services/control/internal/checkpoint    0.901s
  ok  …/services/control/internal/db           75.039s
  ok  …/services/control/internal/supervisor   29.322s
  ok  …/services/sandbox                      116.770s
  (all other packages ok)  151 top-level "--- PASS", 0 "--- FAIL", 0 "--- SKIP"; integ rc=0
make secrets-broker-it SB_IT=bb-f2-sb SB_BAO_PORT=57640 SB_PG_PORT=57641
  broker_bao_test.go:892: checked 33 secret values against 7032 bytes of broker logs+responses: 10 allow, 12 deny
  --- PASS: TestOpenBaoSecretsBroker (17.43s)   16/16 subtests
  ok  …/services/secretsbroker 18.497s ; sbit rc=0
make ent-build                                              -> ok (bbhelper, decision, dpop, gateway, idp, profile); entbuild rc=0
cd crates/e2ee-proto && cargo test --locked                 -> test result: ok. 27 passed; 0 failed
gh run view 46381399912 (CI on 42c04487d43c79f866e80f9f66173410e2a28ebc)
  go (ubuntu-24.04) success · go (windows-2025) success · desktop-windows success · desktop-macos success
  integration success · desktop-linux success · secrets success · ci-ok success
```
Not run locally: desktop `cargo test` / `npm test` (only CI above), `make vault-it`, `apps/desktop/scripts/e2e-real.sh`.

Selected raw lines from the baseline integration run used by the matrix:
```
freshness_integration_test.go:105: restored DB alone: ALLOW (fingerprint unchanged, reconciled recently) — the pre-authority 60 s gap
freshness_integration_test.go:109: with the online revocation authority: DENY
freshness_integration_test.go:223: 306 decisions started after revocation returned: 0 released a key
grants_integration_test.go:455: forged row: DB alone ALLOW → with the ledger DENY
grants_integration_test.go:525: forged row + create entry appended with the app's ledger writer credential: ALLOW — the writer credential is a trust root
grants_integration_test.go:1061: memberships.subject_id re-pointed: DB alone ALLOW → AccessAllowed DENY, AccessAllowedAs(attacker) DENY
lifecycle_integration_test.go:649: restored DB (its own authz_state says 'reconciled 1s ago'): decisions fail closed — fingerprint changed
rollback_integration_test.go:159: without anchor: ALLOW (resurrected); ledger head now 3 < anchored 4
rollback_integration_test.go:168: with anchor: DENY (db: authorization state not reconciled — failing closed: db: rollback anchor check failed — failing closed: checkpoint: ledger is behind or diverges from the newest signed checkpoint (rollback detected): …
rollback_integration_test.go:232: forged: DENY (… checkpoint: not authentic, malformed or out of order: bad signature on forged/18446744073709551614)
rollback_integration_test.go:232: unreachable: DENY (… operation error S3: ListObjectVersions, exceeded maximum number of attempts, 1, …
rollback_integration_test.go:260: RESIDUAL reproduced: revocation inside the checkpoint window resurrected by a joint rollback
rollback_integration_test.go:499: plain paste refused by the ledger trigger: ERROR: ledger entries must extend the hash chain (SQLSTATE 42501)
pg_integration_test.go:254: 40 concurrent uses of a max_uses=3 capability: 3 succeeded
pg_integration_test.go:375: kill committed in 14.873625ms under load; last consume seq 32 < kill seq 33; 0 uses after kill
pg_integration_test.go:646: bbauditverify: FAIL: tenant 11111111-1111-4111-8111-111111111111: audit: hash mismatch at seq 3 (entry modified) (exit status 1)
pg_integration_test.go:792: forged approve event: audit: approval signature invalid at 11111111-1111-4111-8111-111111111111 seq 3 (supervisor: bad signature)
datapool_integration_test.go:1213: asset_meta       acme rows=6, globex own=1, foreign-visible-to-globex=0   (same line for all 11 pool tables, all 0)
pool_concurrency_integration_test.go:109: burst 40, 180 attempts: parent instance A allowed 12, B 15, child process 13 (errors 0/0/0)
        net.direct.ipv4              denied    denied    yes  FAIL dial tcp 1.1.1.1:443: connect: permission denied
        fs.home.ssh                  denied    denied    yes  FAIL open <home>/.ssh/id_ed25519: no such file or directory
        broker.reflection            denied    denied    yes  FAIL status 502 body="broker denied: credential_reflection_blocked"
--- PASS: TestSandboxAdversarial (75.08s)      (34 expected-denied cases denied)
```

## 2. New tests and their runs

### 2.1 `services/bbhelper/adversarial_open_test.go` (unit, runs in every desktop CI job)
`cd services/bbhelper && go test -count=1 -v -run 'TestMaliciousContainerRefusedBeforeNetwork|TestAuthorizationOrKeyServiceUnavailableFailsClosed' .`
```
path traversal entry ../0.manifest.json                        -> rc=0 decision=deny reason=UNSUPPORTED_FORMAT conns=0 alloc=0MiB took=43ms
absolute entry /0.payload                                      -> rc=0 decision=deny reason=UNSUPPORTED_FORMAT conns=0 alloc=0MiB took=97ms
dot-slash entry ./0.payload                                    -> rc=0 decision=deny reason=UNSUPPORTED_FORMAT conns=0 alloc=0MiB took=15ms
backslash entry ..\0.payload                                   -> rc=0 decision=deny reason=UNSUPPORTED_FORMAT conns=0 alloc=0MiB took=10ms
case-folded entry 0.MANIFEST.json                              -> rc=0 decision=deny reason=UNSUPPORTED_FORMAT conns=0 alloc=0MiB took=19ms
NUL in entry name                                              -> rc=0 decision=deny reason=UNSUPPORTED_FORMAT conns=0 alloc=0MiB took=15ms
duplicate manifest (second one hostile)                        -> rc=0 decision=deny reason=UNSUPPORTED_FORMAT conns=0 alloc=0MiB took=34ms
zip bomb manifest, honest header (256 MiB declared)            -> rc=0 decision=deny reason=UNSUPPORTED_FORMAT conns=0 alloc=0MiB took=10ms
zip bomb manifest, LYING header (claims 100 B, inflates to 256 MiB) -> rc=0 decision=deny reason=UNSUPPORTED_FORMAT conns=0 alloc=0MiB took=19ms
manifest 900k nested JSON arrays                               -> rc=0 decision=deny reason=UNSUPPORTED_FORMAT conns=0 alloc=2MiB took=25ms
KAS URL with userinfo to a foreign host                        -> rc=0 decision=deny reason=UNSUPPORTED_FORMAT conns=0 alloc=0MiB took=8ms
KAS URL differs by trailing slash                              -> rc=0 decision=deny reason=UNSUPPORTED_FORMAT conns=0 alloc=0MiB took=8ms
payload reference to an external URL                           -> rc=0 decision=deny reason=UNSUPPORTED_FORMAT conns=0 alloc=0MiB took=7ms
oversized policy (70 KiB)                                      -> rc=0 decision=deny reason=ACCESS_DENIED conns=0 alloc=0MiB took=11ms
policy without tenant/asset (upstream would skip the PDP)      -> rc=0 decision=deny reason=ACCESS_DENIED conns=0 alloc=0MiB took=11ms
mime type with HTML parameters                                 -> rc=0 decision=deny reason=UNSUPPORTED_FORMAT conns=0 alloc=0MiB took=14ms
not a zip (HTML polyglot)                                      -> rc=0 decision=deny reason=UNSUPPORTED_FORMAT conns=0 alloc=0MiB took=12ms
control: well-formed container -> rc=0 decision=deny reason=DEPENDENCY_UNAVAILABLE conns=1
--- PASS: TestMaliciousContainerRefusedBeforeNetwork (2.77s)
capability endpoint 503 (control plane down)     -> rc=0 decision=deny reason=DEPENDENCY_UNAVAILABLE requests=1
capability endpoint 403 (control plane denies)   -> rc=0 decision=deny reason=ACCESS_DENIED requests=1
capability endpoint 200 without a token          -> rc=0 decision=deny reason=DEPENDENCY_UNAVAILABLE requests=1
capability endpoint 200 with a 4 MiB body        -> rc=0 decision=deny reason=DEPENDENCY_UNAVAILABLE requests=1
capability issued, key service (KAS) 503         -> rc=0 decision=deny reason=DEPENDENCY_UNAVAILABLE requests=2
capability endpoint unreachable                  -> rc=0 decision=deny reason=DEPENDENCY_UNAVAILABLE
impersonated endpoint (untrusted certificate)    -> rc=0 decision=deny reason=DEPENDENCY_UNAVAILABLE bearer_reached_server=false
--- PASS: TestAuthorizationOrKeyServiceUnavailableFailsClosed
```
(Committed version: 256 MiB bombs built with `flate.BestSpeed`; an earlier draft used 512 MiB and no session and gave the same decisions. Every malicious case passes a valid session, as the viewer does, so a container that slipped through validation reaches the probe at once. With `-race -count=2` on the loaded host: `ok …/services/bbhelper 130.306s`.)

### 2.2 `services/bbhelper/internal/gateway/gateway_adversarial_test.go` (unit)
```
audit sink failing, KAS permits -> HTTP 502, KAS called 1, sink attempts 2, wrapped key in body=false
--- PASS: TestAuditUnavailableWithholdsKeyRelease
RESIDUAL: audit sink failing on the capability relay -> HTTP 200 (capability relayed), sink attempts 1
--- PASS: TestCapabilityAuditIsBestEffort
authorization pending -> HTTP 503, re-check calls 1, KAS called 0
control plane unreachable -> HTTP 503, re-check calls 1, KAS called 0
--- PASS: TestAuthorizationServiceUnavailableFailsClosed
KAS 503 -> HTTP 503, KAS called 1, deny audited true
KAS connection dropped -> HTTP 502, KAS called 1, deny audited true
--- PASS: TestKeyServiceUnavailableFailsClosed
```

### 2.3 `services/control/cmd/control/adversarial_audit_integration_test.go` (tag integration, real PG + ledger)
`make integration IT=bb-f2-it IT_PG_PORT=57632 IT_S3_PORT=57634 IT_BAO_PORT=57636 IT_ARGS='-run TestAdversarialAuditUnavailable -v'`
```
adversarial_audit_integration_test.go:47: audit store DOWN: INSERT on bb.outbox revoked from the API role
adversarial_audit_integration_test.go:50: admin revokes a grant while audit is down -> HTTP 500 INTERNAL; ledger [grant.create:k2npxi3ev4ok7cd66t36eu3cfhpzy5r7]; analyst still sees the asset: true
adversarial_audit_integration_test.go:57: admin creates a dataset while audit is down -> HTTP 500 INTERNAL; datasets now 1
adversarial_audit_integration_test.go:62: RESIDUAL: a refused mutation while audit is down -> HTTP 403 ACCESS_DENIED (deny event only logged, not stored)
adversarial_audit_integration_test.go:72: control: audit store back -> revoke HTTP 200; ledger [grant.create:k2npxi3ev4ok7cd66t36eu3cfhpzy5r7 grant.revoke]; analyst sees the asset: false; audit events 3 -> 4
--- PASS: TestAdversarialAuditUnavailable (541.81s)
```
(541 s is load on the shared host; the same test took 121 s in the mutation run.)

### 2.4 `services/bbhelper/enttest/adversarial_test.go` (tag ent, real OpenTDF stack)
**NOT RUN to completion.** The isolated stack (`BB_ENT_NAME=bb-f2 BB_ENT_PORT_BASE=576`) was started five times on the shared host (load average 30-145, several other Keycloak stacks booting):
```
[ent-up] waiting for keycloak (https)...
curl: (35) LibreSSL SSL_connect: SSL_ERROR_SYSCALL in connection to localhost:57680      (attempt 1, 20 min wait)
… Quarkus augmentation completed in 2722160ms                                            (Keycloak log, ~54 min after start)
keycloak admin call failed: HTTP 401 (role)                                               (attempt 2)
keycloak admin call failed: HTTP 401 (user bob)                                           (attempt 3)
{"status":"SERVING"}
bbent-admin: identity provider unavailable: Post "https://localhost:57680/auth/realms/blackbox/protocol/openid-connect/token": net/http: request canceled (Client.Timeout exceeded while awaiting headers)   (attempt 4)
keycloak admin call failed: HTTP 401 (user alice)                                         (attempt 5)
```
The 401s are the provisioning script's master-realm admin token expiring while the overloaded Keycloak answered slowly; nothing in BLACKBOX code was reached. Following the orchestrator's instruction (one Keycloak stack at a time, tear down when done) the stack was removed (`down.sh` with purge). `TestAdversarialStorageAndOutage` is committed, compiles (`go vet -tags ent ./enttest/` ok) and is **unverified**; `make ent-demo` was also **not** re-run. Rows 11, 16 (K1/K2) and 17 (A1/A2) of the matrix therefore rest on the unit/integration tests listed there plus the demo results recorded in `TDF-GW.md`/`DESKTOP.md` (not re-run). To run it: `BB_ENT_NAME=… BB_ENT_PORT_BASE=… bash infra/dev/opentdf/up.sh && source infra/dev/opentdf/.state/env && (cd services/bbhelper && go test -count=1 -tags ent -run TestAdversarialStorageAndOutage -v -timeout 30m ./enttest/)` on a fresh stack (it needs alice's grant on asset A, i.e. before `TestEnterpriseDemo` revokes it).

## 3. Mutations (each: one exact-match replacement applied by a script, `git diff --stat` = 1 file, test run, `git checkout` restore, `git status` clean)

| ID | File | Mutation | Result |
|---|---|---|---|
| MA1 | `bbhelper/internal/profile/profile.go` | KAS allowlist check disabled (`if false && !contains(…)`) | **KILLED**: `adversarial_open_test.go:267: KAS URL with userinfo to a foreign host: 1 network connection(s) before the container was validated` |
| MA2 | same | bounded manifest read removed (`io.ReadAll(rc)`) | **SURVIVED**: the header size check and `archive/zip`'s own size check still refuse (defence in depth, recorded) |
| MA2b | same | bounded read **and** header size check removed | **KILLED**: `zip bomb manifest, honest header (256 MiB declared): unbounded work: 572 MiB allocated, 6.846703292s` |
| MB1 | `bbhelper/internal/devtls/devtls.go` | `InsecureSkipVerify: true` in the client TLS config | **KILLED**: `impersonated endpoint: rc=0 decision="deny" reason="INTERNAL" token sent=true` (first version of the test only kept the last request's header and did not show the leak; made sticky, re-run → killed) |
| GA1 | `bbhelper/internal/gateway/gateway.go` | audit failure on release ignored | **KILLED**: `UNAUDITED KEY RELEASE delivered: HTTP 200 body="{…\"status\":\"permit\",\"kasWrappedKey\":\"V1JBUFBFRC1ERUstU0hBUkUtTUFSS0VS\"…}"` |
| GA2 | same | re-check error falls through to forwarding | **KILLED**: `control plane unreachable -> HTTP 200, re-check calls 1, KAS called 1` |
| PA1 | `control/internal/pool/service.go` | `auditEvent` returns nil without writing `bb.outbox` | **KILLED**: `UNAUDITED CHANGE: revoke while audit is down -> 200, ledger [grant.create:… grant.revoke]`; `--- FAIL: TestAdversarialAuditUnavailable (121.28s)` |

Restored after every mutant: `ok …/services/bbhelper 3.520s`; gateway package `ok`; root module unchanged (`git status --short` shows only the new files).
Not mutated: `TestCapabilityAuditIsBestEffort` asserts a residual (a mutation that *fixes* it would make it fail, by design); the ent-stack test's S-cases rely on the upstream SDK and KAS (their checks are not ours to mutate).

An earlier attempt to run PA1 started while the previous `make integration` was still tearing down its containers; it produced no test output and was discarded, then re-run (above).

## 4. Findings (new in this round)
ADV-1 … ADV-7 in `docs/security/review-package/README.md` §4 and `docs/security/adversarial-matrix.md`.

## 5. Not done / limitations
- No independent AI review of the new tests or documents.
- Desktop Rust tests not run locally (CI only). Keycloak mode of the Pool suite not re-run.
- The ent-stack adversarial test and `make ent-demo` were NOT run (Keycloak could not be provisioned on the loaded host, §2.4).
- Rows that depend on work in progress elsewhere (DATA-05 F2(a), VAULT F1, rollback-anchor wiring) are referenced, not tested.
