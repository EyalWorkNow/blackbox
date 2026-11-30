# Product readiness matrix

- Baseline: `main` at **42c0448** (2026-11-30), plus the adversarial tests of branch `verify/adversarial-matrix`.
- Author: Claude agent, workstream F (verification). **Nothing here is HUMAN_REVIEWED or RELEASE_APPROVED. Nothing is production-ready.**
- Rule used for every status: the status is the highest level for which **I ran a command on 2026-11-30** (column *Evidence (run)*) or **read the code at file:line** (for NOT_IMPLEMENTED / PARTIALLY_IMPLEMENTED). A level recorded only in another agent's evidence file is listed under *Recorded elsewhere* and is **not** used for the status.
- Status vocabulary: NOT_IMPLEMENTED · PARTIALLY_IMPLEMENTED · IMPLEMENTED · UNIT_TESTED · INTEGRATION_TESTED · ADVERSARIAL_TESTED · AI_REVIEWED · HUMAN_REVIEWED · RELEASE_APPROVED. AI_REVIEWED requires an independent reviewer agent; I record such reviews as *recorded* (I did not perform them), so no row is promoted to AI_REVIEWED here.
- Adversarial details per attacker: `docs/security/adversarial-matrix.md`. Raw outputs: `docs/work/evidence/ADVERSARIAL.md`.

## Commands run for this matrix (2026-11-30, macOS arm64, Colima)

| ID | Command | Result (raw) |
|---|---|---|
| R1 | `make lint` | `lint rc=0` |
| R2 | `make test` (root module, `-race`) | all packages `ok`, `test rc=0` |
| R3 | `make integration IT=bb-f2-it IT_PG_PORT=57632 IT_S3_PORT=57634 IT_BAO_PORT=57636 IT_ARGS='-v'` | 151 top-level `--- PASS`, 0 FAIL, 0 SKIP; `integ rc=0` |
| R4 | `make secrets-broker-it SB_IT=bb-f2-sb SB_BAO_PORT=57640 SB_PG_PORT=57641` | `--- PASS: TestOpenBaoSecretsBroker (17.43s)` (16/16 subtests); `sbit rc=0` |
| R5 | `make ent-build` (bbhelper module: gofmt, build, vet `-tags ent`, `go test -race`) | `entbuild rc=0` |
| R6 | `cd crates/e2ee-proto && cargo test --locked` | `test result: ok. 27 passed; 0 failed` |
| R7 | `gh run view 46381399912` (CI on 42c0448) | `go (ubuntu-24.04) success`, `go (windows-2025) success`, `desktop-windows success`, `desktop-macos success`, `desktop-linux success`, `integration success`, `secrets success`, `ci-ok success` (run by GitHub, read by me) |
| R8 | `cd services/bbhelper && go test -count=1 -v .` (new adversarial tests) | `--- PASS: TestMaliciousContainerRefusedBeforeNetwork`, `--- PASS: TestAuthorizationOrKeyServiceUnavailableFailsClosed` |
| R9 | `go test -count=1 -v ./internal/gateway/` (bbhelper) | 4 new tests PASS (see matrix rows 16-18) |
| R10 | `make integration … IT_ARGS='-run TestAdversarialAuditUnavailable -v'` | `--- PASS: TestAdversarialAuditUnavailable` |
| R11 | ent stack `TestAdversarialStorageAndOutage` and `make ent-demo` (isolated `bb-f2`, ports 576xx) | **NOT RUN**: Keycloak could not be provisioned on the loaded host in 5 attempts (`ADVERSARIAL.md` §2.4) |

Desktop Rust tests (`cargo test` in `apps/desktop/src-tauri`) were **not** run locally; only CI R7 covers them.

## Completion statistics
Defined criteria and counts: section "Statistics" after the matrix. No other percentage is given.

## Matrix

Platform keys: **L** = Linux (CI ubuntu-24.04 and/or the Colima Ubuntu VM), **W** = Windows (CI windows-2025), **M** = macOS (local arm64 and/or CI macos-15). "unit" = unit tests only on that platform.

### P1. Persistent file protection (`.blackbox` / OpenTDF)

| # | Component | Implementation | Integration | Security verification | Evidence (run) | Recorded elsewhere | Platforms | Known limitations | Release blockers |
|---|---|---|---|---|---|---|---|---|---|
| 1.1 | Container profile + `bbhelper protect/open` (`services/bbhelper/main.go`, `internal/profile/profile.go`) | IMPLEMENTED | wired to gateway/KAS in dev stack (not run here) | UNIT_TESTED (adversarial unit tests: parser, pre-network refusal, fail-closed client) | R5, R8; mutations MA1, MA2b, MB1 killed | OSS-01.md, TDF-GW.md (demo 93 PASS lines) | L unit, W unit, M unit + local | RSA-2048 OAEP-SHA1 wrap (SEC-Q2); version not bound in policy (matrix row 11); `--file` FIFO blocks | B1 crypto approval of wrap; B2 version binding |
| 1.2 | KAS gateway (`internal/gateway/gateway.go`, `cmd/bbkasgw`) | IMPLEMENTED | dev stack only (not run here) | UNIT_TESTED (adversarial unit tests: audit/authz/KAS outage) | R5, R9; mutations GA1, GA2 killed | TDF-GW.md G0-G8, M1-M11 | L/W/M unit | capability audit best-effort; in-memory replay cache; no rate limit | B3 HA + shared replay store |
| 1.3 | Capability authority + decision (`internal/kascap`, `cmd/bbkasdecide`) | IMPLEMENTED | dev stack only | UNIT_TESTED (by R2); demo not re-run here unless R11 says so | R2 `ok …/kascap`, `ok …/bbkasdecide` | TDF-GW.md U1-U14, V1-V7, demo | L/W/M unit | signing key in memory, regenerated per start; rollback anchor disabled in dev (`main.go:478`) | B4 HSM/KMS key + rotation; B5 anchor wiring |
| 1.4 | KAS key custody (KMS/HSM) | NOT_IMPLEMENTED (dev key under `infra/dev/opentdf/.state`, read `up.sh:1-6`) | — | — | read | `kas-ha-kms-design.md` (design) | — | — | B6 |
| 1.5 | KAS / gateway / control-plane HA | NOT_IMPLEMENTED (single instances, `compose.yaml`) | — | — | read | — | — | — | B7 |

### P2. Secure desktop viewing

| # | Component | Implementation | Integration | Security verification | Evidence (run) | Recorded elsewhere | Platforms | Known limitations | Release blockers |
|---|---|---|---|---|---|---|---|---|---|
| 2.1 | Viewer shell + IPC ACL (`apps/desktop/src-tauri/capabilities/default.json`, `ipc.rs`) | IMPLEMENTED | yes (shell) | UNIT_TESTED (CI) | R7 | DESKTOP-01..04.md | W, L, M (CI unit) | ACL tested on Tauri mock runtime (RR-9) | B8 real-WebView ACL tests |
| 2.2 | Real decrypt path + OS-keystore session (`helper.rs`, `session.rs`) | IMPLEMENTED | macOS only (recorded) | UNIT_TESTED (CI) | R7; mime/PDF check read at `helper.rs:175-187` | DESKTOP.md: INTEGRATION_TESTED on macOS (e2e-real.sh runs 8-11) | M integration (recorded); W/L unit | Win Credential Manager / Secret Service never exercised; config from env | B9 Windows/Linux E2E |
| 2.3 | Release signing + installers (`release-desktop.yml`, `scripts/sign-*.sh`) | PARTIALLY_IMPLEMENTED (skip path only; no certificates) | CI skip path | UNIT_TESTED (CI verifier must-fail steps) | R7 | DESKTOP.md round 2 | W, M | never signed; environment protection is a human action | B10 signing certificates (human, cost) |
| 2.4 | Secure update channel | NOT_IMPLEMENTED (no updater plugin; read `ci.yml` comment "The updater plugin is not used") | — | — | read | — | — | — | B11 forged-update rejection (directive §20) |
| 2.5 | Protected rendering / capture controls / watermark (VIEW, WATER) | NOT_IMPLEMENTED (`docs/work/status.md` VIEW/WATER rows; no code) | — | — | read | — | — | renderer attack surface untested | B12 VIEW-01 malicious-fixture tests |

### P3. Startup Data Pool

| # | Component | Implementation | Integration | Security verification | Evidence (run) | Recorded elsewhere | Platforms | Known limitations | Release blockers |
|---|---|---|---|---|---|---|---|---|---|
| 3.1 | Catalog, grants, metadata isolation, lifecycle (`internal/pool/*.go`, `cmd/control/datapool.go`) | IMPLEMENTED | real PG + ledger | ADVERSARIAL_TESTED | R3 (`TestDataPoolE2E` 28/28 subtests, `TestPool*`), R10; mutation PA1 (see evidence) | POOL.md 34/34 mutants; POOL-SEC-01.md (Keycloak mode) | L (CI integration), M local | bearer tokens not sender-bound; API process holds the scope key (R1'); metadata reads trust `created_seq` | B13 DPoP/IAM-03; B14 R1' |
| 3.2 | File upload / ingestion / storage for Pool assets | NOT_IMPLEMENTED (POOL.md "no upload or viewing"; `pool/catalog.go` stores metadata only) | — | — | read | — | — | — | B15 STORAGE/INGEST |
| 3.3 | Search (POOL-03) | NOT_IMPLEMENTED | — | — | read `status.md` | — | — | — | — (not a security blocker) |

### P4. Investor data rooms

| # | Component | Implementation | Integration | Security verification | Evidence (run) | Recorded elsewhere | Platforms | Known limitations | Release blockers |
|---|---|---|---|---|---|---|---|---|---|
| 4.1 | Rooms, publish, invitations, step-up redemption, guest revocation, Q&A (`pool/rooms.go`, `invitations.go`, `qa.go`, `0103_pool_review.sql`) | IMPLEMENTED | real PG + ledger, local OIDC issuer | ADVERSARIAL_TESTED | R3 (`TestPoolRedeemR1Adversarial`, ROOM-* subtests) | POOL-SEC-01.md (Keycloak mode, not re-run) | L, M | step-up only at redemption; room grants do not expire; invitation revocation not a ledger kind | B16 MFA per sensitive request |
| 4.2 | Guest document viewing (ROOM-03) | NOT_IMPLEMENTED | — | — | read `status.md` | — | — | — | B17 |

### P5. Secrets management / controlled access

| # | Component | Implementation | Integration | Security verification | Evidence (run) | Recorded elsewhere | Platforms | Known limitations | Release blockers |
|---|---|---|---|---|---|---|---|---|---|
| 5.1 | Secrets Broker + provisioning + rotation (`services/secretsbroker`) | IMPLEMENTED | real OpenBao 2.7.3 + PG 18.7 | ADVERSARIAL_TESTED | R4 (16/16), R2 unit | VAULT.md rounds 1-3 (AI review recorded) | L (containers), M host | operators global, not per tenant; redaction exact-value | B18 VAULT F1 |
| 5.2 | Broker JWT issuance bound to a verified capability (VAULT F1) | PARTIALLY_IMPLEMENTED (`identity.go`: issuer signs any valid workload; read `VAULT.md` open F1) | — | — | read | in progress in another workstream | — | compromised broker can mint JWTs for all its workloads | B18 |
| 5.3 | Local OS secret stores for broker bootstrap | NOT_IMPLEMENTED (ADR-0007 decision 6, design only) | — | — | read | — | — | — | — |

### P6. Agent execution security

| # | Component | Implementation | Integration | Security verification | Evidence (run) | Recorded elsewhere | Platforms | Known limitations | Release blockers |
|---|---|---|---|---|---|---|---|---|---|
| 6.1 | Protected Workspace launcher (`services/sandbox/docker.go`, `cmd/bbinit`, Landlock) | IMPLEMENTED | Docker engine in Colima VM | ADVERSARIAL_TESTED | R3 (`TestSandboxAdversarial`, `TestSandboxMutations`, `TestHostileImages`) | SANDBOX.md (Linux-native run, CI) | M (VM) run here; L recorded; W refuses (`TestRunRefusesOnWindows` in CI) | root-ful engine; shared Colima VM mounts home; default seccomp; UDP not in Landlock | B19 dedicated VM / rootless; B20 Windows backend |
| 6.2 | Network broker (HTTP) (`services/sandbox/broker.go`) | IMPLEMENTED (HTTP only) | relay + broker in tests | ADVERSARIAL_TESTED | R3 (`broker.*` cases, `TestBrokerFloodWhileRelayWorks`) | SANDBOX.md | M, L | no HTTPS/CONNECT; best-effort reflection detection | B21 HTTPS egress for real agents |
| 6.3 | Security Supervisor: capabilities, approvals, revocation, kill switch, audit chain (`internal/supervisor`, `0200_supervisor.sql`, `cmd/bbauditverify`) | IMPLEMENTED | real PG | ADVERSARIAL_TESTED | R2, R3 (16 `TestPG*`) | SUPERVISOR.md round 1 (re-review not done) | L, W unit; M local | software Ed25519 approver keys; no network service; no rollback anchor for `sup` | B22 hardware approver keys (SEC) |
| 6.4 | Supervisor wired as the sandbox/broker `Authorizer` | NOT_IMPLEMENTED (`services/sandbox/broker.go:39` `AllowList` only; supervisor not imported, ADR-0012 §5) | — | — | read | — | — | — | B23 |
| 6.5 | Real Claude Code / Codex sessions under the sandbox | NOT_IMPLEMENTED (SANDBOX.md limits) | — | — | read | — | — | — | (depends on B21) |

### P7. Shared identity / authorization / crypto / revocation / audit

| # | Component | Implementation | Integration | Security verification | Evidence (run) | Recorded elsewhere | Platforms | Known limitations | Release blockers |
|---|---|---|---|---|---|---|---|---|---|
| 7.1 | Tenant isolation: RLS, restrictive guards, signed transaction-bound scope (`internal/db/db.go`, `0001`, `0002`) | IMPLEMENTED | real PG | ADVERSARIAL_TESTED | R3 (`TestTenantIsolation`, `TestReview2*`) | DATA-01-02.md (AI review recorded) | L, M | superuser bypasses RLS (RR-1) | — |
| 7.2 | Transactions + outbox (`tx.go`, `relay.go`, `0003`) | IMPLEMENTED | real PG | ADVERSARIAL_TESTED | R3 (`TestTransactionBoundaries`, `TestOutboxDelivery`, `TestReview2Outbox*`) | DATA-03.md | L, M | at-least-once delivery | — |
| 7.3 | Revocation ledger, online authority, grant ledger (`lifecycle.go`, `reconcile.go`, `ledger.go`, `0004`-`0006`) | IMPLEMENTED | real PG + RustFS | ADVERSARIAL_TESTED | R3 (`TestRevocationAuthority`, `TestRestoreReconciliation`, `TestGrant*`, `TestDeletionLifecycle`, `TestPurgeScheduler`) | DATA-04.md, DATA-05.md (AI reviews recorded) | L, M | ledger writer credential is a trust root; DATA-05 F2(a) membership binding open (in progress elsewhere) | B24 F2(a) |
| 7.4 | Rollback anchor library (`internal/checkpoint`) | IMPLEMENTED | RustFS Object Lock + OpenBao transit | ADVERSARIAL_TESTED | R3 (`TestRollbackAnchor`, `TestAnchor`, `TestS3ObjectLockWORM`, `TestBaoTransitSigner`) | ROLLBACK.md (AI review rounds 1-2) | L, M | window after newest checkpoint; cloud adapters compile-tested only | — |
| 7.5 | Rollback anchor wired into the shipped services | NOT_IMPLEMENTED (`cmd/control/datapool.go:212` `DisableAnchor: true`; `cmd/bbkasdecide/main.go:478` dev opt-out) | — | — | read | in progress in another workstream | — | joint rollback undetected in the product | B5 |
| 7.6 | OIDC token verification (Pool `auth.go`, `kascap`) | IMPLEMENTED | local issuer (R3); Keycloak in dev stack | INTEGRATION_TESTED | R3 (`TestDataPoolE2E/authentication…`), R2 | POOL-SEC-01.md (Keycloak) | L, M | Pool tokens not sender-bound | B13 |
| 7.7 | Session management, MFA lifecycle, federation (IAM-01..04) | PARTIALLY_IMPLEMENTED (step-up check only, `auth.go:42 StepUp`) | — | UNIT_TESTED (`TestStepUp`) | R2 | — | — | no refresh-token/session store | B25 IAM |
| 7.8 | Device identity, enrolment, device binding in decisions (DEVICE-01..04) | NOT_IMPLEMENTED (DATA-05.md: "device binding belongs to POLICY-02"; `TestGrantLifecycle` asserts KNOWN_GAP) | — | — | read | — | — | revoked device does not change a grant decision | B26 |
| 7.9 | Supervisor / Pool audit (hash chain, outbox events) | IMPLEMENTED | real PG | ADVERSARIAL_TESTED | R3 (`TestPGTamperedAuditDetected`), R10 | SUPERVISOR.md | L, M | no external anchor; denials not stored when audit is down | B27 external audit anchor |
| 7.10 | E2EE mobile↔desktop (`crates/e2ee-proto`) | PARTIALLY_IMPLEMENTED (prototype crate, no relay, no app) | none | UNIT_TESTED (27 incl. adversarial unit tests) | R6 | e2ee-protocol.md §14 | M (local) | `snow` unaudited; no PQ; not integrated | out of the 7-product scope until mobile |
| 7.11 | Key custody for scope/ledger/capability keys (KMS/HSM) | NOT_IMPLEMENTED (env/file keys: `cmd/control/datapool.go:25 readKey`) | — | — | read | ADR-0005 (design) | — | — | B6 |
| 7.12 | Supply-chain gates (CI, gitleaks full history, govulncheck, cargo audit, pinned actions) | IMPLEMENTED | GitHub CI | INTEGRATION_TESTED (CI) | R7 | FOUND-03.md | L, W, M | no SBOM signing/provenance; desktop jobs not required checks | B10, B11 |

Rows counted: 35 rows minus 3.3 (search, not security-relevant) and 5.3 (design-only local store) = **33**.

## Statistics

| Criterion | Rows | Ratio |
|---|---|---|
| A. ≥ INTEGRATION_TESTED | 3.1, 4.1, 5.1, 6.1, 6.2, 6.3, 7.1, 7.2, 7.3, 7.4, 7.6, 7.9, 7.12 | **13 / 33** |
| B. ADVERSARIAL_TESTED | the rows of A without 7.6, 7.12 | **11 / 33** |
| C. NOT_IMPLEMENTED | 1.4, 1.5, 2.4, 2.5, 3.2, 4.2, 6.4, 6.5, 7.5, 7.8, 7.11 | **11 / 33** |
| D. Products with every counted component ≥ INTEGRATION_TESTED | none (each product has at least one NOT_IMPLEMENTED or UNIT_TESTED component) | **0 / 7** |
| E. HUMAN_REVIEWED / RELEASE_APPROVED | none | **0 / 33** |
| F. Open release blockers | B1-B27 below | **27** |

## Release blockers (consolidated)

| ID | Blocker | Products | Owner / gate |
|---|---|---|---|
| B1 | Cryptographic approval of RSA-2048 OAEP-SHA1 KAS wrap (SEC-Q2, OPEN-009) | P1, P2, P4 | human SEC |
| B2 | Version/content binding: storage can serve an older version undetected (matrix row 11) | P1, P2 | TDF |
| B3 | Gateway HA + shared DPoP replay store | P1 | TDF/INFRA |
| B4 | Capability signing key in HSM/KMS with JWKS rotation (CRYPTO-03) | P1 | TDF/INFRA |
| B5 | Rollback anchor wired into `cmd/control` and `bbkasdecide` | P1, P3, P4 | DATA (in progress) |
| B6 | KMS/HSM custody for KAS, scope and ledger keys | all | INFRA + SEC |
| B7 | HA for KAS / control plane | P1 | INFRA |
| B8 | Desktop IPC ACL tested in a real WebView | P2 | DESKTOP |
| B9 | Windows and Linux desktop E2E (keystores, decrypt path) | P2 | DESKTOP |
| B10 | Code-signing certificates and protected release environment | P2 | human (cost) |
| B11 | Signed update channel; forged/downgraded update rejected | P2 | SUPPLY |
| B12 | Renderer hardening + malicious-fixture tests (VIEW-01) | P2, P4 | DESKTOP |
| B13 | Sender-constrained tokens (DPoP) for the Pool API | P3, P4 | IAM |
| B14 | POOL R1': API process can sign any principal assertion | P3, P4 | SEC/IAM decision |
| B15 | File upload / storage / ingestion for Pool assets | P3 | STORAGE/INGEST |
| B16 | MFA for sensitive guest actions beyond redemption | P4 | IAM |
| B17 | Guest viewing (ROOM-03) | P4 | ROOM |
| B18 | VAULT F1: identity issuer must bind each JWT to a verified capability | P5 | VAULT (in progress) |
| B19 | Dedicated VM profile / rootless or gVisor engine | P6 | SANDBOX + human (second VM) |
| B20 | Windows agent isolation backend | P6 | SANDBOX |
| B21 | HTTPS/CONNECT egress through the broker | P6 | SANDBOX |
| B22 | Hardware approver keys; SEC approval of ADR-0009 crypto | P6 | human SEC |
| B23 | Supervisor wired as the broker/sandbox Authorizer | P5, P6 | POLICY |
| B24 | DATA-05 F2(a): membership→subject binding before grant creation | all | DATA (in progress) |
| B25 | IAM sessions / refresh-token theft / federation (IAM-01..04) | all | IAM |
| B26 | Device identity and device binding in key-release decisions | P1, P2 | DEVICE |
| B27 | External anchor for audit chains; durable denial audit when the audit store is down | all | AUDIT |

Plus, for every product: an independent **human** security review (directive §20) — not started (HB-2, OPEN-003).

## Discrepancies between documentation and code (found 2026-11-30)

| # | Document says | Code / repo says | Action |
|---|---|---|---|
| D1 | `docs/work/status.md`: DESKTOP-01..04, POOL-01, ROOM-01/02/04 `NOT_STARTED`; OSS-01 `IN_PROGRESS — desk research`; DATA-04 "AI_REVIEWED pending"; POLICY/AUDIT all `NOT_STARTED` | merged code and evidence exist: `22e2421` (#19), `e5526ea` (#6), `2d199ba` (#8), `ccc6dcf`/`73456b0` (#14/#24), `8f7ca01` (#20); DATA-04 AI review rounds recorded in `DATA-04.md:60-110` | **fixed** in `status.md` (rows updated with the levels I could verify, pointing here) |
| D2 | `docs/security/review-package/README.md`: PRs #7, #8, #14, #6, #10-#13 "open/draft"; DESK-1 "decryption is stubbed"; F-B-1, F-B-3, RR-2, POOL R1 open | all merged on `main` (`git log origin/main`); DESK-1 fixed by #19; F-B-1 addressed by ADR-0011 (#24); F-B-3 by DATA-05 (#21); RR-2 detected by the anchor library (#17) but not wired; POOL R1 fixed (#8), R1' open | **fixed**: README rewritten with consolidated fixed/open vulnerabilities (§3, §4) |
| D3 | `docs/architecture/master-architecture.md` §1: desktop "decryption stubbed", supervisor/agent runtime/secrets vault/approval broker `NOT_STARTED`, KAS "HTTP, password grant, JSON grants" | real decrypt path (#19); supervisor core (#20); sandbox launcher (#25); secrets broker (#18); TLS + PKCE + ledger-backed decision in the dev stack (`infra/dev/opentdf/up.sh`, `TDF-GW.md`) | **fixed**: component table updated with current status and evidence pointers |
| D4 | `docs/security/trust-boundaries.md`: TB3 "dev, HTTP"; TB6 "none (not built)" | TB3 is TLS everywhere with an end-user capability (ADR-0011); TB6 has the sandbox launcher + network broker + supervisor library (not yet wired together) | **fixed** (rows TB3, TB4, TB6 updated) |
| D5 | `docs/work/evidence/ROLLBACK.md` (Limits): "`cmd/control` does not construct the Lifecycle yet" | it does (`cmd/control/datapool.go:92`), without `Anchor`; its Reconciler hard-codes `DisableAnchor: true` (`datapool.go:212`) — contrary to ADR-0010 "DisableAnchor is an explicit opt-out for tests and dev tools" | recorded (evidence files are historical records and are not edited); wiring is in progress in another workstream (B5) |
| D6 | ADR-0013 §4.3: "the `bbx-meta` assertion is not covered by the TDF policy-binding MAC … an attacker who can edit a file could relabel" | SDK v0.36 binds assertions; observed behaviour in `ADVERSARIAL.md` §ent S5 | see `ADVERSARIAL.md` for the observed result; ADR text is a proposal and is left to its owner |
| D7 | `docs/work/evidence/DATA-05.md`: "RR-1 lives in residual-risks.md on the unmerged plan branch" | `docs/security/residual-risks.md` is on `main` (#10 merged, `caa413e`) | recorded only (historical evidence) |
| D8 | `docs/work/status.md` header uses the evidence levels LOCALLY_TESTED/VERIFIED | `AGENT_BRIEF_COMMON.md` round-2 vocabulary (NOT_IMPLEMENTED … RELEASE_APPROVED) | header note added in `status.md` |
