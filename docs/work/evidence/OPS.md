# OPS evidence: operational readiness, supply chain, deployment packages (workstream E)

- Date: 2026-11-30 · Author: Claude (workstream E) · Branch `ops/readiness` (from main 42c0448) · PR #27 (draft)
- Evidence level: code items **INTEGRATION_TESTED** (local PostgreSQL 18.7 + RustFS 1.0.6, own containers `bb-e2-*`,
  ports 57550–57572); runbooks DOCUMENTED; deployment packages: dev-demo INTEGRATION_TESTED (passed on the 10th attempt), others
  DOCUMENTED-ONLY / BLOCKED. Not AI_REVIEWED (no independent reviewer ran), not HUMAN_REVIEWED.
- Host note: the shared workstation ran at load averages 30–200 during this work; several timeouts were raised
  for tests on purpose (readiness check timeout in the integration test only, Keycloak wait in `up.sh`). The
  production defaults are unchanged (5 s per readiness check).

## Status per item
| # | Item | Status | Where |
|---|---|---|---|
| 1a | Fresh installation runbook, `make demo-up/down` | INTEGRATION_TESTED (clean-env install; dev-demo acceptance A0–A7) | docs/ops/install.md, deploy/dev-demo |
| 1b | `control config check` (refuses unsafe prod settings) | UNIT_TESTED + mutation-tested | cmd/control/configcheck.go |
| 1c | Startup/shutdown | INTEGRATION_TESTED (dev) | docs/ops/startup-shutdown.md |
| 1d | `/readyz` on the ops listener only, cached 2 s (db, ledger, authz_ready, anchor) | INTEGRATION_TESTED + mutation-tested | cmd/control/ops.go |
| 1e | `/metrics` (ops listener only) + alert rules | UNIT_TESTED; alert rules DESIGNED | docs/ops/health-monitoring.md |
| 1f | Backup / restore (pg_dump/pg_restore main + ledger; object versions) + drill | INTEGRATION_TESTED | infra/ops/backup.sh, restore.sh, TestOpsBackupRestoreDrill |
| 1g | Key rotation | PARTIALLY_IMPLEMENTED: supported vs gaps documented; nothing rotated | docs/ops/key-rotation.md |
| 1h | Certificate rotation | expiry check UNIT_TESTED (shell); rotation documented only | docs/ops/certificate-rotation.md |
| 1i | DB migrations (ordering, checksum, privileged owner) | INTEGRATION_TESTED + mutation-tested (new guards) | internal/db/db.go |
| 1j | Upgrades, failed upgrades, rollback vs anchor | DOCUMENTED (guards tested) | docs/ops/upgrades-migrations-rollback.md |
| 1k | Incident response (4 playbooks) | DOCUMENTED, not drilled | docs/ops/incident-response.md |
| 1l | Tenant offboarding / decommissioning | Offboard: INTEGRATION_TESTED earlier (DATA-04); decommission DOCUMENTED | docs/ops/offboarding-decommission.md |
| 2 | Clean-environment installation test | see §Clean environment | infra/ops/clean-env-test.sh |
| 3 | SPOF table | DOCUMENTED | docs/ops/spof.md |
| 4 | Supply chain | IMPLEMENTED; local parts run; CI job runs on the PR | docs/ops/supply-chain.md |
| 5 | Deployment packages | dev-demo INTEGRATION_TESTED (A0–A7, run 10); single-tenant DOCUMENTED-ONLY/BLOCKED; enterprise + multi-tenant BLOCKED | deploy/ |

## Commands
```
make lint && go test -count=1 ./...                    # + (cd services/bbhelper && go vet ./... && go test ./...)
make integration IT=bb-e2-it IT_PG_PORT=57550 IT_S3_PORT=57551 IT_BAO_PORT=57552 \
  IT_ARGS="-timeout 40m -run 'TestOpsBackupRestoreDrill|TestReadyzReflectsDependencies|TestMigrateOrderingGuards|TestMigrateRefusesPrivilegedOwner' -v"
BB_POOL_NAME=bb-e2-demo BB_POOL_PG_PORT=57560 BB_POOL_KC_PORT=57561 BB_POOL_API_PORT=57562 BB_POOL_OPS_PORT=57563 deploy/dev-demo/smoke.sh
infra/ops/clean-env-test.sh
ruby infra/ops/workflow-audit.rb; bash infra/ops/repro-build.sh; python3 -I infra/ops/license-check.py <sboms>
```

## Observed output (verbatim excerpts, 2026-11-30)
### Lint / unit
```
make lint → gofmt/vet/staticcheck clean (lint_rc=0)
go test -count=1 ./... → all ok (unit_rc=0), incl. services/control/cmd/control, internal/config, packages/contracts
services/bbhelper: go vet ./..., go vet -tags ent ./..., go test ./... → ok (bbhelper_rc=0) after the x/net bump
```
### Integration (real PostgreSQL 18.7 + RustFS 1.0.6)
```
ops_integration_test.go:47: readyz 200 {"status":"ready","checks":{"authz_ready":"ok","database":"ok","ledger":"ok","rollback_anchor":"disabled-dev-only"}}
ops_integration_test.go:51: readyz 503 {"status":"not_ready","checks":{"authz_ready":"ok","database":"ok","ledger":"ok","rollback_anchor":"fail"}}      # prod, anchor unwired
ops_integration_test.go:58: readyz 503 {"status":"not_ready","checks":{"authz_ready":"fail","database":"ok","ledger":"ok","rollback_anchor":"disabled-dev-only"}}  # stale authz state
ops_integration_test.go:62: readyz 200 {"status":"ready",...}                                                                                              # after reconcile
ops_integration_test.go:77: readyz 503 {"status":"not_ready","checks":{"authz_ready":"ok","database":"ok","ledger":"fail",...}}                             # ledger unreachable
# re-run after adding the AnchorStatus hook (stub anchor):
ops_integration_test.go:56: readyz 200 {"status":"ready","checks":{"authz_ready":"ok","database":"ok","ledger":"ok","rollback_anchor":"ok"}}        # prod + healthy anchor
ops_integration_test.go:59: readyz 503 {"status":"not_ready","checks":{"authz_ready":"ok","database":"ok","ledger":"ok","rollback_anchor":"fail"}}  # dev + failing anchor
--- PASS: TestReadyzReflectsDependencies (27.01s)
--- PASS: TestMigrateOrderingGuards (24.89s)
--- PASS: TestReadyzReflectsDependencies (99.76s)
--- PASS: TestMigrateRefusesPrivilegedOwner (4.70s)
migrate_guards_integration_test.go:36: newer schema: migrate: database schema is newer than this binary: migrations/9999_from_a_newer_release.sql is applied but not embedded in this binary
migrate_guards_integration_test.go:50: out of order: migration migrations/0005_purge_scheduler.sql is pending but sorts before the applied migrations/0008_lookup_subject.sql of the same block (out of order): refusing   # re-run after the per-block change
--- PASS: TestMigrateOrderingGuards (92.43s)
ops_restore_drill_integration_test.go:72: backup.sh:
    started_utc=2026-11-30T09:40:28Z
    finished_utc=2026-11-30T09:41:01Z
    pg_dump=pg_dump (PostgreSQL) 18.7 (Debian 18.7-1.pgdg12+5)
    main_db=bb_it_0f69aa38ee29 authz_state(ledger_id reconciled_seq)=2f0bb8ec-65e6-4ddf-8965-2c3c5366dafc 2
    ledger_db=bb_it_0f69aa38ee29_ledger ledger(ledger_id head_seq)=2f0bb8ec-65e6-4ddf-8965-2c3c5366dafc 4
    0b382648f7d2b4482d0e97c24c43b7f21c1fb00aeea11550eb0fde7c6474b7ce  main.dump
    0696eab9d43ff3c46411e91a2ddfb7333ae977d404af58b47ce525bf8b8694f6  ledger.dump
    e6f78d6ce2640dffa36e9f7d0cbb6300cfe066020b233a11753960fc938c6c67  globals.sql
    backup OK: $TMPDIR/TestOpsBackupRestoreDrill2370604000/001/bk
ops_restore_drill_integration_test.go:107: restore.sh:
    restored main.dump -> bb_it_0f69aa38ee29_rs
ops_restore_drill_integration_test.go:143: after pg_restore: decisions closed (fingerprint changed) until reconcile
ops_restore_drill_integration_test.go:147: restore.sh:
    restored main.dump -> bb_it_0f69aa38ee29_unused
    restored ledger.dump -> bb_it_0f69aa38ee29_ledger_rs
ops_restore_drill_integration_test.go:156: reconciled after restore: seq 2 -> 8, applied 4, conflicts []
ops_restore_drill_integration_test.go:170: no resurrection: revoked grant DENY, purged asset lifecycle=purged with 0 stored versions, control ALLOW
ops_restore_drill_integration_test.go:182: ledger restored from the backup (older than the DB): reconcile refused (ledger: entry missing (pruned, rolled back, or wrong ledger): seq 8)
--- PASS: TestOpsBackupRestoreDrill (202.18s)
ok  github.com/EyalWorkNow/blackbox/services/control/cmd/control    104.531s
ok  github.com/EyalWorkNow/blackbox/services/control/internal/db    294.703s
```
The drill also asserts (silently on success): restore over an existing DB is refused; a tampered `main.dump`
is refused with `checksum mismatch` before anything is created; the backup directory is mode 0700.

### dev-demo acceptance (`deploy/dev-demo/smoke.sh` → `make demo-up` … `make demo-down`)
**Passed on the 10th attempt.** Ten attempts, each with its own `bb-e2-demo` stack (one Keycloak at
a time, torn down after every attempt — A7 `no containers/volumes left` passed every time). Failures, in order:
| Run | Failure | Fix |
|---|---|---|
| 1–2 | smoke's 600 s health wait fell through while Keycloak was still booting (reported as A1) | waits now explicit and long (`BB_POOL_KC_WAIT`, `DEMO_WAIT`) |
| 3 | `chmod 600 secrets/*` in gen-secrets.sh made the demo state dir untraversable | chmod files only |
| 4 | `keycloak not ready after 600s` | wait configurable (orchestrator: boots take up to 40 min) |
| 5 | kcadm `HTTP 401` mid-setup: the 60 s master-realm admin token expired between kcadm JVM starts | several attempts (6–9: `--no-config`, re-login per call — which consumed stdin, see 7) |
| 7 | progressed through Keycloak setup, `control migrate`, **`config OK: env=dev listen=127.0.0.1:57562 ops_listen="127.0.0.1:57563" datapool=enabled`**, then `data pool unavailable … openid-configuration: context deadline exceeded` | up.sh warms discovery and restarts control on exit 2 |
| 8 | `HTTP 401` again | raise the dev master-realm `accessTokenLifespan` via REST before kcadm |
| 9 | `curl: (28) Operation timed out after 30005 ms` on the Keycloak token endpoint | 600 s + retries |
| 10 | **PASSED** (A0–A7 below; tree 7b222f8) | |
All failures were Keycloak start/latency or dev-script robustness on a host at load 20–200, not control-plane
behaviour. Run 10, verbatim (`BB_POOL_NAME=bb-e2-demo`, ports 57560–57563; the A6 file count printed "1" because of
a grep alternation bug in smoke.sh, fixed afterwards — restore.sh itself verified all 3 MANIFEST checksums):
```
PASS A0 make demo-up: 2 synthetic tenants seeded (tenant b6ae419a-7359-47a6-b6c7-f95f03cfd2e9 tenant 3e4f0892-5d18-4db1-b7e3-1a35767457ac )
PASS A1 config OK: env=dev listen=127.0.0.1:57562 ops_listen="127.0.0.1:57563" datapool=enabled
PASS A2 healthz
PASS A3 readyz {"authz_ready": "ok", "database": "ok", "ledger": "ok", "rollback_anchor": "disabled-dev-only"}
PASS A4 metrics (11 series; not on the API port)
PASS A5 unauthenticated /v1/me -> 401 AUTH_REQUIRED
PASS A6 backup+restore (1 files checksummed; restored DB has 13 migrations)
pg_dump=pg_dump (PostgreSQL) 18.7 (Debian 18.7-1.pgdg12+5)
main_db=bb_pool authz_state(ledger_id reconciled_seq)=a38765e5-69a8-4460-9bea-398f771bc95e 0
ledger_db=bb_ledger ledger(ledger_id head_seq)=a38765e5-69a8-4460-9bea-398f771bc95e 0
PASS A7 teardown (make demo-down): no containers/volumes left for bb-e2-demo
rc=0
```


### Clean environment (`infra/ops/clean-env-test.sh`, commit f978c2a)
Fresh `debian:bookworm@sha256:1d04200c…` container, committed tree via `git archive`, only the prerequisites in
docs/ops/install.md, sibling PostgreSQL 18.7 + RustFS 1.0.6 on a private network, all `bb-e2-clean*` removed after.
Run 1 failed on the network (`proxy.golang.org … TLS handshake timeout` under host load) → module download retry added;
run 2 failed on my script (`make --version | head -1` → SIGPIPE under pipefail, rc=141) → fixed; run 3 (verbatim,
apt/download noise removed):
```
== clean container debian:bookworm@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75 (Go 1.27.4 from go.dev, verified by SHA-256)
== documented prerequisites (docs/ops/install.md)
/tmp/go.tgz: OK
go version go1.27.4 linux/arm64
pg_dump (PostgreSQL) 18.7 (Debian 18.7-1.pgdg12+5)
Python 3.11.2
GNU Make 4.3
== go mod download (retried: network only)
== make build
go build -trimpath -o bin/control ./services/control/cmd/control
== make smoke (real binary: refuses bad config, serves /v1/healthz, graceful stop)
go build -trimpath -o bin/control ./services/control/cmd/control
bash scripts/smoke.sh bin/control
{"time":"2026-11-30T10:52:34.210481719Z","level":"INFO","msg":"control listening","addr":"127.0.0.1:35109","env":"dev"}
smoke OK
== control config check (dev, data pool off)
config OK: env=dev listen=127.0.0.1:8080 ops_listen="" datapool=disabled
== control config check refuses an unsafe prod setting
config error: BLACKBOX_ROLLBACK_ANCHOR=disabled-dev-only is accepted only with BLACKBOX_ENV=dev (the anchor is not wired into `control`; joint DB+ledger rollback is NOT detected)
exit 2
== unit tests (services/control, packages/contracts)
ok  	github.com/EyalWorkNow/blackbox/services/control/cmd/bbkasdecide	0.609s
ok  	github.com/EyalWorkNow/blackbox/services/control/cmd/control	1.536s
ok  	github.com/EyalWorkNow/blackbox/services/control/internal/apierr	2.177s
ok  	github.com/EyalWorkNow/blackbox/services/control/internal/auth	1.529s
ok  	github.com/EyalWorkNow/blackbox/services/control/internal/checkpoint	1.957s
ok  	github.com/EyalWorkNow/blackbox/services/control/internal/config	1.013s
ok  	github.com/EyalWorkNow/blackbox/services/control/internal/db	0.610s
ok  	github.com/EyalWorkNow/blackbox/services/control/internal/kascap	1.135s
ok  	github.com/EyalWorkNow/blackbox/services/control/internal/pool	0.541s
ok  	github.com/EyalWorkNow/blackbox/services/control/internal/supervisor	0.525s
ok  	github.com/EyalWorkNow/blackbox/packages/contracts	0.584s
== integration subset (real PostgreSQL 18.7 + RustFS 1.0.6)
    migrate_guards_integration_test.go:39: newer schema: migrate: database schema is newer than this binary: migrations/9999_from_a_newer_release.sql is applied but not embedded in this binary
    migrate_guards_integration_test.go:50: out of order: migration migrations/0005_purge_scheduler.sql is pending but sorts before the applied migrations/0008_lookup_subject.sql of the same block (out of order): refusing
--- PASS: TestMigrateOrderingGuards (7.01s)
    ops_restore_drill_integration_test.go:143: after pg_restore: decisions closed (fingerprint changed) until reconcile
    ops_restore_drill_integration_test.go:156: reconciled after restore: seq 2 -> 8, applied 4, conflicts []
    ops_restore_drill_integration_test.go:170: no resurrection: revoked grant DENY, purged asset lifecycle=purged with 0 stored versions, control ALLOW
    ops_restore_drill_integration_test.go:182: ledger restored from the backup (older than the DB): reconcile refused (ledger: entry missing (pruned, rolled back, or wrong ledger): seq 8)
--- PASS: TestOpsBackupRestoreDrill (46.00s)
PASS
ok  	github.com/EyalWorkNow/blackbox/services/control/internal/db	53.300s
    ops_integration_test.go:48: readyz 200 {"status":"ready","checks":{"authz_ready":"ok","database":"ok","ledger":"ok","rollback_anchor":"disabled-dev-only"}}
    ops_integration_test.go:52: readyz 503 {"status":"not_ready","checks":{"authz_ready":"ok","database":"ok","ledger":"ok","rollback_anchor":"fail"}}
    ops_integration_test.go:56: readyz 200 {"status":"ready","checks":{"authz_ready":"ok","database":"ok","ledger":"ok","rollback_anchor":"ok"}}
    ops_integration_test.go:59: readyz 503 {"status":"not_ready","checks":{"authz_ready":"ok","database":"ok","ledger":"ok","rollback_anchor":"fail"}}
    ops_integration_test.go:66: readyz 503 {"status":"not_ready","checks":{"authz_ready":"fail","database":"ok","ledger":"ok","rollback_anchor":"disabled-dev-only"}}
    ops_integration_test.go:70: readyz 200 {"status":"ready","checks":{"authz_ready":"ok","database":"ok","ledger":"ok","rollback_anchor":"disabled-dev-only"}}
    ops_integration_test.go:85: readyz 503 {"status":"not_ready","checks":{"authz_ready":"ok","database":"ok","ledger":"fail","rollback_anchor":"disabled-dev-only"}}
--- PASS: TestReadyzReflectsDependencies (8.86s)
PASS
ok  	github.com/EyalWorkNow/blackbox/services/control/cmd/control	9.337s
== CLEAN-ENV TEST PASSED
rc=0
```

### Supply chain (local)
```
$ ruby infra/ops/workflow-audit.rb
workflow audit: 2 workflows, 43 uses: entries
workflow audit: OK
# same script on main before this change (images tag-only):
VIOLATION: ci.yml/integration: image postgres:18.7-bookworm not pinned by digest
VIOLATION: ci.yml/integration: docker run image rustfs/rustfs:1.0.6 not pinned by digest
$ ruby apps/desktop/scripts/check-release-workflow.rb      # with the new attest job
release pipeline invariants: OK
$ bash infra/ops/repro-build.sh                           # committed tree 42c0448, two trees, empty caches
REPRODUCIBLE control 2e674010a92c06c818dc2b55cc702d0bc2aabaef8dd8cfc7915b6b3b3f7886e3
REPRODUCIBLE bbkasdecide 7ec72321d2f14a12273fd9f7ce114546cd2f54c2eade5fa635bffd2e05356157
REPRODUCIBLE bbauditverify 3d1d690806a8e932dd40f7ea4251e4f5a98d72eed454d43ead14f04a58200f62
REPRODUCIBLE bbhelper 934221bd5dafe77b012d6f1dcf0c8b3ace00bb1d3805f3bebebeabbb4f4044c3
REPRODUCIBLE bbkasgw da3a81aad06732d54ed3c23b461bf31fe2f6ab9cb08bec228f7cfad177b72cc9
go: go version go1.27.4 darwin/arm64
$ cyclonedx-gomod v1.12.0 bin -json -licenses (control) → specVersion 1.6, 21 components
$ npm sbom --sbom-format cyclonedx --package-lock-only (apps/desktop) → specVersion 1.5, 122 components
$ python3 -I infra/ops/license-check.py control.cdx.json desktop-npm.cdx.json
license check: 143 components, 0 denied, 0 need review
$ npm audit --package-lock-only --audit-level=high (apps/desktop)
found 0 vulnerabilities
$ (services/bbhelper) go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...     # BEFORE
Vulnerability #1: GO-2026-6617 HTTP/2 server crash due to HPACK encoder race in net/http  Found in: golang.org/x/net@v0.58.0  Fixed in: v0.60.0
  (+ GO-2026-6612, GO-2026-6611, GO-2026-6610, GO-2026-6603; reachable, e.g. gateway.Gateway.ServeHTTP → httputil.ReverseProxy → http2.Transport.RoundTrip)
exit status 3
# AFTER go get golang.org/x/net@v0.60.0 (2026-10-08) → x/crypto v0.57.0, x/sys v0.48.0, x/text v0.42.0 (all ≥ 14 days old)
No vulnerabilities found.  Your code is affected by 0 vulnerabilities.
$ infra/ops/cert-expiry.sh 7 long.pem short.pem bad.pem
OK       long.pem (notAfter Dec 30 09:21:30 2026 GMT)
EXPIRING short.pem (notAfter Dec  3 09:21:30 2026 GMT, within 7 days)
UNREADABLE bad.pem
rc=1
```
CI `supply-chain` job on e6509b6 (linux/amd64): reproducible on CI too (`REPRODUCIBLE control 584b158b…`,
`bbkasdecide 8042cfbb…`, `bbauditverify d05d3e19…`, `bbhelper d9b19954…`, `bbkasgw 81916d2c…`);
`license check: 633 components, 0 denied, 4 need review` — the 4 are OpenTDF modules under `BSD-3-Clause-Clear`
(explicitly no patent grant; ties to OPEN-008 / docs/legal/opentdf-patents.md; human legal decision).
CI `supply-chain` job (first run on the PR): workflow audit, reproducible builds, all SBOMs (Go, npm, cargo),
license check, bbhelper govulncheck and npm audit passed; **`cargo audit` of `crates/e2ee-proto` FAILED** — real
finding OPS-S5:
```
error: 2 vulnerabilities found!
Crate: crypto-bigint     Version: 0.5.5  ID: RUSTSEC-2026-0387  Multiple timing variability issues in operations intended to be constant-time  Solution: >=0.7.6
Crate: curve25519-dalek  Version: 4.1.3  ID: RUSTSEC-2026-0620  Scalar Multiplication Arithmetic Bug in AVX-512 Backend               Solution: >=5.1.0
```
Triage (`docs/security/e2ee-proto-advisories.md`): RUSTSEC-2026-0387 **fixed** (p256 0.14.0 → crypto-bigint 0.7.11;
38 changed crates all ≥ 14 days old; `cargo test --locked` 27/27 in a rust 1.100 container). RUSTSEC-2026-0620
**unreachable, accepted, tracked, not ignored** (stable toolchain; fix eligible 2026-12-13; blocked on snow ^4.1.3).
CI `supply-chain` on 9ba9dfc: `REPRODUCIBLE control 70ee6b1c…`, `license check: 651 components, 0 denied, 4 need review`,
bbhelper govulncheck `No vulnerabilities found`, npm `found 0 vulnerabilities`, cargo audit: only
`Crate: curve25519-dalek ID: RUSTSEC-2026-0620` → job red by design; not part of `ci-ok`.
Not run locally: cargo SBOMs and `cargo audit` of `crates/e2ee-proto` (no Rust toolchain on this workstation);
the `attest` job (runs only on a `desktop-v*` tag). They run in CI (`supply-chain` job) / at the first release.

## Mutation checks (each reverted; verified with a diff of the mutated copy)
Unit mutations ran on a scratch copy of the tree (`go test ./services/control/cmd/control/ ./services/control/internal/config/`),
integration mutations on a second copy with its own containers (`IT=bb-e2-mut`, ports 57570–57572).
| # | Mutation | Result |
|---|---|---|
| U1 | config check accepts `BLACKBOX_ROLLBACK_ANCHOR=disabled-dev-only` in prod | KILLED: `TestConfigCheck/prod_anchor_opt-out_refused` (+ `TestReconcileRefusesAnchorOptOutOutsideDev` ran into the 10-min timeout, i.e. prod reconcile started) |
| U2 | key-file mode check removed | KILLED: `TestConfigCheck/prod_world-readable_key_refused` |
| U3 | owner/reader DSN TLS check removed | KILLED: `TestConfigCheck/prod_owner_DSN_plaintext_refused` |
| U4 | a failing readiness check still reports ready | KILLED: `TestReadyz/one_failing`, `TestMetricsOnlyOnOpsListener` |
| U5 | readiness returns the error text to the client | KILLED: `TestReadyz/one_failing` (leak check) |
| U6 | `/metrics` also registered on the API listener | KILLED: `TestMetricsOnlyOnOpsListener` |
| U7 | ops listen address not validated | KILLED: `TestOpsListenAddr` |
| I1 | `ErrSchemaNewer` guard removed (`if false && !known[a]`) | KILLED: `older binary on a newer schema: <nil>` |
| I2 | (first version) global out-of-order guard removed | KILLED: migration re-applied → `function "lookup_subject" already exists` |
| I2b | per-block out-of-order guard removed | KILLED: `migration migrations/0005_purge_scheduler.sql: ERROR: relation "purge_scheduler" already exists` |
| S1 | `restore.sh` checksum verification removed, tampered `main.dump` | KILLED: original prints `restore: MANIFEST checksum mismatch (main.dump)`; mutant proceeds to the server (`restore: cannot query the server` with a dead `BB_PG_EXEC`); the drill test asserts the mismatch message |
| S2 | workflow audit on mutated workflow copies (checkout `@v7`, ci.yml without top-level `permissions`, `contents: write` on build-macos) | KILLED: 9 VIOLATION lines, exit 1 |
| S3 | `license-check.py` on an SBOM with `AGPL-3.0-only` injected (and `GPL-2.0-only OR MIT` elsewhere) | KILLED: `DENY … AGPL-3.0-only`, `1 denied`, exit 1; the OR expression passes |
| S4 | reproducible build without `-trimpath` | differs: `38c16b33…` vs `dfd65847…` (with `-trimpath`: identical) |
Reproducing the unit mutations: `python3 mutate.py` style edits listed above; each edit was asserted to match exactly once
before the run and reverted after it; the unmutated tree passes (`ok …/cmd/control`, `ok …/internal/config`).

## Review round 1 (orchestrator, on eef7208) — fixes
| # | Finding | Fix | Test |
|---|---|---|---|
| 1 MED | public `/v1/readyz` hit DB+ledger per call (DoS) | readiness served only on the ops listener (`GET /readyz`), evaluation cached 2 s, one evaluator at a time; `/metrics` uses the cache; public API keeps dependency-free `/v1/healthz`; contract no longer lists `/readyz` | `TestReadinessCached` (51 probes → 1 evaluation), `TestMetricsOnlyOnOpsListener`, contract `GET /v1/readyz → 404`, `TestReadyzReflectsDependencies` |
| 2 MED | verify-full substring match bypassable | shared `services/internal/pgtls.VerifyFull` (pgconn.ParseConfig: TLS, no InsecureSkipVerify, ServerName, every fallback; repeated `sslmode` refused); used by control `config.Load`/`config.Safety` and by `secretsbroker.checkDSN` | `TestVerifyFull` (incl. `?sslmode=verify-full&sslmode=disable`, `application_name=sslmode=verify-full`), `TestFallbackMustVerify`, secretsbroker unit tests |
| 3 MED | prod-unsafe checks only in `config check` | `config.Safety` runs at startup of every command (serve, migrate, ledger-init, reconcile), strict unless `BLACKBOX_ENV=dev` (unset = strict); `up.sh` passes `BLACKBOX_ENV=dev`; BBKD anchor gating referenced to PR #30, bbidissuer to PR #35 | `TestSafety`, `scripts/smoke.sh` (3 new exit-2 cases on the real binary) |
| 4 MED | license expressions/combination | recursive-descent SPDX parser (parentheses, AND tighter than OR, WITH), most restrictive across declared + evidence | `infra/ops/license_check_test.py` (24 expressions) — in CI `go` job |
| 5 LOW/MED | restore MANIFEST | exact file set required; optional `ssh-keygen -Y` signature (`BB_BACKUP_SIGN_KEY` / `BB_BACKUP_ALLOWED_SIGNERS`); docs say integrity-only / naive tampering unless signed | `infra/ops/test-backup-scripts.sh` (9 cases) — in CI `go` job |
| 6 LOW | attest wildcard | two downloads by exact artifact name | release invariants checker OK, workflow audit OK |
| 7 LOW | passwords in argv | clean-env-test: `--env-file` (0600) + PGPASSFILE; kc-setup curl: password and bearer token via stdin; backup docs: PGPASSFILE / local socket. Remaining (dev-only, pre-existing pattern): `kcadm config credentials --password` and `psql -v ..._pw` inside dev containers in `up.sh`/`kc-setup.sh` | kc-setup change NOT executed (no Keycloak stacks allowed now) |
| 8 LOW | proxies/ops bind/audit DSN/tenants file | proxies: no IPv4 < /8, IPv6 < /32 outside dev; ops listener all-interfaces outside dev only with `BLACKBOX_OPS_LISTEN_ALLOW_ANY=yes`; AUDIT_DSN TLS and TENANTS_FILE mode in Safety | `TestProxiesAndOpsBreadth`, `TestSafety` |
| 9 LOW | govulncheck 13 days old | bbhelper CI step pins v1.9.0 until 2026-12-01; root `go.mod` pin (main) documented as exception | local run: no vulnerabilities called |
| 10 doc | migration guard / 0007 | 0007 documented as permanently unusable once 0008 is applied | — |

dev-demo evidence: smoke.sh/demo.sh/up.sh/kc-setup.sh changed in this round (readyz on ops port, BLACKBOX_ENV=dev for operator
commands, credentials via stdin). Per orchestrator instruction (host load ~230) no Keycloak stack was run; the A0–A7
result above is from the previous script version and must be re-run on integrated main (orchestrator).

Mutations (scratch copy, each reverted):
```
KILLED R1 pgtls ignores InsecureSkipVerify | --- FAIL: TestVerifyFull (0.00s) / FAIL / FAIL	github.com/EyalWorkNow/blackbox/services/internal/pgtls	0.016s
SURVIVED R2 pgtls ignores fallbacks (first run: no test reached the fallback loop) → TestFallbackMustVerify added; re-run: KILLED R2b | --- FAIL: TestFallbackMustVerify / plaintext fallback accepted
KILLED R3 unset BLACKBOX_ENV not strict | --- FAIL: TestSafety (0.00s) / FAIL / FAIL	github.com/EyalWorkNow/blackbox/services/control/internal/config	0.023s
KILLED R4 Safety skips AUDIT_DSN | --- FAIL: TestSafety (0.00s) / FAIL / FAIL	github.com/EyalWorkNow/blackbox/services/control/internal/config	0.046s
KILLED R5 Safety skips tenants file | --- FAIL: TestSafety (0.01s) / FAIL / FAIL	github.com/EyalWorkNow/blackbox/services/control/internal/config	0.051s
KILLED R6 broad trusted proxies accepted | --- FAIL: TestProxiesAndOpsBreadth (0.00s) / FAIL / FAIL	github.com/EyalWorkNow/blackbox/services/control/internal/config	0.017s
KILLED R7 ops listener on all interfaces accepted | --- FAIL: TestProxiesAndOpsBreadth (0.00s) / FAIL / FAIL	github.com/EyalWorkNow/blackbox/services/control/internal/config	0.017s
KILLED R8 readiness not cached | --- FAIL: TestReadinessCached (1.13s) / FAIL / FAIL	github.com/EyalWorkNow/blackbox/services/control/cmd/control	1.212s
KILLED R9 readyz also on the public API | --- FAIL: TestResponsesMatchContract (0.01s) / --- FAIL: TestResponsesMatchContract/GET_/v1/readyz (0.00s) / --- FAIL: TestMetricsOnlyOnOpsListener (0.00s)
KILLED R10 Safety not enforced at startup | FAIL: 'env BLACKBOX_ENV=prod BLACKBOX_ROLLBACK_ANCHOR=disabled-dev-only /tmp/bb-e2-mut-control migrate' exited 1, want 2
KILLED R11 license AND/OR precedence swapped | FAIL: test_expressions (__main__.Verdict.test_expressions) (expr='MIT OR GPL-3.0-only') / AssertionError: 'deny' != 'allow' / FAIL: test_expressions (__main__.Verdict.test_expressions) (expr='MIT OR GPL-2.0-only AND AGPL-3.0-only')
KILLED R12 license combine least restrictive | FAIL: test_most_restrictive_across_declared_and_evidence (__main__.Verdict.test_most_restrictive_across_declared_and_evidence) / AssertionError: 'allow' != 'deny' / FAILED (failures=1)
KILLED R13 restore exact file set dropped | FAIL missing entry refused: want 'must list exactly' got: WARNING: MANIFEST not signature-checked (integrity only; set BB_BACKUP_ALLOWED_SIGNERS) / FAIL extra entry refused: want 'must list exactly' got: WARNING: MANIFEST not signature-checked (integrity only; set BB_BACKUP_ALLOWED_SIGNERS) / FAIL d
KILLED R14 restore signature not verified | FAIL wrong signer refused: want 'does not verify' got: MANIFEST signature verified (bb-backup) / FAIL attacker rewrote dump AND MANIFEST → signature refuses: want 'does not verify' got: MANIFEST signature verified (bb-backup)
```
Integration re-run after the fixes (PG 18.7 + RustFS 1.0.6, `IT=bb-e2-it`):
```
--- PASS: TestReadyzReflectsDependencies (4.40s)
--- PASS: TestMigrateRefusesPrivilegedOwner (0.04s)
ok  	github.com/EyalWorkNow/blackbox/services/control/cmd/control	4.524s
--- PASS: TestMigrateOrderingGuards (3.20s)
--- PASS: TestOpsBackupRestoreDrill (21.50s)
ok  	github.com/EyalWorkNow/blackbox/services/control/internal/db	24.773s
```
Real binary: `make smoke` → `smoke OK` (incl. the 3 startup refusals); `healthcheck.sh` against `control` (dev, ops listener)
→ `readyz 200 {"status":"ready","checks":{}}`, `bb_ready 1`, exit 0; `GET /v1/readyz` on the API port → 404.

## Round 3 (owner directive 2026-11-30): merge of main (#30/#33/#35), RUSTSEC-2026-0620 scoped exception, owner setup doc
- Merged origin/main f8ab080. Conflicts resolved by keeping main's command dispatcher, anchor wiring (`anchorwire`) and
  datapool stack (`BB_POOL_PORT_BASE`), then re-applying: `control config check`, startup `config.Safety` (now the shared
  rule: only exactly `dev`/`test` is development), ops listener; `/readyz` `rollback_anchor` now reports the wired reader
  Anchor through `checkpoint.Anchor.Status()` (no WORM/ledger access per probe); `config check` also runs
  `anchorwire.Load(Reader)`; Safety covers `BLACKBOX_LEDGER_STATE_KEY_FILE` and `BLACKBOX_ANCHOR_WORM_CREDENTIALS_FILE`.
- Isolation of `crates/e2ee-proto` (static, from the committed manifests/locks):
```
== Cargo manifests: apps/desktop/src-tauri/{Cargo.toml,Cargo.lock}, crates/e2ee-proto/{Cargo.toml,Cargo.lock} (no root workspace)
== path/git deps in apps/desktop/src-tauri/Cargo.toml: (none)
== e2ee-proto|snow|curve25519-dalek|x25519-dalek in apps/desktop/src-tauri/Cargo.lock: (none)
== references to crates/e2ee-proto outside the crate: .github/workflows/ci.yml (SBOM + audit steps only)
```
  `cargo tree` was not run for the desktop crate (no local Rust toolchain; a container run would fetch the full Tauri
  dependency set on a loaded host); the lock file is the complete resolved package set, so the check above is
  equivalent, and `cargo-audit-scoped.sh` repeats it on every CI run.
- curve25519-dalek 5.1.0: crates.io `created_at 2026-11-29T06:38:12Z`, not yanked → eligible 2026-12-13. snow: latest
  release 0.10.0 (2025-07-19); its Cargo.toml (release and main branch) pins `curve25519-dalek = "4.1.3"` → cannot use 5.x.
- Scoped, expiring exception tests (`infra/ops/test-cargo-audit-scoped.sh`, stubbed `cargo audit`):
```
PASS before expiry: ignore passed, isolation checked
PASS before expiry: isolation line
PASS on expiry day still active
PASS after expiry fails
PASS after expiry exit 1
PASS desktop: audit runs
PASS desktop: exit 0
PASS desktop audited with no ignores
PASS exception for desktop refused
PASS exception for desktop exit 1
PASS prototype inside a shipped lock refuses the exception
PASS isolation broken exit 1
```
  Mutations: A1 expiry check removed → KILLED ("after expiry fails"); A2 exception allowed for any dir → KILLED
  ("exception for desktop refused"); A3 isolation check removed → SURVIVED on the first run (no test placed the
  prototype in a shipped lock) → test added → KILLED.
- Integration after the merge (PG 18.7 + RustFS, `IT=bb-e2-it`): `--- PASS: TestDataPoolE2E (12.63s)`,
  `--- PASS: TestReadyzReflectsDependencies`, `--- PASS: TestMigrateRefusesPrivilegedOwner`, `--- PASS: TestMigrateOrderingGuards`
  ("0005 … sorts before the applied migrations/0009_membership_ledger.sql of the same block"), `--- PASS: TestOpsBackupRestoreDrill`
  ("no resurrection: …"), `rc=0`. `make lint`, `go test ./...`, `make smoke` green.
- `docs/ops/github-owner-setup.md`: click-paths + `gh api` commands for branch protection, required checks (and the
  criterion for `supply-chain`), CODEOWNERS, `desktop-v*` tag ruleset, `desktop-release` environment, signing secrets,
  secret scanning/push protection, Actions defaults. No setting was changed by any agent.

## Round 4 (re-review of 45700d7) — merge of main ca0e6c9 (#34, #36) and fixes
| # | Finding | Fix | Test / mutation |
|---|---|---|---|
| NEW-1 HIGH | idle server went 503 after MaxAge (passive `Anchor.Status()`) | the readiness probe calls `Anchor.Snapshot(ctx)` (bounded by the check timeout), which starts the single-flight WORM refresh when due; no change in `internal/checkpoint`/`anchorwire` | `TestReadyzAnchorIdleServer` (real RustFS Object Lock bucket, real ledger, running checkpoint writer, MaxAge 3 s): fresh 200 → idle 4 s 200 → WORM broken 503 → WORM back 200. Mutation N1 (passive Status) KILLED: "idle server with a healthy WORM went not-ready after MaxAge: 503" |
| NEW-2 | checks ran under the first caller's request ctx | `evaluate()` runs checks under `context.Background()` with per-check timeouts | `TestReadinessIgnoresCallerContext`; mutation N2b (request ctx) KILLED (first mutation N2 was not faithful and survived; replaced) |
| NEW-3 | expiry not validated | `^\d{4}-\d{2}-\d{2}$` + real date + ≤ 30 days ahead | never / 2026-1-1 / 2026-02-30 / 20261213 / 2026-W50-7 / 2099-01-01 / +31 d refused, +30 d accepted; mutations N3 (cap) KILLED, N3b (format; Python alone accepts ISO basic/week forms) KILLED after adding those cases |
| NEW-4 | isolation with a missing shipped lock passed | missing `Cargo.lock`/`Cargo.toml` → `ISOLATION UNVERIFIABLE`, exception refused | test + mutation N4 KILLED |
| NEW-5 | restore.sh comments | header describes the wired anchor (#30) and the signature requirement | — |
| residual | restore unsigned in prod | outside `BLACKBOX_ENV=dev|test` an unsigned MANIFEST is refused unless `--allow-unsigned` | 4 new cases (prod/unset refused, `--allow-unsigned` proceeds, signed proceeds); mutation R1 KILLED |
| residual | bbkasdecide DSNs | `need()` requires `pgtls.VerifyFull` for every `*_DSN` unless `BBKD_ENV` is `dev`/`test` | `TestNeedRequiresVerifiedTLSOutsideDev`; mutation R2 KILLED |
| residual | tag ruleset admin bypass | documented: admins bypass; use a release-manager team, environment reviewers remain the second gate | — |
Integration (PG 18.7 + RustFS): `--- PASS: TestReadyzAnchorIdleServer (9.43s)`, `--- PASS: TestDataPoolE2E (14.24s)`,
`--- PASS: TestReadyzReflectsDependencies`, `--- PASS: TestMigrateOrderingGuards`, `--- PASS: TestOpsBackupRestoreDrill`, `rc=0`.
Script tests: cargo-audit-scoped 29/29, backup/restore 13/13, license parser OK; `make lint`, `go test ./...`, `make smoke` green.

## Files changed outside docs
- `services/control/cmd/control/{ops.go,configcheck.go,main.go,datapool.go}`, `internal/config/config.go`, `internal/db/db.go`
- `packages/contracts/openapi.yaml`: `/readyz` + `Readiness` schema (contract test covers it)
- `infra/dev/datapool/{up.sh,compose.yaml,provision.sh}`: name/ports overridable (defaults unchanged), reconciler gets
  `BLACKBOX_ENV=dev`, `control config check` before start, ops listener, explicit Keycloak wait failure
- `Makefile`, `.github/workflows/ci.yml` (digest pins, `supply-chain` job — NOT in `ci-ok`), `release-desktop.yml` (`attest` job)
- `services/bbhelper/go.mod/go.sum`: x/net v0.60.0 (+ x/crypto, x/sys, x/text)

## Open findings / gaps (ids used in docs/ops)
- **OPS-F1 (blocker for every non-dev package):** the rollback anchor is not wired into `control`; `control reconcile`
  now refuses the dev-only opt-out outside dev, and `/v1/readyz` is 503 outside dev. Joint DB+ledger restore is
  not detected without it.
- OPS-K1 scope key single, no kid (rotation needs a window); OPS-K2 ledger receipt key cannot be rotated;
  OPS-K3 KAS key rotation untested; OPS-C1 no CA overlap for certificate rotation.
- OPS-G1 metrics missing (reconcile lag, outbox/dead letters, purge backlog, anchor age); OPS-G2 backups not
  encrypted by the script; OPS-G3 no PITR/WAL; OPS-G4 no load test; OPS-G6 no `bbkasdecide` config check.
- OPS-S2 no container image scanner; OPS-S3 no server-binary release/provenance; OPS-S4 desktop reproducibility not evaluated.
- OPS-O1/O2 no offboarding/export CLI; OPS-D1 no systemd/Kubernetes artifacts; OPS-U1 expand/contract not enforced.
- The migration ordering guard is per hundred-block (registry reservations 0009–0011, 0104–0109, 0201–0205 stay valid).

- CI `secrets` (gitleaks, all refs) turned red on the second push because of commits that are NOT on this branch
  (`7c36454` on `origin/integration/e2e-env`, `services/control/cmd/bbkasdecide/anchor.go`, generic-api-key; and
  `8c55384`, `services/sandbox/sandbox_test.go`). `gitleaks … --log-opts=42c0448..HEAD` on this branch: no leaks found.
  Flagged to the orchestrator; nothing changed in gitleaks config.

## Decisions needed from a human
1. Branch protection / rulesets / environment settings in docs/ops/supply-chain.md §Required HUMAN settings
   (not changed here), incl. whether the new `supply-chain` job becomes a required check.
2. Whether to accept that non-dev deployments are blocked until OPS-F1 (anchor wiring) lands.
3. Backup encryption tool and custody (OPS-G2).

Personal-data pre-commit check: clean.
