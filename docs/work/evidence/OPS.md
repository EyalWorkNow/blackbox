# OPS evidence: operational readiness, supply chain, deployment packages (workstream E)

- Date: 2026-11-30 · Author: Claude (workstream E) · Branch `ops/readiness` (from main 42c0448) · PR #27 (draft)
- Evidence level: code items **INTEGRATION_TESTED** (local PostgreSQL 18.7 + RustFS 1.0.6, own containers `bb-e2-*`,
  ports 57550–57572); runbooks DOCUMENTED; deployment packages: dev-demo INTEGRATION_TESTED, others
  DOCUMENTED-ONLY / BLOCKED. Not AI_REVIEWED (no independent reviewer ran), not HUMAN_REVIEWED.
- Host note: the shared workstation ran at load averages 30–200 during this work; several timeouts were raised
  for tests on purpose (readiness check timeout in the integration test only, Keycloak wait in `up.sh`). The
  production defaults are unchanged (5 s per readiness check).

## Status per item
| # | Item | Status | Where |
|---|---|---|---|
| 1a | Fresh installation runbook + dev-demo | INTEGRATION_TESTED (dev-demo) | docs/ops/install.md, deploy/dev-demo |
| 1b | `control config check` (refuses unsafe prod settings) | UNIT_TESTED + mutation-tested | cmd/control/configcheck.go |
| 1c | Startup/shutdown | INTEGRATION_TESTED (dev) | docs/ops/startup-shutdown.md |
| 1d | `/v1/readyz` (db, ledger, authz_ready, anchor) | INTEGRATION_TESTED + mutation-tested | cmd/control/ops.go |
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
| 5 | Deployment packages | dev-demo INTEGRATION_TESTED; single-tenant DOCUMENTED-ONLY/BLOCKED; enterprise + multi-tenant BLOCKED | deploy/ |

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
--- PASS: TestReadyzReflectsDependencies (99.76s)
--- PASS: TestMigrateRefusesPrivilegedOwner (4.70s)
migrate_guards_integration_test.go:36: newer schema: migrate: database schema is newer than this binary: migrations/9999_from_a_newer_release.sql is applied but not embedded in this binary
__ORDER__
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

__DEMO__

__CLEAN__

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
Not run locally: cargo SBOMs and `cargo audit` of `crates/e2ee-proto` (no Rust toolchain on this workstation);
the `attest` job (runs only on a `desktop-v*` tag). They run in CI (`supply-chain` job) / at the first release.

## Mutation checks (each reverted; verified with a diff of the mutated copy)
Unit mutations ran on a scratch copy of the tree (`go test ./services/control/cmd/control/ ./services/control/internal/config/`),
integration mutations on a second copy with its own containers (`IT=bb-e2-mut`, ports 57570–57572).
__MUT__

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

## Decisions needed from a human
1. Branch protection / rulesets / environment settings in docs/ops/supply-chain.md §Required HUMAN settings
   (not changed here), incl. whether the new `supply-chain` job becomes a required check.
2. Whether to accept that non-dev deployments are blocked until OPS-F1 (anchor wiring) lands.
3. Backup encryption tool and custody (OPS-G2).

Personal-data pre-commit check: clean.
