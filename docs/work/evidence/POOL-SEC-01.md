# POOL-SEC-01 evidence: Data Pool on DATA-04, guest revocation, step-up, rate limits, deny audit, retention, catalog

- Date: 2026-11-29. Author: Claude (POOL track, workstream D). Branch `pool/vertical-slice`, rebased onto `data-04-deletion-lifecycle` (PR #7).
- Evidence level: **INTEGRATION_TESTED + ADVERSARIAL_TESTED** locally (PostgreSQL 18.7, RustFS 1.0.6, Keycloak 26.8.2 with TOTP). **AI_REVIEWED** (author only). Not HUMAN_REVIEWED, not SECURITY_APPROVED, not run in CI yet.

## Environment
```
docker run -d --name bb-pg-ws-d --rm -p 127.0.0.1:55442:5432 -e POSTGRES_USER=bb_owner -e POSTGRES_PASSWORD=local-test-only -e POSTGRES_DB=blackbox postgres:18.7-bookworm
docker run -d --name bb-s3-ws-d --rm -p 127.0.0.1:55452:9000 -e RUSTFS_ACCESS_KEY=bb-it-access -e RUSTFS_SECRET_KEY=local-test-only-secret rustfs/rustfs:1.0.6 /data
export BLACKBOX_TEST_PG_OWNER_DSN='postgres://bb_owner:local-test-only@127.0.0.1:55442/blackbox?sslmode=disable'
export BLACKBOX_TEST_S3_ENDPOINT=http://127.0.0.1:55452 BLACKBOX_TEST_S3_ACCESS_KEY=bb-it-access BLACKBOX_TEST_S3_SECRET_KEY=local-test-only-secret
# Keycloak mode additionally (dev stack infra/dev/datapool, kc-setup.sh enrols TOTP + AMR mapper):
export BLACKBOX_TEST_KEYCLOAK_ISSUER=http://127.0.0.1:18220/realms/blackbox BLACKBOX_TEST_KEYCLOAK_USERS_FILE=infra/dev/datapool/secrets/users.env
```

## Runs (actual output)
`go test -count=1 -tags integration ./...` (local issuer):
```
ok  	github.com/EyalWorkNow/blackbox/packages/contracts	0.020s
ok  	github.com/EyalWorkNow/blackbox/services/control/cmd/control	5.847s
ok  	github.com/EyalWorkNow/blackbox/services/control/internal/apierr	0.026s
ok  	github.com/EyalWorkNow/blackbox/services/control/internal/auth	0.018s
ok  	github.com/EyalWorkNow/blackbox/services/control/internal/config	0.012s
ok  	github.com/EyalWorkNow/blackbox/services/control/internal/db	14.889s     <- DATA-01..04 suites unchanged, pass with 0100/0101 applied
ok  	github.com/EyalWorkNow/blackbox/services/control/internal/pool	0.014s
```
(27 `TestDataPoolE2E` subtests, 0 failures.) Real Keycloak, `go test -count=1 -tags integration -v ./services/control/cmd/control/`:
```
datapool_integration_test.go:404: IdP: Keycloak http://127.0.0.1:18220/realms/blackbox
--- PASS: TestDataPoolE2E (3.44s)
pool_catalog_integration_test.go:197: catalog clean; 18 mutations each detected; owner TRUNCATE refused on 12 tables
--- PASS: TestPoolCatalog (0.47s)
pool_restore_integration_test.go:81: restore replay: {FromSeq:0 ToSeq:1 Entries:1 Applied:1 Conflicts:[]}
--- PASS: TestPoolRestoreReplaysGuestRevocation (9.77s)
ok  	github.com/EyalWorkNow/blackbox/services/control/cmd/control	13.699s
```
`TestPoolRedeemFunctionAdversarial` was added after that Keycloak run and has run in local-issuer mode only (`--- PASS (0.71s)`). Keycloak AMR claims seen by a probe: `investor-one amr=[pwd otp]`, `outsider amr=[pwd]`, also on a **fresh** Keycloak container set up only by `kc-setup.sh` (run twice: idempotent). `go vet`, `go vet -tags integration`, `go tool staticcheck` (with and without the integration tag) and `gofmt -l`: clean.

## Capabilities
| Capability | Status | Tests |
|---|---|---|
| Rebase onto DATA-04, numbering 0100+, no tracked-column write outside `db.Lifecycle` | INTEGRATION_TESTED | `internal/db` suite green with pool migrations; direct `UPDATE` of `grants.revoked_at`, `assets.lifecycle`, `memberships.status` as `bb_app` → 42501 |
| Guest revocation API (`POST /v1/rooms/{id}/guests/{m}/revoke`), member removal (`POST /v1/members/{id}/remove`), asset-grant revoke: ledgered | INTEGRATION_TESTED, ADVERSARIAL_TESTED | "guest revocation is ledgered…", "membership removal is permanent…", `TestPoolRestoreReplaysGuestRevocation` |
| Expiring, single-use invitations | INTEGRATION_TESTED (existing + concurrency) | "single use under concurrency" (1 of 6 wins), "expired invitation refused" |
| Step-up MFA for redemption (amr/acr + `auth_time` ≤ 15 min; RFC 9470 challenge), Keycloak TOTP realm | INTEGRATION_TESTED against real Keycloak | "step-up MFA is required…", `TestStepUp` (unit) |
| Rate limiting: redemption per subject (10, 1/6 s) and per address (30, 1/2 s); failed auth per address (20, 1/3 s) | INTEGRATION_TESTED (single process) | "rate limits…" |
| Deny audit events (decision deny, reason_code, no token/email) | INTEGRATION_TESTED | "audit: denials…", contract validation of every event |
| Fail closed when not reconciled / stale / restored | INTEGRATION_TESTED, ADVERSARIAL_TESTED | "fail closed…", restore test |
| Retention + tombstone/restore through Lifecycle | INTEGRATION_TESTED | "retention and tombstone/restore…", "tombstoned document disappears from the published room" |
| Catalog checks for schema `pool` (own file) | INTEGRATION_TESTED + self-mutation | `TestPoolCatalog` |
| Review of privileged functions | AI_REVIEWED | `docs/security/pool-privileged-functions.md` |
| Upload / secure viewing | DESIGNED, BLOCKED (STORAGE, INGEST, TDF, VIEW) | `docs/security/pool-upload-viewing-design.md` |

## Mutations (`python3 -I infra/dev/datapool/mutations.py <root>`, real PostgreSQL, file restored after each)
```
M1 guest revoke not ledgered: KILLED            (guest revocation…, TestPoolRestoreReplaysGuestRevocation)
M2 step-up always satisfied: KILLED             (forwarded link…, step-up MFA…)
M3 rate limiter never limits: KILLED            (rate limits…)
M4 no deny audit for mutations: KILLED          (audit: denials…)
M5 no deny audit for redemptions (SQL): KILLED  (audit: denials…)
M6 invitation not single-use (SQL): KILLED      (NDA…single use, single use under concurrency)
M7 invitation never expires (SQL): KILLED       (expired invitation refused)
M8 no fail-closed authz check: KILLED           (fail closed…, TestPoolRestoreReplaysGuestRevocation)
M9 tombstone/restore not applied: KILLED        (retention and tombstone/restore…, tombstoned document…)
M10 retention floor not set: KILLED             (retention and tombstone/restore…)
M11 member removal not applied: KILLED          (membership removal is permanent…)
M12 SQL ignores step-up (Go still challenges): KILLED (step-up MFA…: refusal consumed the invitation)
M13 membership-inactive check dropped (SQL): KILLED   (membership removal is permanent…)
M14 admin check dropped on guest revoke: KILLED (guest revocation…)
M15 redeem leaves its self-signed scope behind (SQL): KILLED (TestPoolRedeemFunctionAdversarial: "function left scope … behind")
```
Plus 18 catalog regressions applied and detected inside `TestPoolCatalog`.

## Binary
`infra/dev/datapool/up.sh` against the compose stack ran these, in order: `control ledger-init` (separate database `bb_ledger`), `control migrate` (0001–0004, 0100, 0101, scope and ledger keys), `control reconcile` (logged `"reconciled","from_seq":0,"to_seq":0`) and the server. Observed: `/v1/healthz` → ok, an unauthenticated redeem → 401, and `bb.authz_state` fresh with a fingerprint. Authenticated paths were exercised through `Routes()` in the tests, not through the binary.

## Findings
- Fixed: the 0100 trigger functions kept the default PUBLIC EXECUTE (found by `TestPoolCatalog`; 0101 revokes it).
- Fixed during the work: the redemption transaction rolled back on "zero rows", which discarded the deny events (found by the deny-audit test).
- Fixed: the Keycloak AMR reference `maxAge=0` made `amr` intermittently empty. It is now 900 s, the same as the step-up window.
- Open: see D-pool-rooms.md "Remaining security requirements".
