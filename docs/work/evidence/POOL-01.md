# POOL-01 evidence: workspace and catalog

- Date: 2026-11-29 · Author: Claude (BE, workstream D)
- Evidence level: **INTEGRATION_TESTED** (real PostgreSQL 18.7 + real Keycloak 26.8.2, local; the same test runs in CI with an in-process OIDC issuer). **AI_REVIEWED** (round 1, fixes applied). Not HUMAN_REVIEWED, not VERIFIED.
- Acceptance: *User sees only authorized metadata and counts.*

## Starting state
`bb.assets` (owner, classification, lifecycle) existed with RLS; no catalog structure, no API beyond `/v1/healthz`, no token validation. An interrupted earlier session had left an unverified draft (compose, realm, `auth/`, an older `0100_datapool.sql` written for the pre-0002 scope format, `privileges_datapool.go`). It was rebased onto `data-03-tx-boundaries` (31635c9) and reworked, not discarded: the verifier and realm were kept; the migration was rewritten for transaction-bound scopes and schema `pool`; unused tables (uploads, idempotency, member invitations) were dropped.

## Design
| Concern | Mechanism | Where |
|---|---|---|
| Catalog structure | `pool.datasets` (per workspace) → `pool.folders` (tree, parent in same dataset via composite FK) → `pool.asset_meta` (name, content type, tags, provenance source+note, retention date) on top of `bb.assets` (owner, classification, lifecycle) | `0100_datapool.sql` |
| Tenant | Bearer access token verified (JWKS signature, iss, aud ∋ bb-control, azp allow-list, typ=Bearer, exp) → `bb.resolve_subject` → candidate tenants from `pool.subject_tenant_ids` (SECURITY DEFINER, index unreadable by app) → `X-BB-Tenant` may only select among them → membership re-read **inside** the scoped transaction | `auth/`, `pool/service.go` |
| Authorization | One SQL predicate `visibleAsset` used by every list, count and get: admin = all non-purged; member = active and (owner or unrevoked, unexpired `metadata` grant); guest/auditor = no catalog | `pool/catalog.go` |
| Counts | `asset_count` (datasets, folders) and `total` (asset list) are computed with the same predicate as the items | `pool/catalog.go` |
| Pagination | cursor = after-id + HMAC(tenant, membership, list kind + filters, after-id) with a key derived from the scope key | `pool/service.go` |
| Isolation | RLS ENABLE+FORCE, permissive + RESTRICTIVE policy, TRUNCATE guard on every pool table; asset references by trigger under RLS | migration |
| Audit | `asset.create`, `dataset.create`, `grant.create`, `grant.revoke` written to `bb.outbox` in the same transaction | `pool/service.go` `audit()` |
| Contract | every endpoint in `packages/contracts/openapi.yaml`; every response in the test validated with kin-openapi | `datapool_integration_test.go` |

## Commands and results
```
$ docker run -d --name bb-pg-ws-d --rm -p 127.0.0.1:55442:5432 -e POSTGRES_USER=bb_owner \
    -e POSTGRES_PASSWORD=local-test-only -e POSTGRES_DB=blackbox postgres:18.7-bookworm
$ BLACKBOX_TEST_PG_OWNER_DSN='postgres://bb_owner:local-test-only@127.0.0.1:55442/blackbox?sslmode=disable' \
    go test -count=1 -tags integration ./...
ok  github.com/EyalWorkNow/blackbox/packages/contracts            0.020s
ok  github.com/EyalWorkNow/blackbox/services/control/cmd/control  1.865s
ok  github.com/EyalWorkNow/blackbox/services/control/internal/apierr
ok  github.com/EyalWorkNow/blackbox/services/control/internal/config
ok  github.com/EyalWorkNow/blackbox/services/control/internal/db    4.986s   (DATA tests unchanged, green)

# real Keycloak (infra/dev/datapool: ./gen-secrets.sh && docker compose up -d && ./kc-setup.sh)
$ BLACKBOX_TEST_KEYCLOAK_ISSUER=http://127.0.0.1:18220/realms/blackbox \
  BLACKBOX_TEST_KEYCLOAK_USERS_FILE=$PWD/infra/dev/datapool/secrets/users.env \
  BLACKBOX_TEST_PG_OWNER_DSN=... go test -count=1 -tags integration ./services/control/cmd/control/ -run DataPool -v
    datapool_integration_test.go:305: IdP: Keycloak http://127.0.0.1:18220/realms/blackbox
--- PASS: TestDataPoolE2E (6.10s)
    --- PASS: .../authentication:_no,_garbage,_foreign-key_and_wrong-claim_tokens_are_AUTH_REQUIRED
    --- PASS: .../tenant_comes_from_membership_only
    --- PASS: .../POOL-01_user_sees_only_authorized_metadata_and_counts
    --- PASS: .../POOL-01_revocation_removes_metadata_and_count
    --- PASS: .../POOL-01_two_tenants:_foreign_catalog_is_invisible_and_unreferenceable
    --- PASS: .../POOL-01_pagination:_tenant/actor-bound_cursors
    --- PASS: .../POOL-01_input_validation
    ... (ROOM-01/02/04 subtests, see their evidence files)
    --- PASS: .../audit:_every_mutation_emitted_a_contract-valid_audit.event_in_its_tenant
    --- PASS: .../schema_pool_catalog:_RLS,_guards,_privileges,_pinned_search_path
    --- PASS: .../schema_pool:_every_table_is_isolated_at_the_database_layer
ok  github.com/EyalWorkNow/blackbox/services/control/cmd/control  6.119s

$ make ci        # gofmt, vet, staticcheck, -race unit tests, govulncheck, smoke
No vulnerabilities found.
smoke OK
```
Fixtures: tenants `acme` and `globex` (random UUIDs per run), users acme-admin (owner), acme-analyst (member), globex-admin (owner), investor-one, investor-two, outsider. Keycloak users are synthetic and created by `kc-setup.sh` with generated passwords (git-ignored). Real-binary run: `infra/dev/datapool/up.sh` (compose PG on 127.0.0.1:18210, Keycloak on :18220, control on :18230) then a Keycloak Authorization Code + PKCE token: `/v1/me` → 1 membership (owner); `POST /v1/datasets` → 201; `POST /v1/rooms` → 201; outsider `GET /v1/datasets` → 403 ACCESS_DENIED; no token → 401 AUTH_REQUIRED.

Unit tests added: `auth` (BearerToken parsing, verifier refuses incomplete config), `pool` (cursor bound to tenant/actor/list, strict JSON decoding), `config` (data pool settings all required, https issuer and verify-full DSN outside dev).

## Mutation checks (each applied alone, test re-run, reverted)
```
== M1 POOL-01 visibility predicate ignores owner/grant (members see all): KILLED
    POOL-01_user_sees_only_authorized_metadata_and_counts: analyst dataset count 4 want 2 (own + granted)
== M2 POOL-01 grant revocation ignored: KILLED
    POOL-01_revocation_removes_metadata_and_count: got 200 {"id":..."name":"cap-table.pdf"...}
== M10 tenant header accepted without membership: KILLED
    tenant_comes_from_membership_only: got 403 ACCESS_DENIED (want 404) — the in-transaction membership
    re-read still denies, so the mutation changes the error, not the isolation
== M12 dataset/folder names shown to members without visible assets: KILLED (added after AI review R2)
```

## Failures during development and fixes
| Failure | Cause | Fix |
|---|---|---|
| All DATA tests failed at migrate: `permission denied to set parameter "bb.scope"` | `SET bb.scope = ''` function clause on a placeholder GUC needs superuser | scope set inside a sub-block, reverted by sub-transaction rollback on error, restored explicitly on return |
| `TestReview2OwnerTruncate`: want 42501, got 0A000 | pool FKs onto `bb.assets` make PostgreSQL refuse TRUNCATE with an FK error before the guard trigger runs | asset references enforced by `pool.require_asset` trigger instead of FKs |
| Redeem returned 500: `function pg_catalog.coalesce(text, unknown) does not exist` | `COALESCE` is a keyword, not a schema-qualified function | unqualified `COALESCE` |
| Python script could not log into Keycloak over http (400) | cookie handling of the stdlib jar | token helper written in Go (same flow as the test) |

## AI review (round 1, independent reviewer agent, read-only, given the code not the conclusions)
No cross-tenant leak, authorization bypass, token-handling flaw or SECURITY DEFINER scope leak found. Findings and dispositions:
| # | Finding | Disposition | Test |
|---|---|---|---|
| R1 | Index tables `pool.subject_tenants` / `pool.invitation_tokens` not backfilled: on a database that already holds memberships/invitations every member would get ACCESS_DENIED (fail-closed outage) | **fixed**: idempotent backfill INSERTs in 0100 | migration runs on DATA-seeded DBs (db tests green) |
| R2 | Dataset and folder names/descriptions visible to every member, only counts filtered | **fixed**: `datasetVisible` / folder predicate; members see a dataset or folder only if it holds an asset they may see | new assertions in `POOL-01 user sees only authorized metadata and counts`; mutation M12 KILLED (`got 200 {"name":"Acquisition target X"...}`) |
| R3 | Guest access cannot be withdrawn via API (room grants, invitations, room close, membership suspend) | **open** (requirement 3 in the workstream file) | - |
| R4 | `guard_room_item` locked only already-published versions; a parallel publish would not conflict | **fixed**: locks the version row unconditionally `FOR SHARE` and tests `published_at` on the locked row (handlers also serialize on the room row) | M11 still KILLED |
| R5 | `subject_tenant_ids` truncates at 64 tenants | **accepted** for the slice, documented limitation | - |
| R6 | `redeem_invitation` trusts its caller's subject/email arguments | **accepted** design note (only the Go service holds bb_app); listed for human SEC review | - |

Post-fix runs: `go test -count=1 -tags integration ./...` all ok (local issuer); Keycloak run `--- PASS: TestDataPoolE2E (1.97s)`; all 12 mutations KILLED; `make ci` smoke OK.

## Residual risk
See `docs/work/workstreams/D-pool-rooms.md` (limitations, open security requirements). POOL-01 specific: classification does not restrict members beyond grants (POLICY not built); no audit of denials; metadata filters only (POOL-03).
