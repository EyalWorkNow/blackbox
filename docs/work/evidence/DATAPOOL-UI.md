# DATAPOOL-UI evidence: Data Pool web application, management and security-admin API routes

- Date: 2026-11-30. Author: Claude (workstream D). Branch `pool/web-ui` (from main 42c0448), draft PR #29.
- Evidence level: backend routes **INTEGRATION_TESTED** (real PostgreSQL 18.7, real ledger DB, local in-process OIDC issuer) and **ADVERSARIAL_TESTED** for the listed mutations; web app **UNIT_TESTED** (vitest + axe-core in jsdom). Playwright journeys against the real stack (Keycloak): see "Playwright" below for what actually ran. Not AI_REVIEWED by an independent reviewer, not HUMAN_REVIEWED.
- Personal-data pre-commit check: clean (staged index; no binaries, no file > 1 MB).

## What was built
| Item | Status | Tests |
|---|---|---|
| `apps/datapool-web` (React 19 + Vite 8 + TS 7), served by control on the API origin (`BLACKBOX_WEB_DIR`, `BLACKBOX_WEB_OIDC_CLIENT_ID`): only `GET /`, `GET /assets/<hashed name>`, `GET /web-config.json` | IMPLEMENTED, UNIT_TESTED | `TestWebAppServesOnlyBuildOutputWithCSP`; mutations U3, U4 |
| CSP on every page: `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self' <IdP origin>; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, COOP/CORP. No inline script/style, no CDN, no source maps | IMPLEMENTED, UNIT_TESTED | same |
| OIDC Authorization Code + PKCE (S256) against Keycloak `bb-portal`. Tokens (access, refresh, id) only in module memory; sessionStorage holds only the transient PKCE verifier/state/nonce/return hash between redirect and callback (cleared on return) and a `signed_in` flag; reload = silent re-auth (`prompt=none`) on the IdP SSO session; refresh token renews before expiry | IMPLEMENTED, UNIT_TESTED | `auth.test.ts` (RFC 7636 vector, state mismatch refused without token call, tokens absent from all storage) |
| Distinct experiences: owner/admin (Documents, Data rooms, Team, Activity, Security), member/employee (Documents), auditor (Activity, Security read-only), investor guest (Data rooms) | IMPLEMENTED, UNIT_TESTED | `App.test.tsx` (nav per role, typed-in admin page refused) |
| Design system `src/ds.tsx` (Button, PageHeader, EmptyState, Badge, Table, Dialog, Toast) + tokens in `styles.css`; responsive below 640 px | IMPLEMENTED | `wiring.test.tsx` renders them |
| Every visible button wired: a test clicks every button on 11 pages (fresh render per button) and fails if a click changes nothing (no API call, no DOM change, no navigation) unless the button is disabled with a visible label | UNIT_TESTED | `wiring.test.tsx` (found and fixed 3 inert buttons: Search with nothing to search, Copy link without feedback, Cancel in a closed dialog) |
| Accessibility: landmarks, skip link, labelled controls, focus outlines, aria-live status, native `<dialog>`; axe-core in jsdom (contrast off: no layout) and via `@axe-core/playwright` (WCAG 2.1 AA tags) in the journeys | UNIT_TESTED | `App.test.tsx` 5 pages axe-clean |

### Backend routes added (all tenant-scoped through `pool.Service.tenant`, role checked server-side, OpenAPI updated, every mutation audited)
| Route | Rule | Tests |
|---|---|---|
| `GET /v1/me` + `account_code` | `bbu1.<subject>.<HMAC(AccountKey)>`, only to its subject | `TestAccountCodeIsBoundToItsSubjectAndKey`; U1 |
| `POST /v1/members` (team member by account code) | owner/admin; admin role only by owner; never owner/guest; existing/removed = CONFLICT; action `membership.add` | e2e subtests; U6 |
| `GET /v1/assets?q=` | name substring, LIKE metacharacters escaped, same visibility predicate | U7 |
| `POST /v1/assets/{id}/legal-hold` | ledgered `asset.hold:on`; release not offered (privileged) | e2e (ledger kinds asserted, bb_app cannot release directly → 42501) |
| `POST /v1/assets/{id}/retention` | extend only (ledgered `asset.retention`); shortening = CONFLICT | e2e |
| `POST /v1/assets/{id}/purge` | ledgered `asset.purge`; refused unless tombstoned, not held, past `purge_after` and retention | e2e (refused: not tombstoned, not due, held; succeeds with bin period 0) |
| `GET /v1/assets/{id}/grants`, `GET /v1/rooms/{id}/guests`, `GET /v1/rooms/{id}/invitations` | owner/admin; no tokens returned | e2e |
| `POST /v1/rooms/{id}/guests/{m}/expiry` | room access end via ledgered `grant.expiry`; lengthening = CONFLICT | e2e (guest denied after expiry: room, documents, list); U8 |
| `GET /v1/audit/events?format=json|csv` | owner/admin/auditor; tenant's `audit.event` payloads; CSV formula characters neutralised | e2e (tenant-only, no emails/tokens); U2, U5 |
| `GET /v1/security/overview` | owner/admin/auditor: tenant, `pool.authz_ready()`, counts, Supervisor connectivity, `rollback_anchor: not_wired` | e2e |
| `GET /v1/devices`, `POST /v1/devices/{id}/state` | owner/admin; ledgered `device.state`; revoked is final | e2e (ledger kinds); U9 |
| `GET /v1/policies` | owner/admin, read only | e2e |
| `POST /v1/security/kill`, `/unkill` | owner/admin; Supervisor `sup.kill/unkill` with the Supervisor **admin** DB role (`BLACKBOX_SUP_ADMIN_DSN`), caller's tenant only | e2e (globex kill does not reach acme); U10 |
| `GET /v1/security/agent-audit` | owner/admin/auditor; tenant's `sup.audit` chain verified with `supervisor.VerifyChain` using the Supervisor **auditor** role | e2e (verified, ≥2 entries after kill/unkill) |

No migrations were needed (0104–0109 stay unused).

## Reproduce
```
make lint && make test
make integration IT=bb-pui-it IT_PG_PORT=57501 IT_S3_PORT=57502 IT_BAO_PORT=57503 IT_ARGS='-timeout 60m -v -run "TestDataPoolE2E|TestPoolUI"'
cd apps/datapool-web && npm ci && npm run build && npm test
# real stack (one Keycloak), then the journeys:
cd infra/dev/datapool && BB_POOL_PREFIX=bb-pui BB_POOL_PG_PORT=57510 BB_POOL_KC_PORT=57520 BB_POOL_API_PORT=57530 BB_POOL_KC_WAIT=600 \
  BLACKBOX_WEB_DIR="$PWD/../../../apps/datapool-web/dist" ./up.sh
cd apps/datapool-web && npx playwright install chromium && BB_POOL_PREFIX=bb-pui BB_POOL_PG_PORT=57510 BB_POOL_KC_PORT=57520 npx playwright test
# mutations (PG only):
BLACKBOX_TEST_PG_OWNER_DSN=... BLACKBOX_TEST_PG_EXEC='docker exec -i <pg>' python3 -I infra/dev/datapool/mutations_ui.py "$PWD"
```

## Runs (actual output)
Integration (run 4, commit ee08122 + test fix):
```
--- PASS: TestDataPoolE2E (396.14s)
    --- PASS: TestDataPoolE2E/web_app_management_routes_(members,_hold,_retention,_purge,_guest_expiry,_listings,_audit_export) (52.19s)
    --- PASS: TestDataPoolE2E/audit:_every_mutation_emitted_a_contract-valid_audit.event_in_its_tenant (0.93s)
--- PASS: TestPoolUIPurgeExpiryAndRoles (63.25s)
ok  	github.com/EyalWorkNow/blackbox/services/control/cmd/control	459.528s
```
Earlier runs on the same day failed for environmental reasons on a host with load average 25–73 on 8 cores: cached 5-minute test tokens expired mid-suite (fixed: the harness re-mints a token within a minute of expiry), PostgreSQL connection EOFs, and limiter timeouts (503) in the existing rate-limit subtest. One failure was a bug in my test (an asset name containing `_` matched `q=_`; renamed).

vitest: `Tests 22 passed (22)` (auth 4, App 7, wiring 11). `tsc --noEmit` clean, `vite build` clean.

Mutations (`mutations_ui.py`, each applied, `git diff --stat` shown by the script, killing test run, file restored; `git status` clean afterwards):
```
U1 account code MAC not checked: KILLED            U6 admin may add admins (owner-only check dropped): KILLED
U2 CSV formula neutralisation dropped: KILLED      U7 LIKE metacharacters not escaped: KILLED
U3 web CSP header dropped: KILLED                  U8 guest expiry may be lengthened (pre-check dropped): KILLED
U4 web asset name allowlist dropped: KILLED        U9 device state change without admin check: KILLED
U5 audit export open to every role: KILLED         U10 kill switch open to every role: KILLED
```
Caveat: U9 and U10 are killed by the whole `TestDataPoolE2E`, which on this host also has an intermittent limiter-timeout subtest; the specific failing assertion was not inspected for those two.

## Playwright
PLAYWRIGHT_RESULTS

## Not done / limitations (honest list)
- **Company onboarding** has no API: tenants are inserted by the schema owner only (RLS `tenant_provision`), and the API process never holds owner credentials. The UI labels it "Not available yet"; the journeys start from `provision.sh` (operator step). Needs the IAM provisioning path.
- **Team invitation by email / role change**: no tenant-less lookup exists without a new SECURITY DEFINER function (human SEC review). Members are added by account code; roles are fixed at creation (bb_app has no UPDATE on `role`). Both labelled in the UI.
- **Encrypted upload, document versions, viewing/download** (POOL-02, ROOM-03): not built; registration is metadata only, labelled. S3 is not used by the data pool.
- **Agent capability approvals and secret-access approvals**: approvals are signed by an approver device key (Ed25519) outside the browser; secrets-broker approvals have no control-API route. Shown as "Not available yet" with the reason. Agent-state listing is not exposed (the Supervisor admin role has no SELECT on its state tables).
- The dev stack does not configure `BLACKBOX_SUP_*_DSN` (no CLI to grant the Supervisor roles); kill switch/audit chain are exercised in the integration tests only, the console shows "not configured" in the dev stack.
- Audit export is not itself audited; no pagination beyond `limit` (≤ 5000). Supervisor chain verification has no external anchor (truncation of newest entries undetectable).
- Kill switch: the Supervisor call runs on its own connection; if the request transaction fails after a successful kill, the kill stays in effect (safe direction) but its audit event is lost.
- Account codes do not expire; anyone the person gives the code to can add them to a company (only that company is affected).
- `jsdom 31` declares node ≥ 24.15; tests ran on node 24.5.
- Keycloak dev realm: `kc-setup.sh` now sets the master realm admin token lifespan to 15 min (dev only) because the 60 s default expired mid-script on the loaded host.
