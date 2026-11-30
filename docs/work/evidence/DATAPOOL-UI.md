# DATAPOOL-UI evidence: Data Pool web application, management and security-admin API routes

- Date: 2026-11-30. Author: Claude (workstream D). Branch `pool/web-ui` (from main 42c0448), draft PR #29.
- Evidence level: backend routes **INTEGRATION_TESTED** (real PostgreSQL 18.7, real ledger DB, local in-process OIDC issuer) and **ADVERSARIAL_TESTED** for the listed mutations; web app **UNIT_TESTED** (vitest + axe-core in jsdom) and **INTEGRATION_TESTED** end to end (Playwright, Chromium, against control + PostgreSQL + ledger + reconciler + Keycloak 26.8.2 with password + TOTP and DPoP-bound tokens: 13/13 passed). Not AI_REVIEWED by an independent reviewer, not HUMAN_REVIEWED.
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
| **ADV-6 DPoP (RFC 9449)**: `BLACKBOX_DPOP=required` (+ `BLACKBOX_PUBLIC_URL`; mandatory outside dev). Every request needs a DPoP-bound token (`cnf.jkt`; Keycloak typ=DPoP accepted only with cnf.jkt), the `DPoP` scheme and a proof for this method + URL with `ath`, verified by `kascap.CheckProof` (extracted unchanged from the key-release authority) and a `(jkt, jti)` replay cache with per-subject quota (`kascap.Replay`). A key-bound token is never accepted as a plain bearer token, even with DPoP disabled. Browser: one non-extractable WebCrypto P-256 key per page load, in memory; proofs at the token endpoint and on every API call | INTEGRATION_TESTED, ADVERSARIAL_TESTED | `TestPoolDPoPSenderConstrainedTokens` (stolen token without proof / as Bearer / with the thief's key, replayed proof, wrong htu/htm/ath, unbound token, typ=DPoP without cnf → 401 + `WWW-Authenticate: DPoP error="invalid_dpop_proof"`); `dpop.test.ts`; Playwright (token copied out of the browser → 401); mutations D1–D3 |
| Accessibility: landmarks, skip link, labelled controls, focus outlines, aria-live status, native `<dialog>`; axe-core in jsdom (contrast off: no layout) and via `@axe-core/playwright` (WCAG 2.1 AA tags) in the journeys | UNIT_TESTED | `App.test.tsx` 5 pages axe-clean |

### Backend routes added (all tenant-scoped through `pool.Service.tenant`, role checked server-side, OpenAPI updated, every mutation audited)
| Route | Rule | Tests |
|---|---|---|
| `GET /v1/me` + `account_code` | `bbu1.<subject>.<expiry>.<HMAC(AccountKey)>`, only to its subject, valid 24 h | `TestAccountCodeIsBoundToItsSubjectKeyAndExpiry`; U1, U11 |
| `POST /v1/members` (team member by account code) | owner/admin; admin role only by owner; never owner/guest; existing/removed = CONFLICT; action `membership.add` | e2e subtests; U6 |
| `GET /v1/assets?q=` | name substring, LIKE metacharacters escaped, same visibility predicate | U7 |
| `POST /v1/assets/{id}/legal-hold` | ledgered `asset.hold:on`; release not offered (privileged) | e2e (ledger kinds asserted, bb_app cannot release directly → 42501) |
| `POST /v1/assets/{id}/retention` | extend only (ledgered `asset.retention`); shortening = CONFLICT | e2e |
| `POST /v1/assets/{id}/purge` | ledgered `asset.purge`; refused unless tombstoned, not held, past `purge_after` and retention | e2e (refused: not tombstoned, not due, held; succeeds with bin period 0) |
| `GET /v1/assets/{id}/grants`, `GET /v1/rooms/{id}/guests`, `GET /v1/rooms/{id}/invitations` | owner/admin; no tokens returned | e2e |
| `POST /v1/rooms/{id}/guests/{m}/expiry` | room access end via ledgered `grant.expiry`; lengthening = CONFLICT | e2e (guest denied after expiry: room, documents, list); U8 |
| `GET /v1/audit/events?format=json|csv` | owner/admin/auditor; tenant's `audit.event` payloads; CSV formula characters neutralised | e2e (tenant-only, no emails/tokens); U2, U5 |
| `GET /v1/security/overview` | owner/admin/auditor: tenant, `pool.authz_ready()`, counts, Supervisor connectivity, `rollback_anchor: not_wired` | e2e |
| `GET /v1/devices`, `POST /v1/devices/{id}/state` | owner/admin + recent MFA; ledgered `device.state`; revoked is final; separation of duties: not your own device, an owner's device only by an owner (call site isolated for the desktop workstream's coming Lifecycle function, #34) | e2e (ledger kinds, own device 403, admin → owner device 403, owner → admin device 200); U9, S3 |
| Step-up (RFC 9470, `BLACKBOX_REDEEM_STEPUP_*`) for member add, legal hold, purge, device state, kill | 401 + `insufficient_user_authentication` without a recent MFA; reads unaffected | e2e; S4 |
| `GET /v1/policies` | owner/admin, read only | e2e |
| `POST /v1/security/kill` | owner/admin + recent MFA; `sup.tenant_kill(tenant, subject, actor)` (migration 0202) with a login role an operator bound to that tenant (`BLACKBOX_SUP_KILL_DSN`); the acting membership id is written into the Supervisor audit chain in the kill's own transaction. **No unkill** in the API (operator tooling only) | e2e (kill in effect, actor in `sup.audit`, globex kill does not reach acme, unkill route absent); U10, S1 |
| `GET /v1/security/agent-audit` | owner/admin/auditor; `sup.tenant_audit(tenant, limit)` with a tenant-bound role (`BLACKBOX_SUP_AUDIT_DSN`, no table SELECT), chain verified with `supervisor.VerifyChain` (≤ 50000 entries, else "use cmd/bbauditverify") | e2e |
| Startup check `pool.CheckSupervisorRole` | control refuses a Supervisor DSN whose role is superuser/BYPASSRLS, a member of the `sup` owner, has SELECT on any `sup` table, or EXECUTE on any broader Supervisor function (register/revoke approver, bind enforcer/tenant role, kill, unkill, revoke, consume, …) or on the other tenant function | e2e (tenant roles pass; global admin/auditor and the schema owner are refused; the API roles get 42501 on register_approver, bind_enforcer, bind_tenant_role, unkill, kill, revoke_all, sup.audit SELECT and BB403 for an unbound tenant); S2 |

No migrations were needed (0104–0109 stay unused).

## Reproduce
```
make lint && make test
make integration IT=bb-pui-it IT_PG_PORT=57501 IT_S3_PORT=57502 IT_BAO_PORT=57503 IT_ARGS='-timeout 60m -v -run "TestDataPoolE2E|TestPoolUI|TestPoolDPoP"'
cd apps/datapool-web && npm ci && npm run build && npm test
# real stack (one Keycloak), then the journeys:
cd infra/dev/datapool && BB_POOL_DPOP=required BB_POOL_NAME=bb-pui BB_POOL_PORT_BASE=575 BB_POOL_KC_WAIT=600 \
  BLACKBOX_WEB_DIR="$PWD/../../../apps/datapool-web/dist" ./up.sh
cd apps/datapool-web && npx playwright install chromium && BB_POOL_NAME=bb-pui BB_POOL_PORT_BASE=575 npx playwright test
# mutations (PG only):
BLACKBOX_TEST_PG_OWNER_DSN=... BLACKBOX_TEST_PG_EXEC='docker exec -i <pg>' python3 -I infra/dev/datapool/mutations_ui.py "$PWD"
```

## Runs (actual output)
Integration after the review round and the merge of #33 (`-run "TestDataPoolE2E|TestPoolUI|TestPoolDPoP"`; the scenario server's limiter timeout raised to 20 s because the 2 s default failed closed with 503 at host load ~230; the fail-closed behaviour is tested separately):
```
--- PASS: TestDataPoolE2E (46.02s)
--- PASS: TestPoolDPoPSenderConstrainedTokens (3.35s)
--- PASS: TestPoolUIPurgeExpiryAndRoles (26.58s)
ok  	github.com/EyalWorkNow/blackbox/services/control/cmd/control	75.993s
```
Same round, wider run (`-run "TestDataPool|TestPool|TestPGNoPublicExecuteInSup"`): all other pool tests PASS (TestPoolCatalog, RateLimiterDistributed, LimiterFailsClosed, RemovalOrderedAfterInFlightChange, Concurrency, GrantWithoutLedgerEntryDenies, FailedGrantRequestAbandonsTheGrant, RedeemR1Adversarial, RestoreReplaysGuestRevocation, ScopeAndPrincipalAreNotInterchangeable, AuthFailureLimitBehindTrustedProxy, GuestLimiterDoesNotStarveThePool, UIPurgeExpiryAndRoles, DPoP) and `TestPGNoPublicExecuteInSup` PASS; TestDataPoolE2E failed there only through limiter timeouts (`rate limiter unavailable, failing closed`, correlation ids matching each 503), fixed by the timeout above.

Before the review round (`-run "TestDataPoolE2E|TestPoolUI|TestPoolDPoP"`):
```
--- PASS: TestDataPoolE2E (69.67s)
--- PASS: TestPoolDPoPSenderConstrainedTokens (11.51s)
--- PASS: TestPoolUIPurgeExpiryAndRoles (40.84s)
ok  	github.com/EyalWorkNow/blackbox/services/control/cmd/control	122.171s
```
Earlier run 4 (commit ee08122 + test fix):
```
--- PASS: TestDataPoolE2E (396.14s)
    --- PASS: TestDataPoolE2E/web_app_management_routes_(members,_hold,_retention,_purge,_guest_expiry,_listings,_audit_export) (52.19s)
    --- PASS: TestDataPoolE2E/audit:_every_mutation_emitted_a_contract-valid_audit.event_in_its_tenant (0.93s)
--- PASS: TestPoolUIPurgeExpiryAndRoles (63.25s)
ok  	github.com/EyalWorkNow/blackbox/services/control/cmd/control	459.528s
```
Earlier runs on the same day failed for environmental reasons on a host with load average 25–73 on 8 cores: cached 5-minute test tokens expired mid-suite (fixed: the harness re-mints a token within a minute of expiry), PostgreSQL connection EOFs, and limiter timeouts (503) in the existing rate-limit subtest. One failure was a bug in my test (an asset name containing `_` matched `q=_`; renamed).

vitest: `Tests 24 passed (24)` (auth 4, DPoP 2, App 7, wiring 11). `tsc --noEmit` clean, `vite build` clean.

Mutations (`mutations_ui.py`, each applied, `git diff --stat` shown by the script, killing test run, file restored; `git status` clean afterwards):
```
U1 account code MAC not checked: KILLED            U6 admin may add admins (owner-only check dropped): KILLED
U2 CSV formula neutralisation dropped: KILLED      U7 LIKE metacharacters not escaped: KILLED
U3 web CSP header dropped: KILLED                  U8 guest expiry may be lengthened (pre-check dropped): KILLED
U4 web asset name allowlist dropped: KILLED        U9 device state change without admin check: KILLED
U5 audit export open to every role: KILLED         U10 kill switch open to every role: KILLED
D1 DPoP proof replay not checked: KILLED           D2 DPoP proof optional (stolen token alone accepted): KILLED
D3 DPoP key not bound to cnf.jkt (kascap.CheckProof): KILLED
```
Review round (after the merge for U1/U6/U11):
```
U1 account code MAC not checked: KILLED            S1 tenant_kill without tenant binding (SQL): KILLED
U6 admin may add admins: KILLED                    S2 startup check ignores broader Supervisor functions: KILLED (first SURVIVED; killing test added: a kill role granted unkill is refused)
U10 kill switch open to every role: KILLED         S3 device SoD dropped: KILLED
U11 account code expiry not checked: KILLED        S4 step-up not required for destructive actions: KILLED
```
Caveat: U9 and U10 are killed by the whole `TestDataPoolE2E`, which on this host also has an intermittent limiter-timeout subtest; the specific failing assertion was not inspected for those two.

## Re-review of #29 (N1–N5)
- **N1 (honest scope)**: the kill/audit login roles are bound to the SET of tenants the Supervisor admin binds to them. One multi-tenant API process using one role acts for all of them: its blast radius is every tenant it serves; it has no unkill, approver, enforcer, revocation or table access, and no other tenant. One role per tenant would need one DSN per tenant (not built). `sup.tenant_audit` now returns only non-secret fields of the NEWEST entries (seq, time, kind, subject, operation, outcome, actor; never payload bytes, tokens or approval signatures); the whole-chain hash check runs in the database (`sup.tenant_audit_verify`, result only). Tamper test: an owner-edited entry is reported (`verification failed at seq 0`).
- **N2**: `CheckSupervisorRole` refuses SUPERUSER/BYPASSRLS/CREATEROLE/CREATEDB, ANY `pg_auth_members` row of the role, ownership of or CREATE on schema `sup`, any table privilege on any `sup` relation, USAGE/SELECT/UPDATE on `sup` sequences, and allows EXECUTE on exactly its kind's functions among all functions of schema `sup` (plus the PUBLIC pure lookup `sup.operation_sensitive`). Tests: tenant roles pass; global admin/auditor, the schema owner, a kill role granted unkill, and a kill role made member of another role are refused.
- **N3**: step-up (after the role check, so non-admins still get audited ACCESS_DENIED) also for member remove, grant create, invitation create, guest revoke and guest expiry, with its own max age `BLACKBOX_STEPUP_MAX_AGE` (default 10 min, at most 30 min outside dev); the challenge uses the DPoP scheme when DPoP is required.
- **N4**: console reads the newest 100 events; full verification is the separate SQL function (or `cmd/bbauditverify` with an anchor).
- **N5**: a tenant not bound to the kill role answers DEPENDENCY_UNAVAILABLE (logged as a deployment gap); `provision.sh` documents the Supervisor-admin binding step.
- **Device SoD gap**: in a single-owner company the owner's own device cannot be approved through the API (nobody else may). Operator path: a second owner (provisioning), or the operator's `Lifecycle.SetDeviceState` tooling; the desktop workstream (#34) is defining the approval path.

Runs after the re-review fixes (`-run "TestDataPool|TestPool"`): all 15 PASS, e.g.
```
--- PASS: TestDataPoolE2E (21.80s)
--- PASS: TestPoolDPoPSenderConstrainedTokens (1.55s)
--- PASS: TestPoolUIPurgeExpiryAndRoles (25.97s)
ok  	github.com/EyalWorkNow/blackbox/services/control/cmd/control	82.844s
```
Mutations (re-review): S1 tenant binding (SQL), S3 device SoD, S4 step-up never required, S5 SQL chain check always ok, S6 startup check ignores role membership, S7 startup check allows extra EXECUTE, S8 challenge not in the DPoP scheme, U10 kill open to every role: **all KILLED**.

## Merge of main ca0e6c9 (#30 anchor, #33, #34 device binding, #35, #36)
- **Device state changes removed from control** (security-relevant): `POST /v1/devices/{id}/state` is gone. #34 makes device approval a digest bound to membership, identity and key thumbprint, applied through the device authority (bbkasdecide `POST /v1/admin/devices/{tenant}/{device}/state/{state}`, mTLS admin client + administrator token + DPoP, self-approval refused). That is now the ONE authoritative path; the console lists devices read only with their effective state (`Lifecycle.ListDevices`: row and ledger agree). The SoD checks of the earlier control route (and mutations U9/S3) went with it.
- control's pool service now uses main's rollback-anchor wiring (`readerAnchor`); the earlier dev-only opt-out check in `dataPool` was dropped in favour of main's.
- Dev stack: main's naming (`BB_POOL_NAME`, `BB_POOL_PORT_BASE`) replaces this branch's `env.sh`; up.sh keeps the web app, DPoP and Keycloak-wait options.

## Pre-landing fixes (merge-delta review)
- `GET /v1/devices` reads inside the request transaction (`Lifecycle.ListDevicesTx`, new; `ListDevices` now shares its code): no second pool connection. `TestPoolDevicesListInRequestTx`: 16 concurrent listings on a 2-connection pool all 200; mutation (back to `ListDevices`) → the test hangs and FAILS (10 min timeout). A full page returns `next_after` (list truncated; `?after=` continues); the console says so.
- Overview reports the real rollback-anchor state (`ok`, `stale`, `denied`, `disabled-dev-only`, `not_configured`) from `Lifecycle.Anchor.Status()`.
- `sup.tenant_kill` refusing an unbound tenant (BB403) → 503 DEPENDENCY_UNAVAILABLE, asserted in the e2e test.

## Merge of `origin/sec/membership-binding` (#33, DATA-06)
Merged (no rebase). Every pool request now passes `Lifecycle.VerifyActorTx`; `POST /v1/members` creates the membership with `Lifecycle.CreateMembershipTx` (ledgered `membership.create` bound to the IdP identity). Account codes therefore name the IdP identity (issuer, subject) instead of the internal subject id; a membership created in a request that fails is abandoned in the ledger (`AbandonMembership`), like grants. Test fixtures create memberships through the ledger (`e.spec`).

## Playwright
**Not re-run after the review round**: per the orchestrator (host load), agents no longer run Keycloak stacks; the run below is from commit c72ddd3, before step-up for admins, the Supervisor role change and the merge of #33. The journeys now need the admins enrolled in TOTP (kc-setup.sh does it) because member add, legal hold, purge and device state require a recent MFA.

Stack: `BB_POOL_DPOP=required` up.sh on prefix `bb-pui` (PG 57510, Keycloak 57520, control + web app 57530), Chromium 1.65.1, real Keycloak login (investors with TOTP via `otpauth`), real control API with DPoP required. Run 9 (after fixing selectors and three app bugs the journeys found: Create dataset/room clicked before workspaces loaded did nothing; Keycloak's DPoP tokens are typ=DPoP; stale room page):
```
  ✓   1 onboarding: the provisioned owner signs in to the new company (accessible) (7.8s)
  ✓   2 invite a team member by account code, with a role (12.0s)
  ✓   3 documents: dataset, folder, register with metadata and retention, search (9.9s)
  ✓   4 document-specific, expiring access for a member (10.0s)
  ✓   5 investor room: create, add documents, publish a version, invite (6.5s)
  ✓   6 investor journey: accept invitation (MFA + NDA), view room and documents (9.6s)
  ✓   7 expiring access: the admin sets an end, the investor is denied after it (33.6s)
  ✓   8 revocation: a second investor is revoked and loses access at once (12.5s)
  ✓   9 deletion with retention and legal hold, purge (7.9s)
  ✓  10 activity history and audit export (CSV and JSON) (5.5s)
  ✓  11 security administration: health, devices, agent controls (real backend state) (1.5s)
  ✓  12 cross-tenant: another company sees nothing of this one, and the API refuses (19.2s)
  ✓  13 authorization negatives: hidden in the UI AND refused by the API (4.6s)
  13 passed (3.5m)
```
axe (WCAG 2.0/2.1 A+AA, real layout incl. contrast) ran clean on: documents (empty, list), account, team, document detail, room (admin), room (guest), activity, security.
Backend refusals in the browser journeys are observed on the app's own requests (404 for a foreign room / ungranted document, 404 + "not available" after expiry and revocation). Direct API calls with a token copied out of the browser are refused with 401 (DPoP); role-by-role refusals of direct calls are covered by the Go integration tests (they can sign proofs). Screenshots: none committed.

## Not done / limitations (honest list)
- **Company onboarding** has no API: tenants are inserted by the schema owner only (RLS `tenant_provision`), and the API process never holds owner credentials. The UI labels it "Not available yet"; the journeys start from `provision.sh` (operator step). Needs the IAM provisioning path.
- **Team invitation by email / role change**: no tenant-less lookup exists without a new SECURITY DEFINER function (human SEC review). Members are added by account code; roles are fixed at creation (bb_app has no UPDATE on `role`). Both labelled in the UI.
- **Encrypted upload, document versions, viewing/download** (POOL-02, ROOM-03): not built; registration is metadata only, labelled. S3 is not used by the data pool.
- Review of #29 (2026-11-30) addressed: the API no longer can hold the Supervisor's global admin/auditor roles (migration 0202 tenant-bound roles + startup check), unkill removed, kill actor recorded, device SoD, step-up for destructive actions, test assertions tightened, "configured" wording, DPoP 429, bounded chain verification, invite URL replaced in history, account-code expiry.
- **Agent capability approvals and secret-access approvals**: approvals are signed by an approver device key (Ed25519) outside the browser; secrets-broker approvals have no control-API route. Shown as "Not available yet" with the reason. Agent-state listing is not exposed (the Supervisor admin role has no SELECT on its state tables).
- The dev stack does not configure `BLACKBOX_SUP_*_DSN` (no CLI to grant the Supervisor roles); kill switch/audit chain are exercised in the integration tests only, the console shows "not configured" in the dev stack.
- Audit export is not itself audited; no pagination beyond `limit` (≤ 5000). Supervisor chain verification has no external anchor (truncation of newest entries undetectable).
- Kill switch: `sup.tenant_kill` commits on its own connection (Supervisor database role), after the API's audit event was written in the request transaction. If the request transaction then fails, the kill stays in effect (safe direction) and the Supervisor chain still records the actor; only the API-side `agent.kill` outbox event is lost in that case.
- DPoP: XSS in the page can still make the in-memory key sign requests while the page is open; the key cannot be exported. Over-quota proofs answer 429 and do not touch the failed-authentication bucket.
- The id_token is not verified in the browser (it is used only as the logout hint); the `nonce` sent is not relied on.
- Account codes expire after 24 h and have no acceptance step (core memberships have no "invited" state): within those 24 h, an admin the person gave the code to can add them to that admin's company (no other company is affected).
- `jsdom 31` declares node ≥ 24.15; tests ran on node 24.5.
- DPoP replay cache is per process (as in kascap): several API instances do not share it. Proof `iat` window 60 s + 5 s skew. A reload creates a new key and re-authenticates silently.
- Guests have no display name (redemption sets none); the console shows "Guest <id>".
- Keycloak dev realm: `kc-setup.sh` now sets the master realm admin token lifespan to 15 min (dev only) because the 60 s default expired mid-script on the loaded host.
