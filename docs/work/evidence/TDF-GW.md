# TDF-GW evidence: gateway compromise resistance (F-B-1)

- Date: 2026-11-29 · Author: Claude (workstream B, track TDF-GW) · Branch `tdf/gateway-compromise` (from `ent/vertical-slice-r3`, merged with `main`)
- Evidence level: **ADVERSARIAL_TESTED** (dev stack: OpenTDF platform v0.31.0 / SDK v0.36.0, Keycloak 26.4.0, PostgreSQL 15, all TLS). Not AI_REVIEWED, not HUMAN_REVIEWED, not SEC-approved. ADR-0011 is **proposed**.
- Design: `docs/adr/0011-key-release-independent-authorization.md`. SHA-1 research: `docs/security/opentdf-sha1.md`.
- Personal-data pre-commit check: clean.

## What is claimed (exact)
With the gateway compromised (its mTLS client identity, all traffic through it, direct reach to KAS) but no
user's DPoP private key, no control-plane capability key, no KAS key and no IdP key, the attacker obtains no
DEK share: every attempt in step G is refused, and capabilities it relays are unusable without the user's key.
Residuals (ADR-0011 R1-R6, rev 2): availability; re-checks of capabilities it relayed (the gateway-asserted
`/v1/kas/decision` is removed, G7/T5); metadata; forwarding/withholding genuine in-flight requests (no replay,
useless to it); skipping the re-check (a pre-revocation capability stays usable by **its user** ≤ 60 s);
asset-less policies on the direct-KAS path (R6). Not claimed: anything against a compromised control plane, KAS, IdP or client device.

## Commands
```
go test -count=1 ./services/control/internal/kascap/ ./services/control/cmd/bbkasdecide/
make lint && make test && make ent-build
BB_ENT_NAME=bb-b BB_ENT_PORT_BASE=562 BB_ENT_WAIT_ITER=400 make ent-demo        # isolated stack, ports 562xx
MUTANTS=M6,M7,M8,M9,M10,M1,M2 BB_ENT_NAME=bb-b BB_ENT_PORT_BASE=562 BB_ENT_WAIT_ITER=400 make ent-mutation
```
Defaults (`make ent-demo` with no variables) are unchanged: project `bb-ent`, ports 181xx, wait 120 x 2 s.
`BB_ENT_WAIT_ITER` was needed only because the shared host was heavily loaded (Keycloak start > 240 s).

## Observed output (verbatim excerpts, 2026-11-29)
```
ok  github.com/EyalWorkNow/blackbox/services/control/internal/kascap
=== STEP G: COMPROMISED GATEWAY (holds the gateway mTLS identity, sees all user traffic, reaches KAS directly; no user private key)
PASS [G0] alice's genuine fresh proof presented with a NON-gateway client cert (bb-ent-admin) -> HTTP Forbidden capability=none body={"reason":"ACCESS_DENIED"}
PASS [G0] same proof without any client certificate -> Post "https://localhost:56202/v1/kas/capability": remote error: tls: certificate required
PASS [G1] control: alice's genuine in-flight request relayed by the attacker -> HTTP OK capability=issued
PASS [G1] capability iss=https://control:56204 sub=alice bb_tenant=a1a1a1a1-... bb_asset=3893577b-... cnf.jkt=alice's key exp-iat=60s
PASS [G1] attacker uses that capability at KAS with its own DPoP key + its own SRT/ephemeral key -> HTTP 401 permit=false dek_share_bytes=0
PASS [G1] control: the SAME capability used by alice (her key) -> HTTP 200 permit=true dek_share_bytes=32
PASS [G2] attacker REPLAYS alice's captured rewrap request straight to KAS (same capability, proof, SRT, Host) -> HTTP 401 permit=false dek_share_bytes=0
PASS [G2] attacker REPLAYS alice's captured capability request (same token + DPoP proof) -> HTTP Unauthorized body={"reason":"AUTH_REQUIRED"}
PASS [G3] bob's genuine request for asset A (bob has no grant) relayed -> HTTP Forbidden body={"reason":"ACCESS_DENIED"}
PASS [G3] alice's genuine request for tenant-B asset B (no membership, no grant) relayed -> HTTP Forbidden body={"reason":"ACCESS_DENIED"}
PASS [G4] alice's fresh proof for asset A re-targeted to (tenant B, asset B) -> HTTP Unauthorized body={"reason":"AUTH_REQUIRED"}
PASS [G5] attacker-signed token claiming sub=alice (iss=Keycloak, cnf=attacker key) -> HTTP Unauthorized; release attempt -> HTTP 401 permit=false dek_share_bytes=0
PASS [G5] alice's genuine token + a DPoP proof made with the attacker's key -> HTTP Unauthorized
PASS [G5] attacker mints its OWN 'capability' (iss=control issuer, own key) straight to KAS -> HTTP 401 permit=false dek_share_bytes=0
PASS [G6] alice-signed proof with iat 120 s in the past (captured old proof) -> HTTP Unauthorized
PASS [G6] expired IdP token (bb-dev-short, past exp) with a fresh proof by its own key -> HTTP Unauthorized
PASS [G7] RESIDUAL (expected, documented): the attacker can still ask the re-check endpoint whether alice may view asset A -> {"allow":true} (an authorization oracle, not a key)
PASS [I6] carol's valid capability for (tenant B, asset B) used on alice's (A, A) container -> gateway refuses -> HTTP 403 permit=false
PASS [U] capability obtained BEFORE, used while unreconciled -> gateway execution-time re-check fails closed -> HTTP 503 permit=false
PASS [9] capability obtained BEFORE revocation, used after -> gateway execution-time re-check denies -> HTTP 403 permit=false
PASS [G8] alice's genuine FRESH request relayed after her grant was revoked -> HTTP Forbidden body={"reason":"ACCESS_DENIED"}
PASS [10a] valid Keycloak token + valid DPoP proof + valid SRT straight to KAS -> HTTP 401 permit=false dek_share_bytes=0
PASS [10b] forged token claiming iss=control capability issuer (attacker-signed) straight to KAS -> HTTP 401 permit=false dek_share_bytes=0
PASS [10d] DOCUMENTED PROPERTY CHANGE (ADR-0011): carol's own valid capability, her own key, straight to KAS -> HTTP 200 permit=true dek_share_bytes=32
ALL STEPS PASSED (0, T, P, 1-10, E1-E6, I1-I6, G0-G8, U). Evidence level claimed: INTEGRATION_TESTED (dev stack, not production).
--- PASS: TestEnterpriseDemo (71.05s)
ent-demo: exit 0
```
88 `PASS [` lines in that run (64 before this change).

Caveat on G2 (rewrap replay): KAS answers a generic `unauthenticated`; the run does not show *which* KAS check
fired (DPoP `jti` replay cache is expected, `service@v0.31.0/internal/auth/authn.go:1465-1478`). Even if it were
accepted, the response is wrapped to alice's ephemeral key.

## Mutation checks (each reverted by mutation.sh; full demo from a clean state per mutant)
| # | Mutation (file) | Guarding step | Result |
|---|---|---|---|
| **M6** | control skips the IdP signature check on the end-user token (`kascap.go`: `jwt.WithVerify(false)`) | G5 | **KILLED**: `FAIL [G5] attacker-signed token claiming sub=alice ... -> HTTP OK capability=issued; release attempt -> HTTP 200 permit=true dek_share_bytes=32` (the compromised gateway released a key) |
| M7 | control has no DPoP `jti` replay check (`kascap.go`) | G2 | KILLED: `FAIL [G2] attacker REPLAYS alice's captured capability request ... -> HTTP OK capability=issued` |
| M8 | control does not compare `htu` (asset binding) (`kascap.go`) | G4 | KILLED (after fixing an INVALID first mutant that did not compile): `FAIL [G4] ... re-targeted to (tenant B, asset B) -> HTTP Forbidden ... ACCESS_DENIED`. Note: the mutant is caught because G4 asserts the *layer* (401 from the proof check); the request was still denied by the grant check (403), since alice has no grant on B. No key was released. Unit test `proof for another asset` covers the case where the user *is* granted the other asset. |
| M9 | control accepts expired DPoP proofs (`kascap.go`) | G6 | KILLED: `FAIL [G6] alice-signed proof with iat 120 s in the past ... -> HTTP OK capability=issued` |
| M10 | capability endpoint accepts any dev-CA client cert (`bbkasdecide/main.go`) | G0 | KILLED: `FAIL [G0] ... NON-gateway client cert (bb-ent-admin) -> HTTP OK capability=issued` |
| M1 | gateway re-check fails OPEN when unreconciled (`decision.go`), retargeted | U | KILLED: `FAIL [U] capability obtained BEFORE, used while unreconciled ... -> HTTP 200 permit=true dek_share_bytes=32` |
| M2 | gateway re-check ignores a deny (`gateway.go`), retargeted | 9 | KILLED: `FAIL [9] capability obtained BEFORE revocation, used after ... -> HTTP 200 permit=true dek_share_bytes=32` |
| M11 | gateway skips "policy tenant/asset == capability" (`gateway.go`) | I6 | **SURVIVED** (demo rc=0). The check is masked by two other layers: the execution-time re-check (carol has no grant on A) and KAS ABAC. Removed from `mutation.sh`; the check is defence in depth, not a claimed guarantee. |

M3-M5 (ADR-0006 rev 2 mutants) were not re-run in this track; their guarded code is unchanged.
Sources restored after every mutant (`git status` clean except the new evidence file).
`make ent-mutation` (no MUTANTS) now runs M1-M10.

## Rev 2 (independent review of PR #24, 2026-11-30)
| Review item | Fix | Killing test |
|---|---|---|
| 1 MED decision endpoint trusts gateway identity, `resolve_subject` inserts | `/v1/kas/decision` removed; `/v1/kas/recheck` takes identity from a control-signed capability; read-only `bb.lookup_subject` (migration 0008) everywhere | `TestHandler` (foreign-signed capability 401, IdP token 401, old endpoint 404; U13), demo T5/G7, `TestTenantIsolation/lookup_subject_is_read-only` |
| 2 MED kascap checks without killing tests | tests for typ, htm, empty jti, private JWK header, issuer, missing iat, MintAdmin client/role, azp, classification | unit mutants U1-U14 below |
| 3 LOW-MED replay cache O(n), jti-only key | `(jkt, jti)` key, 10 s expiry buckets, 100 000 cap (fail closed), 60 proofs/key/10 s; same in gateway `dpop` | `TestReplayCache` (both modules), U10-U12, G-U4/G-U5 |
| 4 LOW constant `bb_clearance` | clearance = asset classification from `bb.assets`; subject mappings for every level | `TestMintBindsUserKeyAndAsset`, `TestVerifyCapability`, demo G1 claim check |
| 5 LOW `opentdf-standard` in capability, `/policy.*` uninspected | capability has no roles (rewrap allowed for `role:unknown`, casbin v1 csv:34); gateway forwards `/policy.*` only with a control admin token | `TestMintBindsUserKeyAndAsset`, `TestPolicyAPIAdminOnly` (G-U1), demo G1 policy-API 403 |
| 6 LOW `preferred_username` in capability | removed | `TestMintBindsUserKeyAndAsset`, demo G1 |
| 7 LOW no azp allow-list | `BBKD_IDP_CLIENTS`; admin token requires azp `bb-ent-admin` | `client not in azp allow-list` (U8), `TestAdmin` |
| 8 LOW asset-less TDFs on direct-KAS path | documented residual R6 / F-B-9 (not configurable upstream) | — |
| 9 key regenerated per start | documented in ADR consequences | — |

Unit mutants (`go test ./services/control/internal/kascap/ ./services/control/cmd/bbkasdecide/`; script applies one change, runs, restores):
```
U1 typ check: KILLED  kascap_test.go:172: typ not dpop+jwt: err=<nil>, want "typ must be dpop+jwt"
U2 htm check: KILLED  kascap_test.go:172: htm GET: err=<nil>, want "htm mismatch"
U3 empty jti: KILLED  kascap_test.go:172: empty jti: err=<nil>, want "jti missing"
U4 public JWK only: KILLED  kascap_test.go:172: private key in jwk header: err=<nil>, want "asymmetric public key"
U5 IdP issuer: KILLED  kascap_test.go:172: token from another issuer (same key): err=<nil>, want "token rejected"
U6 iat.IsZero: SURVIVED   (equivalent mutant: a zero iat always fails now-iat > ProofMaxAge; kept as explicit check)
U7 MintAdmin client: KILLED  kascap_test.go:193: MintAdmin accepted a non-admin client holding the admin role
U8 azp allow-list: KILLED  kascap_test.go:172: client not in azp allow-list: err=<nil>, want "not allowed"
U9 known classification: KILLED  kascap_test.go:257: unknown classification minted
U10 replay keyed by jkt: KILLED  kascap_test.go:214: same jti under another key must be independent
U11 replay size bound: KILLED  kascap_test.go:220: full cache must fail closed
U12 per-key rate limit: KILLED  kascap_test.go:224: per-key rate limit: <nil>
U13 recheck verifies capability: KILLED  (TestHandler panics on the nil capability: the foreign-signed capability is no longer refused)
U14 capability needs gateway cert: KILLED  main_test.go:163: capability with admin cert: 200 {"access_token":...}
```
(U4 first run was INVALID, a non-compiling mutant; re-run with a compiling one.) Gateway (`services/bbhelper`, `go test ./internal/gateway/ ./internal/dpop/`):
```
G-U1 policy API admin-only KILLED gateway_test.go:195: end-user capability on policy API: 200 upstream=1
G-U2 policy asset == capability KILLED gateway_test.go:179: capability for another asset: 200 (want 403) upstream called=true
G-U3 recheck deny honoured KILLED gateway_test.go:185: recheck deny: 200 upstream called=true
G-U4 dpop replay keyed by jkt KILLED replay_test.go:19: same jti under another key must be independent
G-U5 dpop replay bound KILLED replay_test.go:25: full cache must fail closed
```
G-U2 is the check whose demo-level mutant (M11) survived; it is now killed at unit level.

Demo after rev 2 (`BB_ENT_NAME=bb-b BB_ENT_PORT_BASE=562 BB_ENT_WAIT_ITER=400 make ent-demo`, 93 PASS lines):
```
PASS [T5] gateway client cert on the re-check endpoint WITHOUT a control-signed capability -> HTTP 401 err=<nil>
PASS [T5] former gateway-asserted decision endpoint /v1/kas/decision -> HTTP 404 err=<nil>
PASS [G1] capability bb_clearance=confidential (the asset's registered classification), roles present=false, preferred_username present=false
PASS [G1] alice's capability (her own key) on the gateway policy API (attribute enumeration) -> HTTP 403
PASS [G1] control: the SAME capability used by alice (her key) -> HTTP 200 permit=true dek_share_bytes=32
PASS [G7] attacker asks the former gateway-asserted decision endpoint about alice -> HTTP 404 404 page not found
PASS [G7] attacker's self-minted 'capability' on the re-check endpoint -> HTTP 401 {"reason":"AUTH_REQUIRED"}
PASS [G7] RESIDUAL (documented): re-check of a capability it RELAYED for alice -> HTTP 200 {"allow":true} (only users who sent it a proof; no key)
ALL STEPS PASSED (0, T, P, 1-10, E1-E6, I1-I6, G0-G8, U).
--- PASS: TestEnterpriseDemo (56.49s)
ent-demo: exit 0
```
Demo-level mutants re-run after rev 2 (`MUTANTS=M6,M4,M10 ... make ent-mutation`, 3/3 killed):
```
mutation M4: KILLED at step T5 (FAIL [T5] admin client cert on the re-check endpoint -> HTTP 401)
mutation M6: KILLED at step G5 (FAIL [G5] attacker-signed token claiming sub=alice ... -> HTTP OK capability=issued; release attempt -> HTTP 200 permit=true dek_share_bytes=32)
mutation M10: KILLED at step G0 (FAIL [G0] ... NON-gateway client cert (bb-ent-admin) -> HTTP OK capability=issued)
```
M1, M2, M7, M8, M9 were run before rev 2 (table above); the lines they mutate are unchanged by rev 2.
`make integration IT=bb-b-it IT_PG_PORT=56236 IT_S3_PORT=56238`: all packages ok (db 54 s, includes the catalog check that
every SECURITY DEFINER function pins `search_path = pg_catalog, pg_temp`, which caught a first draft of migration 0008).

## Rev 3 (re-review of rev 2, 2026-11-30)
| Item | Fix | Killing test (mutant) |
|---|---|---|
| N1 MED replay-cache availability | per-subject quota (2 000 live), global cap 1 000 000, per-key 60/10 s; control plane records the proof only after the grant decision (`Commit`) | `TestReplayFloodIsolatedPerSubject` (V1), `TestVerifyUserAdversarial` commit checks (V2, V3), `TestHandler` deny-then-allow-then-replay; same cache in gateway `dpop` |
| VerifyCapability iss/aud | tests with the same key and another issuer/audience | `TestVerifyCapability` (V4, V5) |
| `BBKD_IDP_CLIENTS` parsing | trim; empty entry refused (`parseClients`, `kascap.New`) | `TestParseClients` (V7), `TestConfigRefusesEmptyClient` (V6) |
| `bb_app` EXECUTE on `resolve_subject` | **not revoked**: `bb_app` is the control-API runtime role and the shared contract resolves users through it (isolation/lifecycle integration tests); `bbkasdecide` never calls it | `TestNoSubjectCreationOutsideBootstrap`; open finding F-B-11 |
| KAS classification row | qualified: only when the policy has a classification attribute | docs |

```
V1 per-subject quota KILLED kascap_test.go:257: flooding subject: stopped after 51 with replay: global cache hard cap reached (fail closed), want ErrSubjectQuota after 10
V2 record before decision KILLED kascap_test.go:135: an uncommitted (e.g. denied) proof must not be recorded: ... jti already used for this key
V3 commit skipped KILLED kascap_test.go:141: second commit of the same proof (concurrent replay) accepted
V4 VerifyCapability issuer KILLED kascap_test.go:304: capability with another issuer (same key) accepted
V5 VerifyCapability audience KILLED kascap_test.go:304: capability with another audience (same key) accepted
V6 empty client refused KILLED kascap_test.go:276: clients [""] accepted
V7 parseClients empty KILLED main_test.go:227: "" accepted as [""]
```
(V3 first ran as a non-compiling mutant; re-run with a compiling one.)

Demo after rev 3 (overrides as above): `ALL STEPS PASSED (0, T, P, 1-10, E1-E6, I1-I6, G0-G8, U).`,
`--- PASS: TestEnterpriseDemo (40.63s)`, `ent-demo: exit 0`, 93 PASS lines. `make lint`, `make test`, `make ent-build`: ok.

## Merge of #21 (`origin/data/grant-lifecycle`, 9d9f75c) into this branch
Conflicts resolved in `up.sh`, `down.sh`, `bbkasdecide/main.go`, `db/db.go`:
- the decision path uses #21's ledger **state** key (`BBKD_LEDGER_STATE_KEY`) and `AccessAllowedAs`, with the identity taken from the verified end-user token (capability path) or the control-signed capability (re-check);
- `GrantApp` grants both `bb.lookup_subject` (0008) and #21's `bb.stage_grant` / `bb.grantee`;
- the overridable names and ports are kept.

Results on the merged tree (head 30698fe):
- `go test` kascap and bbkasdecide: ok.
- `make integration IT=bb-b-it IT_PG_PORT=56248 IT_S3_PORT=56250`: all ok, db 30 s.
- `make ent-demo` (overrides): `ALL STEPS PASSED (0, T, P, 1-10, E1-E6, I1-I6, G0-G8, U).`, `--- PASS: TestEnterpriseDemo (51.91s)`, `ent-demo: exit 0`, 93 PASS lines.

Demo mutants on the merged tree, with a private `GOCACHE`. The shared Go build cache was wiped during the first attempt, so all 4 mutants were INVALID. On the second attempt M5 failed at P2 (Keycloak timeout under load) and M7 hit a docker build deadline. Both were re-run:
```
mutation M5: KILLED at step 7 (FAIL [7] second revoke is idempotent -> noop)
mutation M6: KILLED at step G5 (FAIL [G5] attacker-signed token claiming sub=alice ... -> HTTP OK capability=issued; release attempt -> ...)
mutation M7: KILLED at step G2 (FAIL [G2] attacker REPLAYS alice's captured capability request ... -> HTTP OK capability=issued)   [retargeted: Commit records nothing]
mutation M9: KILLED at step G6 (FAIL [G6] alice-signed proof with iat 120 s in the past ... -> HTTP OK capability=issued)
```

## Limitations / open
- Replay caches are in-memory per process (gateway, control plane); multi-instance needs a shared `jti` store.
- Capability signing key is in control-plane memory, regenerated per start; no HSM, no rotation.
- The gateway can re-check capabilities it relayed (ADR-0011 R2); no chosen-subject oracle since rev 2.
- Capability signing key regenerated per control-plane start: in-flight capabilities die, KAS re-fetches JWKS, no HA (CRYPTO-03).
- Asset-less policies on the direct-KAS path (F-B-9, R6).
- A user's valid capability works directly at KAS (10d, F-B-7); gateway profile checks/audit are skipped on that path.
- No upstream OpenTDF change and no crypto change; RSA-OAEP-SHA-1 remains (OPEN-009, `opentdf-sha1.md`).
