# TDF-GW evidence: gateway compromise resistance (F-B-1)

- Date: 2026-11-29 · Author: Claude (workstream B, track TDF-GW) · Branch `tdf/gateway-compromise` (from `ent/vertical-slice-r3`, merged with `main`)
- Evidence level: **ADVERSARIAL_TESTED** (dev stack: OpenTDF platform v0.31.0 / SDK v0.36.0, Keycloak 26.4.0, PostgreSQL 15, all TLS). Not AI_REVIEWED, not HUMAN_REVIEWED, not SEC-approved. ADR-0011 is **proposed**.
- Design: `docs/adr/0011-key-release-independent-authorization.md`. SHA-1 research: `docs/security/opentdf-sha1.md`.
- Personal-data pre-commit check: clean.

## What is claimed (exact)
With the gateway compromised (its mTLS client identity, all traffic through it, direct reach to KAS) but no
user's DPoP private key, no control-plane capability key, no KAS key and no IdP key, the attacker obtains no
DEK share: every attempt in step G is refused, and capabilities it relays are unusable without the user's key.
Residuals (ADR-0011 R1-R5): availability, a grant oracle on `/v1/kas/decision` (G7), metadata, relaying
in-flight genuine requests (useless to it), skipping the re-check (a pre-revocation capability stays usable by
**its user** ≤ 60 s). Not claimed: anything against a compromised control plane, KAS, IdP or client device.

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

## Limitations / open
- Replay caches are in-memory per process (gateway, control plane); multi-instance needs a shared `jti` store.
- Capability signing key is in control-plane memory, regenerated per start; no HSM, no rotation.
- `/v1/kas/decision` remains a grant oracle for the gateway identity (F-B-4 residual, G7).
- A user's valid capability works directly at KAS (10d, F-B-7); gateway profile checks/audit are skipped on that path.
- No upstream OpenTDF change and no crypto change; RSA-OAEP-SHA-1 remains (OPEN-009, `opentdf-sha1.md`).
