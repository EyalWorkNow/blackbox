# Workstream B — OpenTDF, crypto integration, protected-file lifecycle

- Branch: `ent/vertical-slice`. Owner: workstream B (Claude agent). Human reviewers: SEC (OPEN-003).
- Highest evidence level claimed anywhere in this workstream: **INTEGRATION_TESTED** (dev stack on one laptop). Nothing is AI_REVIEWED, HUMAN_REVIEWED or VERIFIED. **Not production-ready.**
- Stays OPEN, not resolved here: **OPEN-008** (OpenTDF BSD-3-Clause-Clear grants no patent rights; counsel needed) and **OPEN-009** (SEC-Q2..Q11 crypto approvals).

## 1. Dependency graph (B's plan tasks)

```mermaid
graph TD
  OSS01[OSS-01 Qualify OpenTDF] --> OSS02[OSS-02 Policy + revocation]
  OSS01 --> CR01[CRYPTO-01 Container profile]
  CR01 --> CR02[CRYPTO-02 Encrypt arbitrary bytes]
  OSS02 --> P03[POLICY-03 Bind KAS requests]
  CR01 --> P03
  P03 --> P04[POLICY-04 Revoke active access]
  CR02 --> CR03[CRYPTO-03 Key custody]
  CR03 --> CR04[CRYPTO-04 Rotation + recovery]
  P02[POLICY-02 Decision endpoint - workstream A, control plane] --> P03
  DEV01[DEVICE-01 device keys - other WS] --> P03
  OPEN008{{OPEN-008 patents}} -.blocks G1.-> CR02
  OPEN009{{OPEN-009 SEC-Q2..Q11}} -.blocks production.-> CR03
```

## 2. Backlog and state

| Task | Part done here | State | Evidence |
|---|---|---|---|
| OSS-01 | Real encrypt/decrypt interop: Go SDK v0.36.0 against platform v0.31.0 (pinned digest) | INTEGRATION_TESTED | `docs/work/evidence/OSS-01.md` |
| OSS-02 | Revocation after distribution (next rewrap denied), expired/foreign-aud/foreign-iss tokens, DPoP enforced, direct-KAS bypass refused, attribute-less policy refused by profile + gateway | partly INTEGRATION_TESTED | OSS-01.md steps 7–10, E1–E5 |
| OSS-02 | Cached-key window, ERS/entitlement cache latency, DPoP jti replay across replicas, KAS-down fail-closed, unsupported claims | NOT STARTED | — |
| CRYPTO-01 | Profile `bbx-tdf3-v1` draft spec + reader validator (allowlist, bounds, one KAO, tenant attr) | IMPLEMENTED, LOCALLY_TESTED (13 malformed cases), INTEGRATION_TESTED (E6) | `docs/security/container-profile-bbx-tdf3-v1.md` |
| CRYPTO-02 | `bbhelper protect`: SDK streaming encrypt, random DEK per call, atomic output (temp + link) | IMPLEMENTED, INTEGRATION_TESTED (one 925-byte PDF) | step 2–3 |
| CRYPTO-02 | Large files (>4 GiB), empty file, many segments, cross-SDK decrypt (Java/JS) | NOT STARTED | — |
| CRYPTO-03 | Tenant-scoped KEK / KMS / HSM; gateway signing key custody | NOT STARTED (dev PEM key in local image; gateway keys in memory) | — |
| CRYPTO-04 | KAS key rotation (r2), old-file readability, crypto-shred | NOT STARTED (an earlier unverified rotation draft was removed from the slice) | — |
| POLICY-03 | Gateway binds token (iss/aud/exp, DPoP cnf), DPoP proof (htm/htu/iat/jti/ath), SRT signature, policy shape, grant; KAS trusts only gateway | IMPLEMENTED, INTEGRATION_TESTED | ADR-0006, steps 5, 9, 10 |
| POLICY-03 | Device proof, challenge, asset-version binding, lease, cross-replica replay | NOT STARTED | — |
| POLICY-04 | Stop new key releases after revoke | INTEGRATION_TESTED | step 9 + mutation |
| POLICY-04 | Bounded lease, notify open viewer, recall of held DEK | NOT STARTED (upstream has none) | — |

## 3. What the demo proves (`make ent-demo`)

On a clean dev stack (real Keycloak 26.4.0, real PostgreSQL 15, real OpenTDF platform v0.31.0 KAS, real gateway), with no mocked crypto:
1. A synthetic PDF is protected with the official OpenTDF Go SDK into a `.blackbox` (TDF3) container that our profile validator accepts and that is rejected when its KAS is not allowlisted.
2. Alice authenticates with Keycloak (DPoP-bound token), obtains the key **through the BLACKBOX gateway**, and the decrypted bytes have the original SHA-256.
3. Bob (no grant), Carol (other tenant), a foreign-audience token, a foreign-issuer token and an expired token are all denied.
4. Tampered containers are denied: foreign KAS URL and truncation before any network call; payload bit flip by AEAD; policy rewritten to another tenant by KAS's policy binding even though the gateway allowed the request.
5. After revocation in the BLACKBOX grant store, Alice's next key request is denied.
6. **KAS is reachable** on a deliberately published port, yet a fully valid rewrap request with Alice's valid Keycloak token, valid DPoP proof and valid SRT sent **directly** to KAS is rejected (401) — also *before* revocation, while the same request via the gateway succeeds. A token forged to look gateway-issued is rejected by KAS and by the gateway.
7. Mutation: if the gateway's revocation check is broken, the demo fails at step 9 (`make ent-mutation`).

## 4. Limitations (honest)

- Dev only: HTTP on loopback, password grant (headless), dev secrets/keys generated per run, KAS private key baked into a local image, gateway keys in memory, single replica, JSONL audit (contract §7 requires `bb.outbox`).
- The grant store is a JSON file inside the gateway; the product needs the control-plane DB (POLICY-02, workstream A). Grants are keyed by IdP `sub`, not `bb.subjects.id` yet.
- No lease, no push revocation: a client that already holds the DEK keeps it (upstream limitation; OPEN-006).
- KAS tokens are 60 s and bound to the gateway's DPoP key; a compromised gateway can release any key KAS can unwrap — the gateway is a trust anchor (ADR-0006 consequences).
- Gateway restart requires a platform restart (JWKS cache). DPoP replay caches are per process.
- Policy-administration audit action missing from the shared-contract list; subject-mapping bootstrap is logged to stdout only.
- Keycloak image is `ghcr.io/opentdf/keycloak-standard:26.4.0`, not the 26.8.2 pin proposed in ADR-0004.
- Upstream RSA wrap = RSA-OAEP-SHA1 (SEC-Q2/Q4).
- CI: no job added (`.github/workflows/**` is owned elsewhere). Proposed job: `ent-demo` on `ubuntu-24.04` with Docker, `make ent-build ent-demo ent-mutation`, nightly + on changes under `services/bbhelper/**` or `infra/dev/opentdf/**`, timeout 20 min, upload the demo log as an artifact.

## 5. Remaining security requirements (before any production use)

1. Counsel opinion on OPEN-008; SEC decisions SEC-Q2..Q11 (OPEN-009).
2. Independent review of `internal/gateway`, `internal/dpop`, `internal/tokens` (SEC-Q11) and of upstream KAS rewrap path.
3. Gateway keys in KMS/HSM with rotation and stable JWKS; HA design; shared replay cache; TLS everywhere; mTLS or private network gateway→KAS.
4. Grant/lease decisions from the control-plane DB with tenant from membership (contract §2), asset-version binding, device binding (DEVICE-01), bounded leases (POLICY-04).
5. Audit via `bb.outbox` in the same transaction (contract §7); fail closed already implemented for the JSONL sink.
6. KAS key custody (CRYPTO-03), rotation and crypto-shred runbook (CRYPTO-04).
7. Fuzzing of the profile parser and the gateway request decoder; large-file and resource-exhaustion limits.
8. Remove the direct-KAS bypass-probe port from any non-dev deployment; keep the network control as defence in depth.
