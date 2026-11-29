# Workstream B — OpenTDF, crypto integration, protected-file lifecycle

- Branch: `ent/vertical-slice` (draft PR #9, base `data-04-deletion-lifecycle` / PR #7). Owner: workstream B (Claude agent). Human reviewers: SEC (OPEN-003).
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

## 2. Backlog and state (2026-11-29, rev 2)

Status vocabulary: master directive §16.

| Item | State | Evidence |
|---|---|---|
| OSS-01: real encrypt/decrypt interop (Go SDK v0.36.0 ↔ platform v0.31.0) | INTEGRATION_TESTED | demo steps 1–6 |
| **TLS on every hop**, dev CA generated at runtime, only trust anchor | IMPLEMENTED, INTEGRATION_TESTED, ADVERSARIAL_TESTED (plain HTTP/PG refused; foreign CA, wrong name, missing/rogue client cert fail) | demo T1–T5 |
| **PKCE** (Auth Code, S256 required, loopback redirect, DPoP-bound); password grant disabled | IMPLEMENTED, INTEGRATION_TESTED, ADVERSARIAL_TESTED (no challenge, plain method, wrong verifier, missing verifier, replayed code) | demo P0–P5 |
| **Grant store → control-plane `bb.access_allowed`** via `bbkasdecide` (mTLS); revocation via ledgered `RevokeGrant`; fail closed when unreconciled | IMPLEMENTED, UNIT_TESTED, INTEGRATION_TESTED, mutation-tested (M1, M2, M4, M5) | demo 5, E1, E2, U, 7, 9; `bbkasdecide/main_test.go`, `decision_test.go` |
| No direct-KAS bypass | INTEGRATION_TESTED | demo 5 (control), 10a–10c |
| **Tenant isolation / policy-binding tampering across tenants** | INTEGRATION_TESTED, ADVERSARIAL_TESTED, mutation-tested (M3) | demo I1–I5 |
| KAS/gateway privilege separation | DESIGNED (doc), partially IMPLEMENTED (no DB creds in the gateway, per-route mTLS identities) | `docs/security/kas-gateway-privilege-separation.md` |
| RSA-OAEP-SHA1 evaluation | RESEARCHED, recommendation only; decision OPEN (OPEN-009/SEC-Q2) | `docs/security/kas-key-wrapping-evaluation.md` |
| HA + KMS/HSM for gateway signing key and KAS keys | DESIGNED only | `docs/security/kas-ha-kms-design.md` |
| CRYPTO-01 profile `bbx-tdf3-v1` (now requires one asset attribute) | IMPLEMENTED, UNIT_TESTED (16 malformed cases), INTEGRATION_TESTED | `container-profile-bbx-tdf3-v1.md` |
| CRYPTO-02 large/empty/many-segment files, cross-SDK decrypt | NOT_STARTED | — |
| CRYPTO-03/04 KMS custody, rotation, crypto-shred | DESIGNED (HA/KMS doc), NOT implemented | — |
| POLICY-04 bounded lease, push revocation | NOT_STARTED (a lease would not revoke a copied key) | — |
| Independent crypto review, licence/patent review | BLOCKED on humans (SEC-Q11, OPEN-008) | — |

Nothing here is AI_REVIEWED by an independent reviewer, HUMAN_REVIEWED or SECURITY_APPROVED. **Not production-ready.**

## 3. What the demo proves (`make ent-demo`, 64 checks)

It runs from a clean state, on a real stack, with no mocks:
- Keycloak 26.4.0
- PostgreSQL 15 with the DATA-04 schema and a separate ledger DB
- OpenTDF platform v0.31.0
- gateway, control plane and reconciler

TLS is on every hop.

- **T:** plain HTTP to the gateway, KAS and control plane gets 400 "HTTPS server". Keycloak HTTP is closed. PostgreSQL without TLS is rejected by `pg_hba` ("no encryption").
  - These fail: a client trusting another CA; the gateway cert checked as `keycloak`; the PG cert checked as `127.0.0.1`.
  - The control plane refuses: no client cert; a rogue-CA cert claiming `bb-ent-gateway`; the admin cert on the decision route; the gateway cert on the revoke route.
- **P:** Keycloak refuses all of these:
  - the password grant;
  - an authorization request without `code_challenge`;
  - `code_challenge_method=plain`;
  - a wrong verifier;
  - a missing verifier;
  - a replayed code.

  A correct verifier works (the control).
- **1–6:** alice protects (PKCE login) and opens through the gateway. The control-plane decision allows it, and the SHA-256 is unchanged.
  - The same valid request sent directly to KAS gets 401, even while alice is authorized.
- **E1–E6:**
  - bob (a tenant-A member without a grant), carol (tenant B), a foreign audience, a foreign issuer and an expired token are all denied.
  - A swapped KAS URL, a flipped payload bit and a truncated container are all rejected.
- **I1–I5:** the attacker is carol, who holds a grant on asset B only.
  - I1: policy asset rewritten A→B → 403 (no membership in A).
  - I2: tenant rewritten A→B → 403 (asset A is invisible in B under RLS).
  - I3: both rewritten → the gateway allows, and the **KAS policy binding** refuses.
  - I4: one request mixing an A and a B policy → 403.
  - I5: alice opening the B container → denied; carol opening it → allowed (control).
- **U:** the reconciler is stopped for longer than `max_staleness` (10 s).
  - alice, who is granted, gets `DEPENDENCY_UNAVAILABLE` / HTTP 503.
  - Key release resumes once the reconciler is back.
- **7–9:** the ledgered revoke returns `change`, a second revoke returns `noop`, and alice is then denied (403).
- **10:** a direct KAS request with a valid IdP token, DPoP and SRT gets 401. A forged gateway-issuer token gets 401 at KAS and at the gateway.

`make ent-mutation`: each mutant M1–M5 must be killed at its guarding step (U, E1, I4, T5, 7).

## 4. Limitations (honest)
- **Dev only.**
  - The dev CA and leaf keys, the KAS PEM key and all passwords are generated per run in `.state/` (gitignored), unencrypted on disk, and baked into local-only images.
  - Single replica of everything.
  - The OpenTDF platform uses the Postgres superuser.
- **Gateway:**
  - It is a **single crypto trust anchor**: a compromised gateway releases any key (F-B-1, see the privilege-separation doc).
  - Its keys live in memory. A restart needs a platform restart (JWKS cache).
  - DPoP replay caches are per process.
- **Network:** gateway → KAS is server-auth TLS without mTLS (F-B-2). Both share one network namespace.
- **Control plane:**
  - The decision trusts the gateway's (issuer, subject) and does not re-verify the user token (F-B-4).
  - Grant **creation** is not ledgered. That needs a core DB change, which was not made (F-B-3).
- **Assets in OpenTDF:**
  - Every protected asset needs an OpenTDF attribute value and a subject mapping, registered by `bbent-admin provision --assets`.
  - Purge does not remove them yet.
- **Revocation** stops future releases only. It cannot recall a delivered key or plaintext, and a lease does not revoke a copied key.
- **Audit and Keycloak:**
  - JSONL audit, while the contract requires `bb.outbox`.
  - Keycloak image 26.4.0 ≠ ADR-0004 pin 26.8.2.
- **CI:** no job added (`.github/workflows/**` is owned elsewhere). Proposed job: `make ent-build ent-demo ent-mutation` on `ubuntu-24.04` with Docker, timeout 60 min.

## 5. Remaining security requirements (before any production use)
1. Counsel opinion on OPEN-008; SEC decisions SEC-Q2..Q11 (OPEN-009), including the wrapping recommendation.
2. Independent human review of `internal/gateway`, `internal/dpop`, `internal/tokens`, `internal/decision`, `services/control/cmd/bbkasdecide` and the upstream KAS rewrap path (SEC-Q11).
3. The HA/KMS design implemented (CRYPTO-03): non-exportable gateway signing key, KAS keys in an HSM/KMS, shared replay cache, mTLS gateway→KAS.
4. F-B-1: the PDP seam, or an independent second check in KAS. F-B-3: ledgered grant creation (core DB). F-B-4: the user token forwarded to and re-verified by the control plane.
5. Device binding (DEVICE-01), asset-version binding, bounded leases (POLICY-04), audit via `bb.outbox`.
6. Fuzzing of the profile parser and the gateway decoder; large-file and resource limits; cleanup of OpenTDF asset values on purge.
