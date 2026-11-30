# Architecture for the security reviewer (as implemented at `main` 42c0448)

AI-authored (workstream F, 2026-11-30) from the code; every statement names the file it comes from. Target architecture and gaps: `docs/architecture/master-architecture.md`. Per-capability status: `docs/product/readiness.md`.

## 1. Components and trust boundaries

```mermaid
flowchart LR
  subgraph Endpoint["User endpoint (TB4 inside)"]
    WV["Viewer WebView\n(untrusted content)"]
    VR["Viewer native (Rust/Tauri)\napps/desktop/src-tauri"]
    BH["bbhelper sidecar (Go)\nservices/bbhelper"]
    KS[("OS keystore\nDPoP key + token")]
    WV -- "IPC: get_state, take_document,\npick_file, sign_out" --> VR
    VR -- "stdin session / stdout JSON" --> BH
    VR --- KS
  end
  subgraph Cloud["Control plane (dev stack: infra/dev/opentdf)"]
    GW["KAS gateway\nbbkasgw"]
    CTL["Capability authority + decision\nbbkasdecide (kascap)"]
    KAS["OpenTDF KAS v0.31.0\n(unmodified)"]
    IDP["Keycloak (OIDC)"]
    API["Data Pool / rooms API\ncmd/control"]
    DB[("PostgreSQL main DB\nRLS, schema bb/pool/sup")]
    LDG[("Revocation ledger DB\nhash chain + MAC")]
    REC["Reconciler"]
  end
  subgraph Anchor["Separate admin domain (designed)"]
    WORM[("WORM bucket\nObject Lock COMPLIANCE")]
    KMS["KMS signer\n(OpenBao transit in tests)"]
  end
  subgraph Agent["Agent host"]
    SBX["Sandbox container\nbbinit + Landlock"]
    FWD["bbfwd relay"]
    NB["Network broker"]
    SB["Secrets Broker"]
    BAO[("OpenBao")]
    SUP["Security Supervisor\n(internal/supervisor + sup schema)"]
  end
  BH -- "TLS: capability request\n(IdP token + DPoP proof)" --> GW
  BH -- "TLS: Rewrap (capability + DPoP + SRT)" --> GW
  GW -- "mTLS: relay proof / re-check" --> CTL
  GW -- "forward unchanged" --> KAS
  KAS -- "JWKS of capability issuer" --> CTL
  CTL --> DB
  CTL --> LDG
  REC --> DB
  REC --> LDG
  API --> DB
  API --> LDG
  BH -. "PKCE login (system browser)" .-> IDP
  CTL -- "verifies IdP JWKS" --> IDP
  LDG -. "checkpoints (library; not wired)" .-> WORM
  KMS -. signs .-> WORM
  SBX -- "unix socket only" --> FWD --> NB
  NB -. "Authorizer.Verify (AllowList today)" .-> SUP
  SB --> BAO
```

| ID | Boundary | Untrusted side | Protection in code |
|---|---|---|---|
| TB1 | runtime role ↔ PostgreSQL | API code, SQL injection | FORCE RLS + RESTRICTIVE guards (`migrations/0001_core.sql`, `0002_isolation_review_2.sql`), HMAC transaction-bound scope (`internal/db/db.go:Scoper`), column grants, no DELETE for `bb_app` |
| TB2 | main DB ↔ ledger | DB operator, restore | separate DB, receipt MAC (`bb.apply_entry`), split receipt/state keys (DATA-05 F1), `ledgerPermits` (`internal/db/lifecycle.go`) |
| TB3 | client ↔ gateway ↔ KAS | network, gateway, direct KAS callers | TLS pinned to one CA (`internal/devtls`), DPoP (RFC 9449), capability bound to the user's key (`internal/kascap`), KAS policy binding |
| TB4 | WebView ↔ native | rendered content | 4-command ACL (`capabilities/default.json`), argument validation (`ipc.rs`), PDF-only (`helper.rs:175-187`) |
| TB5 | mobile ↔ relay ↔ desktop | relay | not built (prototype `crates/e2ee-proto`) |
| TB6 | agent ↔ brokers/supervisor | agent + injected content | container + Landlock (`services/sandbox`), broker-only egress, Secrets Broker, supervisor capabilities (not wired together) |
| TB7 | BLACKBOX ↔ model providers | provider | none: content sent to a provider is visible to it |
| TB8 | CI ↔ binaries | supply chain | pinned actions/toolchains, gitleaks (full history), govulncheck, cargo audit; no signing yet |
| TB9 | tenant ↔ operator | SaaS operator | TDF encryption; operator still runs KAS |

## 2. Data flow: open a protected file (key release)

```mermaid
sequenceDiagram
  participant V as Viewer
  participant H as bbhelper
  participant G as Gateway
  participant C as Control plane (bbkasdecide)
  participant L as Ledger DB
  participant K as KAS
  V->>H: open --file f --session-stdin (session from keystore)
  H->>H: profile.ValidateContainer (no network before this)
  H->>G: POST /bb/v1/kas-capability/{tenant}/{asset} (IdP token, DPoP proof htu=asset)
  G->>C: mTLS relay (token + proof)
  C->>C: verify IdP sig/iss/aud/azp, DPoP (htu, ath, iat, jti)
  C->>L: AccessAllowedAs(issuer, sub, tenant, asset, view): DB candidate + ledger facts (+ anchor if wired)
  C-->>H: capability (ES256, aud bb-kas, cnf.jkt = user key, 60 s)
  H->>G: Rewrap(capability, DPoP proof, SRT signed by user key)
  G->>G: verify capability+proof+SRT, CheckPolicy, tenant/asset == capability
  G->>C: re-check(capability) (fail closed on error/pending)
  G->>K: forward unchanged
  K->>K: verify capability, DPoP, SRT, policy binding, ABAC
  K-->>G: wrapped DEK share (to the user's ephemeral key)
  G->>G: audit key.release (failure → response withheld)
  G-->>H: response
  H->>H: SDK integrity check, 64 MiB cap, audit asset.open
  H-->>V: {decision, mime, content_b64}
  V->>V: mime == application/pdf and %PDF- prefix, else deny
```

## 3. Data flow: Data Pool mutation (e.g. revoke a grant)

```mermaid
sequenceDiagram
  participant U as Admin client
  participant A as Pool API (cmd/control)
  participant D as Main DB (one transaction)
  participant L as Ledger DB
  U->>A: POST /v1/grants/{id}/revoke (Bearer OIDC token)
  A->>A: auth.Verifier.Verify (iss, aud, azp, typ, exp)
  A->>D: BEGIN; scope token (HMAC, tx-bound); pool.authz_ready(); auth.Load (membership FOR SHARE)
  A->>D: handler checks + audit event INSERT bb.outbox
  A->>D: Lifecycle.CheckTx
  A->>L: Lifecycle.OpTx → ledger append (receipt)
  A->>D: bb.apply_entry(receipt) ; COMMIT
  Note over A,D: audit insert failure aborts the transaction before the ledger append (TestAdversarialAuditUnavailable)
```

## 4. Authorization model
- **Key release:** a grant row `(tenant, asset, membership, actions, expiry)` authorizes only if the ledger holds exactly one `grant.create` (or legacy `grant.adopt`) whose digest equals the row's digest computed with the **authenticated** `(issuer, subject)`, no `grant.revoke`, no shorter `grant.expiry`, the membership is not removed, the asset is not tombstoned/purged, the tenant is not offboarded; expiry by the later of DB and host clocks (`lifecycle.go:accessAllowed`, `ledgerPermits`). Client-side session possession never authorizes.
- **Data Pool:** tenant chosen only among the caller's memberships (`X-BB-Tenant` selects, never adds); actor ids from the membership; RLS under a signed scope; invitations redeemed through `pool.redeem_invitation` with a signed, transaction-bound principal assertion (`internal/db/pool_principal.go`, `0102`/`0103`).
- **Agents:** capability tokens (Ed25519, closed operation enum, scope, digest of exact params, expiry, uses); sensitive operations need a human approval signed by a registered approver ≠ requester ≠ subject; online consume in PostgreSQL (`internal/supervisor`, `0200_supervisor.sql`). Secrets Broker requires `Authorizer.Verify` before any identity request (`services/secretsbroker/broker.go:Do`).

## 5. Device model
- **Implemented:** a `bb.devices` table and `device.state` ledger kind (`ledger.go`); desktop sessions are an in-memory/software DPoP key stored in the OS keystore (`apps/desktop/src-tauri/src/session.rs`).
- **Not implemented:** device enrolment, hardware-bound keys, attestation, device binding in key-release decisions (`TestGrantLifecycle` asserts "device revoked, membership grant still decides ALLOW" as a known gap). Design: ADR-0008 §4, ADR-0014.

## 6. Tenant isolation
Composite `(tenant_id, id)` foreign keys; FORCE RLS on every tenant table plus a RESTRICTIVE guard; scope = HMAC(tenant, expiry, backend pid, xact start) verified by `bb.current_tenant()` (SECURITY DEFINER, `search_path` pinned); connection reset on release; migrations as a non-superuser owner (`control migrate` refuses SUPERUSER/BYPASSRLS, `TestMigrateRefusesPrivilegedOwner`). KAS side: the capability carries one tenant and one asset; gateway and KAS refuse a policy for another pair (demo I1-I6).

## 7. Revocation, backup and rollback
- Revocation = ledger append (`grant.revoke`, `membership.state`, `asset.tombstone`, …) then DB apply; decisions read the ledger online (`Store.TargetState`), so a main-DB restore cannot resurrect access (`TestRevocationAuthority`).
- Ledger behind the DB or edited → reconcile refused, decisions closed (`TestRestoreReconciliation`).
- Joint DB + ledger rollback → detected only with the WORM/KMS anchor (`internal/checkpoint`, ADR-0010) **which is not wired in `cmd/control` or `bbkasdecide`** (readiness 7.5).
- Revocation never recalls a DEK or plaintext already delivered (RR-5); KAS honours an unexpired 60 s capability presented directly (ADR-0011 R5).
- Supervisor state (`sup`) has no rollback anchor: a DB restore revives unexpired revoked capabilities (`SUPERVISOR.md` limits).

## 8. Sandbox architecture (agents)
Layers (`docs/security/sandbox.md` §2): L0 Linux VM on macOS; L1 namespaces (`--network none`, `--ipc none`); L2 empty image, read-only root, policy bind mounts only; L3 uid 65534, no capabilities, no-new-privs, seccomp/AppArmor defaults; L4 cgroups + rlimits + wall clock; L5 Landlock (FS + TCP, ABI ≥ 4 or refuse); L6 egress only via `bbfwd` → `Broker` (per-request `Authorizer.Verify`, credential injection, reflection refusal, no redirects, no CONNECT). Windows: design only.

## 9. Key lifecycle (as implemented)

| Key | Where it lives today | Rotation | Destruction | Source |
|---|---|---|---|---|
| KAS RSA-2048 private key | file in `infra/dev/opentdf/.state/kas` (dev) | none | none | `up.sh` |
| Capability signing key (ES256) | `bbkasdecide` memory, new per start | implicit on restart | process exit | ADR-0011 consequences |
| Tenant scope HMAC key | DB (`bb.scope_key`, owner-only) + API process file | none (needs v2 format, ADR-0013) | — | `db.go:SetScopeKey`, `datapool.go:readKey` |
| Ledger receipt key / state key | ledger DB + main DB (receipt) / ledger DB + decision process (state) | none | — | DATA-05 F1 |
| Checkpoint signing key | KMS / OpenBao transit (non-exportable) | single pinned key; rotation needs a window | — | ADR-0010 |
| User DPoP key | bbhelper memory → OS keystore (software) | per login | sign-out / AUTH_REQUIRED | `session.go`, `session.rs` |
| Supervisor issuer / approver keys | Ed25519 software (prototype) | none | `revoke_approver` | ADR-0009 |
| Secrets Broker identity signer | EdDSA in `IdentitySource` | none | — | `services/secretsbroker/identity.go` |

Full algorithm list: `docs/security/crypto-inventory.md`. Agility plan: ADR-0013.
