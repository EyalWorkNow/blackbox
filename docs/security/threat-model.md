# Threat model

Status: THREAT-01..04 IMPLEMENTED (doc) · AI_AUTHORED · awaiting AI_REVIEW and HUMAN_REVIEW (SEC). Not approved. This file is the single threat model; companion documents: `assurance-tiers.md` (THREAT-03), `abuse-and-recovery.md` (THREAT-04), `risk-register.md`.

Scope: the target architecture in the master plan §Architecture baseline. Almost none of it exists in code yet (see "Trust boundaries present in code today"). Every mitigation below names the work-package task that must implement it; nothing here is a claim that a control exists. Statements about upstream behaviour (OpenTDF, Keycloak, OpenBao, Tauri, Windows) are assumptions marked *(confirm OSS-01)* / *(confirm OSS-03)* until qualification evidence exists.

## Fixed product invariants (from master plan, non-negotiable)
- A denied open never mutates or destroys a file (THREAT-04, DESKTOP-04).
- Revocation stops *new* decryption authorization; already-acquired plaintext is not recallable.
- Copying ciphertext is not a breach by itself.
- IP/network is a supplementary condition, never identity.
- No universal screenshot-prevention, zero-knowledge-in-server-render, or certification claims.
- No cross-tenant pooling or training on customer data.
- No custom cryptographic primitives.

## Trust boundaries present in code today
| Boundary | Where | Control | Test |
|---|---|---|---|
| Network → control API | `services/control/cmd/control` | dev binds loopback only (startup refusal otherwise); fixed public error messages; server-generated correlation IDs; request size/time limits | `config_test.go`, `main_test.go`, `scripts/smoke.sh` |
| Service → audit sink | `packages/contracts/audit-event.schema.json` | closed schema, no secret/plaintext fields | `contracts_test.go` |

---

## 1. Assets, trust boundaries and data flows (THREAT-01)

### 1.1 Deployment profiles
| Profile | Definition | Who operates infrastructure | Key custody |
|---|---|---|---|
| **SaaS** (multi-tenant) | One control plane, DB cluster, object store, KAS and worker pool shared by many tenants; isolation is logical (tenant-scoped FKs + RLS, tenant-scoped KEKs, opaque object keys). | Provider OPS | Provider KMS/HSM or OpenBao, one KEK per tenant; optional customer-managed KEK (BYOK) — decision pending OSS-03/04 |
| **On-prem** (isolated) | One installation per customer, inside customer network, no required external service (E20). Single tenant by default; multi-workspace inside it. | Customer IT | Customer KMS/HSM or bundled OpenBao; provider holds no key material and has no network path |

Where a profile difference changes a threat, the STRIDE row says so. "Provider" = the BLACKBOX operator; "tenant admin" = customer administrator.

### 1.2 Trust classification
| Class | Meaning | Handling rule |
|---|---|---|
| **K** — key material | Disclosure defeats encryption for some scope | Never logged, never in DB plaintext, never in general API (master plan §API), non-exportable where hardware allows; access only by named service identity |
| **C** — customer content | Plaintext of protected files, derived text/thumbnails/index | Exists only in endpoint memory, isolated worker scratch, or trusted-mode index; never in logs, telemetry, audit, crash reports |
| **S** — security credential | Grants identity or authority (tokens, device keys, signing keys, invitations) | Short-lived where possible, bound to holder, revocable, hashed at rest when only verification is needed |
| **M** — sensitive metadata | File names, sizes, classifications, membership, grants, audit trail, IPs | Tenant-scoped, authorization-filtered before counts/facets, privacy-minimised |
| **I** — integrity-critical | Policy, audit log, release artifacts — confidentiality may be low, tampering is critical | Append-only or versioned; signed or hash-chained; changes need audit + (for some) dual approval |

An asset may carry two classes (e.g. policy objects = M+I).

### 1.3 Asset inventory
Retention values that are numbers are OPEN-006; this table fixes *where* and *bounding rule*, not the number. "Tenant" = configurable by tenant admin within provider limits.

| # | Asset | Class | Owner role (custodian) | Location — SaaS | Location — On-prem | Retention / destruction | Trust notes |
|---|---|---|---|---|---|---|---|
| A01 | **Plaintext file content** | C | Tenant data owner (custody: DESK on endpoint, BE in workers) | Endpoint process memory (desktop); trusted-ingest/render worker scratch; never DB/object store | Same, on customer hosts | Desktop: freed on close/revoke/lock, no persistent cache by default (DESKTOP-03, VIEW-03). Worker: deleted at job end, ephemeral volume (INGEST-02). Residual traces in swap/crash dumps documented (VIEW-03) | Once displayed, not recallable (R-001) |
| A02 | **Ciphertext** (`.blackbox` / payload objects) | M (ciphertext is not secret) + I | Tenant data owner (custody: BE storage) | Object store, opaque tenant-scoped keys (STORAGE-02); copies on endpoints, email, USB | Customer object store; endpoints | Immutable versions (STORAGE-03); tombstone → legal hold → purge (DATA-04); backup expiry (OPS-02) | Copying is allowed and not detectable universally |
| A03 | **DEK** (per-version content key) | K | SEC (custody: KAS) | Only wrapped inside container manifest (key access object *(confirm OSS-01)*); unwrapped transiently in KAS memory and, rewrapped to session key, in desktop native memory / render worker | Same | Lives as long as ciphertext; unwrapped form ≤ view session; never persisted unwrapped | Unique per version (CRYPTO-02); never via general API |
| A04 | **KEK** (tenant wrapping key) | K | SEC (custody: OPS for KMS) | Provider KMS/HSM or OpenBao, one per tenant (CRYPTO-03); BYOK option | Customer KMS/HSM or OpenBao | Rotation keeps old versions for unwrap until rewrap complete (CRYPTO-04); deletion = crypto-shred, dual approval (abuse-and-recovery §3) | Compromise = all tenant DEKs |
| A05 | **KAS private keys** (rewrap key pairs) | K | SEC (custody: OPS) | KAS host / KMS-backed *(confirm OSS-01: whether KAS keys can stay in KMS)*; per-tenant or shared — decision CRYPTO-03 | Customer KAS | Rotated with overlap; old keys retained while containers reference them; destruction dual approval | Shared KAS key in SaaS widens blast radius → R-013 |
| A06 | **Policy objects** (grants, ABAC rules, attribute definitions, policy version) | M + I | Tenant admin (custody: BE) | PostgreSQL, tenant-scoped; policy binding inside container *(confirm OSS-01)* | Customer PostgreSQL | Versioned, never edited in place (DATA-03); revocations persist through restore (DATA-04, E13) | Authoritative copy is server side; embedded policy is a hint only (POLICY-02) |
| A07 | **Metadata** (names, sizes, folders, tags, classification, provenance, rooms, Q&A) | M | Tenant data owner (custody: BE) | PostgreSQL; search index (A15) | Same | Follows asset lifecycle; tombstone hides, purge deletes, index cleanup (POOL-04) | Filenames are often as sensitive as content |
| A08 | **OIDC ID/access tokens** | S | SEC (IAM) | IdP issues; held in desktop memory / browser memory or HttpOnly cookie; verified at gateway | Customer IdP or bundled Keycloak | Access token lifetime short (OPEN-006); not stored server side except jti for replay where needed | Audience-restricted (IAM-01) |
| A09 | **Refresh tokens** | S | SEC (IAM) | IdP DB; desktop OS vault (IAM-03); never in browser localStorage | Same | Rotated on each use; reuse ⇒ family revoked (IAM-03) *(confirm OSS-03 Keycloak rotation semantics)*; revoked on logout/membership removal | Theft = session theft until rotation detected |
| A10 | **Device keys** (private) | S | DESK (holder: endpoint) | TPM-backed non-exportable on managed Windows (DEVICE-01); software key in OS vault if no TPM ⇒ labelled lower tier | Same | Life of enrollment; destroyed on uninstall; server-side public key revoked on device revoke (DEVICE-02) | Software key copyable → `desktop_unattested` tier |
| A11 | **Enrollment challenges** | S | BE | PostgreSQL, single-use nonce, bound to subject + device public key + expiry | Same | Expire quickly; consumed atomically (E04) | Replay target |
| A12 | **Leases** (view-session authorizations) | S | BE (POLICY) | Issued by control API, presented to KAS; DB row for revocation/renewal | Same | ≤ lease TTL (OPEN-006); invalid on policy version change, device revoke, grant revoke | Bounded exposure window after revoke (POLICY-04) |
| A13 | **Audit logs** | M + I | SEC (custody: OPS) | Outbox in PostgreSQL → separate append-only sink / SIEM, restricted access (AUDIT-02) | Customer SIEM or bundled sink | Tenant-configured, with legal hold; longer than content retention; never contains plaintext/secrets (AUDIT-01) | Watermark-ID ↔ identity map stored here (WATER-01) |
| A14 | **Backups** (DB PITR, object versions, wrapped KEK backups, config) | inherits K/C/M/I of contents | OPS (approval SEC) | Separate account/region, encrypted, immutable retention lock | Customer backup system | Backup expiry ≥ purge semantics documented (DATA-04); restore must not resurrect revoked access (E13) | KEK backup separated from data backup (dual custody) |
| A15 | **Search index** | M (metadata mode) / C (trusted content mode) | BE (POOL-03) | Tenant-partitioned index; content index only in separately approved trusted mode | Same | Rebuilt from source; entries removed on revoke/tombstone/purge (POOL-04) | Snippets/facets are a leakage channel (E08) |
| A16 | **Worker scratch** | C | BE (INGEST-02) | Ephemeral per-job volume in isolated worker, tmpfs where size allows | Same | Destroyed at job end and on worker crash/restart | Untrusted parser runs here |
| A17 | **Admin credentials** — tenant admins, provider operators, DB/KMS/KAS admin, break-glass accounts | S | SEC (OPS-04) | IdP (WebAuthn required for privileged, IAM-02); infra IAM; sealed break-glass | Customer IdP and infra | JIT elevation, time-boxed; break-glass rotated after each use | No routine developer production access |
| A18 | **Signing keys** — release (installer, update, containers, SBOM/provenance), webhook signing, lease/token signing | S + I | OPS (approval SEC) | Release keys: HSM/KMS or keyless OIDC signing, CI-only (SUPPLY-02). Service signing keys: KMS | Customer holds only verification keys for releases; service keys local | Rotation and revocation procedure (SUPPLY-04) | Release key compromise = fleet compromise |
| A19 | **Service-account credentials, connector credentials, webhook secrets** | S | Tenant admin (custody: BE) | Hashed (verifiers) or KMS-encrypted (outbound creds) in DB (API-02/03/04) | Same | Expiry + rotation; revoked on disconnect (API-03) | Connector creds are customer cloud creds |
| A20 | **Room invitation tokens** | S | BE (ROOM-02) | Hash in DB; token in email | Same | Single use, expiry, bound to verified identity | Forwarding target (E09) |
| A21 | **Recovery custodian material** (single-device recovery) | S | SEC | Custodian identities in IdP + approvals in DB; no shared master key | Same | Per abuse-and-recovery §5 | Bypass path → highest abuse value |
| A22 | **Watermark mapping** (pseudonymous session ID ↔ identity) | M | SEC | Protected audit store (WATER-01) | Same | Same as audit | Re-identification data |
| A23 | **Telemetry/diagnostics** | M | OPS | Metrics/log stack without content or keys (OPS-01) | Customer, no external telemetry (INFRA-03) | Short | Redaction failures = leak (ADMIN-04) |

### 1.4 Trust boundaries
| TB | Boundary | Crossing | Primary controls (task) |
|---|---|---|---|
| TB-1 | Internet / client network → authenticated gateway | All client API traffic | TLS, OIDC token validation, rate limits, CIDR evaluation against trusted-proxy list (DEVICE-03, IAM-01) |
| TB-2 | Gateway → control API → PostgreSQL | Tenant-scoped queries | Tenant derived from verified membership, RLS with non-bypass role (DATA-02) |
| TB-2a | Gateway → control-plane capability authority → KAS (key release, ADR-0011) | End-user IdP token + DPoP proof (relayed), capability, rewrap | Gateway mTLS **and** end-user proof verified by the control plane itself (IdP signature, DPoP `htu` naming tenant+asset, `ath`, `iat`, `jti`); capability DPoP-bound to the user's key; KAS trusts only the control-plane issuer and requires the user's DPoP proof + SRT. The gateway is **not trusted** for identity or key release; residuals in ADR-0011 R1-R6 |
| TB-3 | Control API (policy decision) → KAS | Lease validation, policy version | Signed/introspected lease bound to device, asset version, audience (POLICY-03) |
| TB-4 | KAS → KMS/HSM | Unwrap/wrap with KEK | Separate service identity per role, tenant-scoped key policy (CRYPTO-03) |
| TB-5 | Client → object store (signed URL) and control API → object store | Ciphertext only | Short-lived, single-object, tenant-scoped URLs (STORAGE-02) |
| TB-6 | Control plane → untrusted ingestion/render workers | Plaintext + hostile file | Non-root, no default network, resource limits, ephemeral workspace, job-scoped short-lived credentials (INGEST-02) |
| TB-7 | Services → audit sink / SIEM | Events | Outbox, append-only, restricted write identity (AUDIT-02) |
| TB-8 | Desktop webview (untrusted UI content) → native Rust core (Tauri IPC) | Commands | Command allowlist, CSP, no remote scripts, argument validation (DESKTOP-01) |
| TB-9 | Desktop process → OS / endpoint | Plaintext on screen, clipboard, swap, vault, TPM | Capture exclusion, OS vault, TPM key, managed-endpoint policy (VIEW-03/04, WATER-04, DEVICE-01) |
| TB-10 | Client → identity provider; IdP → enterprise federated IdP | Authentication, group claims | PKCE/state/nonce; explicit group mapping, untrusted domain cannot grant admin (IAM-01, IAM-04) |
| TB-11 | Tenant ↔ tenant (logical, SaaS only) | Shared DB, store, KAS, index, workers, queues | Tenant-scoped FKs/RLS/KEKs/index partitions/job credentials (DATA-01/02, CRYPTO-03, POOL-03, INGEST-02) |
| TB-12 | Guest browser → guest portal | Rendered pages, invitations, Q&A | Identity-bound invitation, MFA, NDA, watermark, per-page lease (ROOM-02/03/04) |
| TB-13 | Provider/customer operators → production plane | DB, KMS, KAS admin, support | JIT, separate accounts, MFA, audit, no content access by default (OPS-04, ADMIN-04) |
| TB-14 | Build / CI → released artifacts → update channel → endpoints & clusters | Code, images, installers | Pinned deps, SBOM, signing, downgrade protection (SUPPLY-01/02) |
| TB-15 | Backup store → restore environment | All persisted state | Isolated restore, revocation high-water mark before serving (OPS-02, DATA-04) |
| TB-16 | Control plane / workers → external networks (webhooks, connectors, IdP discovery) | Outbound requests | Egress policy, SSRF/DNS-rebinding guard (API-03/04) |
| TB-17 | `.blackbox` container contents → desktop parser / KAS routing | Attacker-controlled manifest | Bounded parsing, trusted-KAS allowlist, no fetch to arbitrary hosts (CRYPTO-01) |

### 1.5 Data-flow diagrams
Notation: each `Note` marks the trust boundary being crossed. Participants: **U** user, **W** desktop webview, **N** desktop native core, **OS** endpoint OS/TPM/vault, **GW** gateway, **API** control API + policy decision, **DB** PostgreSQL, **KAS**, **KMS**, **OBJ** object store, **WK** isolated worker, **AUD** audit sink, **IDP** identity provider.

#### F1 — Protect file (desktop encrypt)
```mermaid
sequenceDiagram
    participant U
    participant W as Desktop webview
    participant N as Native core
    participant OS as OS vault and TPM
    participant IDP
    participant API as Control API
    participant DB
    participant OBJ as Object store
    participant AUD as Audit sink
    U->>W: choose file and policy
    Note over W,N: TB-8 IPC allowlisted command protect(path, policy_ref)
    N->>IDP: OIDC code plus PKCE (TB-10)
    N->>OS: read refresh token, sign with device key (TB-9)
    Note over N,API: TB-1 TLS, access token, device proof
    N->>API: POST /v1/uploads (asset:create)
    API->>DB: create asset + version draft + policy version (TB-2, tenant from membership)
    API-->>N: asset id, version id, trusted KAS URL, KAS public key, policy object
    N->>N: generate DEK via vetted SDK, stream encrypt, wrap DEK to KAS public key, bind policy
    N->>OS: atomic write file.blackbox (temp + rename, source untouched)
    opt upload ciphertext to Data Pool
        Note over N,OBJ: TB-5 signed URL, ciphertext only
        N->>OBJ: multipart PUT
        N->>API: POST /v1/uploads/id/complete (checksum)
    end
    API->>AUD: asset.protect event via outbox (TB-7)
```
Plaintext and the unwrapped DEK never leave the endpoint in this flow. Whether the SDK can wrap to a KAS public key without a KAS round trip is *(confirm OSS-01)*.

#### F2 — Open file (lease + KAS rewrap)
```mermaid
sequenceDiagram
    participant U
    participant N as Native core
    participant OS as OS and TPM
    participant API as Control API and PDP
    participant DB
    participant KAS
    participant KMS
    participant AUD as Audit sink
    U->>N: double-click file.blackbox
    Note over N: TB-17 bounded manifest parse, KAS URL must be in tenant allowlist, else deny without network
    N->>API: POST /v1/devices/challenge
    API-->>N: nonce bound to device id and expiry
    N->>OS: sign nonce with non-exportable device key (TB-9)
    Note over N,API: TB-1 token + device proof + client IP evaluated at gateway
    N->>API: POST /v1/view-sessions (asset, version, proof, ephemeral session pubkey)
    API->>DB: current membership, grants, device state, policy version (TB-2)
    alt allow
        API-->>N: lease (short TTL, bound to subject, device, version, session pubkey, policy version)
        Note over N,KAS: TB-3 rewrap request carries lease
        N->>KAS: rewrap(key access object, lease, session pubkey)
        KAS->>API: verify lease and current policy version (or verify signature + revocation epoch)
        Note over KAS,KMS: TB-4 service identity, tenant KEK only
        KAS->>KMS: unwrap DEK
        KAS-->>N: DEK wrapped to session pubkey
        N->>N: decrypt in native memory, render with watermark and capture exclusion
        loop until close, lock, revoke, or expiry
            N->>API: POST /v1/view-sessions/id/renew
        end
    else deny
        API-->>N: ACCESS_DENIED or DEVICE_UNAPPROVED or POLICY_EXPIRED
        N->>U: local cat illustration and reason, file bytes untouched
    end
    API->>AUD: view.open allow or deny with reason code (TB-7)
```

#### F3 — Revoke
```mermaid
sequenceDiagram
    participant A as Tenant admin
    participant API as Control API
    participant DB
    participant KAS
    participant N as Connected viewers
    participant AUD as Audit sink
    A->>API: POST /v1/grants/id/revoke with WebAuthn step-up (TB-1)
    API->>DB: one transaction: grant revoked, policy version++, revocation epoch++, outbox rows (TB-2)
    API->>AUD: grant.revoke (mandatory, fail if sink unavailable after outbox retries) (TB-7)
    API-->>A: 200 with effective time and max exposure bound (lease TTL)
    API->>KAS: invalidate cached decisions for asset or subject (TB-3)
    API-)N: push session_revoked to connected viewers
    N->>N: discard plaintext buffers and close
    Note over N,API: offline viewer never receives push, bounded only by lease expiry
    N->>API: renew attempt
    API-->>N: POLICY_EXPIRED
```

#### F4 — Data Pool upload: opaque vs trusted ingest
```mermaid
sequenceDiagram
    participant C as Client (desktop, browser, API)
    participant API as Control API
    participant OBJ as Object store
    participant Q as Outbox and job queue
    participant WK as Isolated worker
    participant KAS
    participant DB
    alt opaque mode
        C->>C: encrypt locally (F1)
        C->>API: POST /v1/uploads mode=opaque
        C->>OBJ: ciphertext via signed URL (TB-5)
        C->>API: complete with checksum
        API->>DB: publish version scan_status=not_scanned_opaque, index=metadata only
    else trusted ingest
        Note over C,API: TB-1 plaintext crosses to provider, disclosed in UI before upload
        C->>API: POST /v1/uploads mode=trusted
        C->>OBJ: staging object, encrypted at rest with staging key, quarantined (TB-5)
        API->>Q: ingest job (idempotency key)
        Note over Q,WK: TB-6 job-scoped credential, no network except object store and KAS
        WK->>OBJ: fetch staging object
        WK->>WK: MIME validate, malware scan, extract metadata or text, limits
        alt clean
            WK->>KAS: obtain wrapping for new DEK
            WK->>OBJ: write encrypted version
            WK->>Q: publish result (exactly-once by version key)
            Q->>DB: transactional publish, scan_status=clean, scanner version recorded
        else malware or scanner down
            Q->>DB: scan_status=quarantined or scanner_unavailable, not published
        end
        WK->>WK: wipe scratch
    end
```

#### F5 — Guest data-room view (browser)
```mermaid
sequenceDiagram
    participant G as Guest browser
    participant IDP
    participant P as Guest portal API
    participant DB
    participant WK as Render worker
    participant KAS
    participant AUD as Audit sink
    G->>P: open invitation link (token) (TB-12)
    P->>IDP: require login, verified email equals invited identity, MFA if configured (TB-10)
    P->>DB: redeem token atomically, bind to guest subject (single use)
    G->>P: NDA acknowledgment
    G->>P: request page n of published version
    P->>DB: guest grant, room published state, classification allows browser tier
    P->>WK: render job with page lease (TB-6)
    WK->>KAS: rewrap with worker identity + lease (TB-3)
    WK->>WK: decrypt, render page bitmap, burn watermark with session pseudonym
    WK-->>P: page image (no original file, no text layer unless policy allows)
    P-->>G: page image, no-store, assurance_tier=browser_guest
    P->>AUD: room.view page event
```
Server sees plaintext in this flow (no zero-knowledge claim). Revoked guest: next page request fails; pages already delivered remain in browser cache/screen.

#### F6 — Admin policy change
```mermaid
sequenceDiagram
    participant A as Tenant admin
    participant IDP
    participant API as Control API and PDP
    participant DB
    participant KAS
    participant AUD as Audit sink
    A->>IDP: WebAuthn step-up (IAM-02) (TB-10)
    A->>API: PUT policy with If-Match policy version (TB-1)
    API->>API: authorize policy:write from server-side role, never client-supplied
    alt dual-approval operation (abuse-and-recovery list)
        API->>DB: pending change, second admin must approve
    end
    API->>DB: transaction: new policy version, outbox, audit row (TB-2)
    API->>AUD: policy.change with old and new version hash (TB-7)
    API->>KAS: invalidate decision cache (TB-3)
```

#### F7 — Backup and restore
```mermaid
sequenceDiagram
    participant DB
    participant OBJ as Object store
    participant KMS
    participant B as Backup store
    participant R as Isolated restore env
    participant OPS as Operator pair
    DB->>B: PITR WAL and snapshots, encrypted (TB-15)
    OBJ->>B: versioned objects, retention lock
    KMS->>B: KEK backup, wrapped, separate custody
    Note over OPS,R: restore needs dual approval
    OPS->>R: restore DB to point T, objects, KEK
    R->>R: apply revocation journal from audit sink after T, raise revocation epoch
    R->>R: verify policy consistency, purge list replay, legal holds
    R-->>OPS: only now open traffic (E13)
```
Revocation journal = append-only list of revocations/purges/device revocations held in the audit sink (separate from DB backup), replayed on restore so a DB rollback cannot resurrect access (DATA-04, OPS-02).

---

## 2. Adversary analysis — STRIDE (THREAT-02)

### 2.1 Adversaries
| ID | Adversary | Capability assumed |
|---|---|---|
| AV-EXT | Unauthenticated internet attacker | Network access to public endpoints; can obtain copied ciphertext |
| AV-TEN | Malicious tenant (any authenticated user of tenant B in SaaS) | Valid account in its own tenant, full API access, crafted requests |
| AV-GST | Malicious guest | Valid invitation to one room, browser, can forward links, screenshot, photograph |
| AV-ADM | Malicious or compromised tenant admin | Admin of own tenant incl. policy and device approval |
| AV-OPR | Malicious or compromised provider operator (SaaS) / customer infra admin (on-prem) | Infra access subject to OPS-04 controls |
| AV-END | Compromised endpoint (malware with user or admin privileges on viewer device) | Reads process memory, screen, keystrokes; may steal tokens |
| AV-INS | Authorized insider exfiltrating | Legitimately views content |
| AV-SUP | Supply-chain attacker | Compromised dependency, action, build, image, or update channel |
| AV-DOS | Resource-exhaustion attacker | Volumetric or algorithmic abuse, hostile files |
| AV-FILE | Hostile file author | Crafted document/container processed by parser |

### 2.2 STRIDE table
Test column: `E-nn` = master-plan acceptance scenario; `neg/…` = named negative test **planned** (not written). Residual: L/M/H.

| ID | Flow / TB | STRIDE | Adversary | Threat | Mitigation (task) | Residual | Test |
|---|---|---|---|---|---|---|---|
| T-001 | F2 / TB-3 | E | AV-EXT, AV-TEN | Call KAS rewrap directly with a copied container, bypassing control plane | KAS accepts only leases issued by PDP, bound to subject+device+version+session key+audience; no lease ⇒ deny (POLICY-03) | L | `neg/kas_rewrap_without_lease` (planned), E06 |
| T-002 | F2 / TB-3 | S | AV-END, AV-TEN | Replay a captured lease from another device or after expiry | Lease bound to device key + session pubkey; jti single-use per rewrap; short TTL (POLICY-03) | L | `neg/kas_lease_replay_other_device` (planned) |
| T-003 | F2 / TB-9 | S | AV-EXT | Copy ciphertext to unapproved device on an approved IP | Device proof required; IP never sufficient (DEVICE-01/02/03) | L | E02 |
| T-004 | F2 / TB-1 | S | AV-EXT | Spoof `X-Forwarded-For` to satisfy CIDR rule | Gateway trusts forwarded headers only from configured proxy list; CIDR is additional condition only (DEVICE-03) | L | `neg/xff_spoof_cidr` (planned), E03 |
| T-005 | Enroll / TB-1 | S | AV-EXT, AV-END | Replay enrollment challenge or copy enrollment material to another machine | Single-use nonce bound to subject+pubkey; TPM non-exportable key; admin approval (DEVICE-01/02) | L (M on non-TPM: software key copyable) | E04, `neg/enroll_material_copy` (planned) |
| T-006 | F2 / TB-9 | S | AV-END | Software device key (no TPM) exfiltrated → impersonate device | Label `desktop_unattested`; policy can require `managed_desktop` (DEVICE-01, THREAT-03) | M | `neg/unattested_device_denied_high_class` (planned) |
| T-007 | F2 / TB-17 | T | AV-FILE | Modified manifest/ciphertext/policy binding | AEAD + policy binding verified before plaintext release *(confirm OSS-01)*; fail closed (CRYPTO-01) | L | E07 |
| T-008 | F2 / TB-17 | I, S | AV-FILE | Manifest points KAS URL to attacker host → leak token/device proof/IP | Trusted KAS allowlist per tenant, pinned in client config; no request to unlisted host (CRYPTO-01) | L | `neg/container_untrusted_kas_url_no_network` (planned) |
| T-009 | F2 / TB-17 | D | AV-FILE | Oversized/deeply nested manifest crashes or hangs viewer | Bounded sizes, version bounds, fuzzing (CRYPTO-01, QA-02) | L | `fuzz/manifest_parser` (planned) |
| T-010 | F2 / TB-9 | T | AV-ADM, AV-EXT | Denied open causes deletion/corruption ("self-destruct") | Viewer opens container read-only; no write path on deny; prohibited by THREAT-04 rule AR-1 (DESKTOP-04) | L | `neg/denied_open_hash_unchanged` (planned), E02 |
| T-011 | F2 / TB-9 | I | AV-INS, AV-GST | Screenshot / screen recording / remote desktop capture | Capture exclusion API on Windows *(confirm OSS-03)*, MDM policies, watermark; published pass/fail matrix (VIEW-04, WATER-01/04) | H (accepted, R-002/R-004) | E15 |
| T-012 | F2, F5 / TB-9 | I | AV-INS, AV-GST | Physical camera photo of screen | Dynamic watermark for attribution only; optional camera deterrence with consent (WATER-01/02) | H (accepted) | E16 |
| T-013 | F2 / TB-9 | I | AV-END | Malware reads plaintext from process memory/GPU/clipboard | Out of scope to prevent; managed tier requires EDR/MDM; minimise buffers, clipboard/print disabled by policy (VIEW-03, WATER-04) | H (accepted, R-003) | `forensic/memory_residue` (planned, VIEW-03) |
| T-014 | F2 / TB-9 | I | AV-END, AV-OPR (forensic) | Plaintext residue in temp files, swap, crash dumps, thumbnails | No temp files by default, crash dump redaction, thumbnail handler off (VIEW-03, DESKTOP-03) | M | `forensic/disk_residue_after_close` (planned) |
| T-015 | F3 / TB-3 | E | AV-INS | Revoked user keeps decrypting via cached DEK or long lease | Lease TTL bound, no persistent key cache, KAS checks revocation epoch (POLICY-04, DESKTOP-03) | M (exposure ≤ lease TTL; plaintext on screen not recallable) | E05 |
| T-016 | F3 / TB-3 | E | AV-INS | Offline viewer never receives revoke push | Lease TTL forces renew; no offline grace beyond TTL unless policy explicitly allows offline (POLICY-04) | M | `neg/offline_viewer_lease_expiry` (planned), E05 |
| T-017 | F3 / TB-3 | D→E | AV-EXT | KAS or PDP unavailable ⇒ fail-open | Fail closed: no new decrypt authorization when PDP/KAS unavailable (POLICY-03, QA-04) | L | E06 |
| T-018 | F6 / TB-2 | T | AV-ADM (2 admins racing) | Concurrent policy edits lose a revoke | Optimistic concurrency (If-Match policy version), transaction + outbox (DATA-03) | L | `neg/concurrent_policy_lost_update` (planned) |
| T-019 | F6 / TB-2 | E | AV-TEN, AV-ADM | Client-supplied role/policy/tenant header overrides server decision | Tenant and roles derived from verified membership only (POLICY-02, DATA-02) | L | `neg/client_supplied_role_ignored` (planned) |
| T-020 | All / TB-11 | I | AV-TEN | Cross-tenant IDOR on assets, jobs, audit, search, cursors | Tenant-scoped FKs, RLS non-bypass role, tenant-bound cursors, generic not-found (DATA-01/02, API-01) | L | E08, `neg/two_tenant_every_route` (planned, DATA-02) |
| T-021 | F2 / TB-4 / TB-11 | E | AV-TEN | Tenant A's lease used to unwrap tenant B DEK in shared KAS | KEK per tenant; KAS checks lease tenant == key-access-object tenant; KMS key policy per tenant (CRYPTO-03) | L | `neg/cross_tenant_unwrap` (planned, CRYPTO-03) |
| T-022 | F4 / TB-5 | I, T | AV-TEN | Mint signed URL for foreign object or path traversal in object key | Opaque server-generated keys, per-object scope, short TTL (STORAGE-02) | L | `neg/foreign_signed_url` (planned), E08 |
| T-023 | POOL search / TB-11 | I | AV-TEN, AV-INS | Leakage via search snippets, facets, counts of unauthorized assets | Authorization filter before scoring/aggregation; metadata-only default (POOL-03) | L | E08, `neg/search_facet_count_leak` (planned) |
| T-024 | F4 / TB-6 | E | AV-FILE | Parser RCE in worker → pivot to control plane/KAS/other tenants | Non-root, no network, seccomp, per-job credentials, one tenant per worker instance (INGEST-02) | M (parser 0-day) | `neg/worker_no_egress` (planned), `neg/worker_cross_tenant_scratch` (planned) |
| T-025 | F4 / TB-6 | D | AV-FILE, AV-DOS | Zip bomb / decompression / pathological PDF exhausts shared resources | CPU/mem/disk/time limits, separate pool from control plane, quotas (INGEST-02, STORAGE-01) | L | `neg/zip_bomb_isolated` (planned) |
| T-026 | F4 / TB-6 | T | AV-TEN | Malware published as clean; scanner outage silently passes | Quarantine until scan; scanner outage fails closed in required mode; scanner version recorded (INGEST-03) | M (AV signature gaps) | E10 |
| T-027 | F4 | R, I | AV-TEN, provider sales | Opaque upload presented as "scanned" or "indexed" | `scan_status=not_scanned_opaque` server-set; UI copy bound to field (INGEST-01, THREAT-03) | L | E11 |
| T-028 | F4 / TB-6 | T | AV-DOS, faults | Worker crash/duplicate delivery publishes twice or half-published version | Outbox leases, idempotency, exactly-once by version key (INGEST-04, STORAGE-03) | L | E12 |
| T-029 | F4 | I | AV-OPR | Trusted-ingest plaintext visible to provider | Disclosed boundary; tenant opt-in; worker access audited; no operator shell into workers (INGEST-01, OPS-04) | M (inherent) | `neg/operator_no_worker_exec` (planned) |
| T-030 | F5 / TB-12 | S | AV-GST | Forwarded invitation redeemed by another person | Token bound to verified identity, single use, MFA (ROOM-02) | L | E09 |
| T-031 | F5 / TB-12 | I | AV-GST | Guest reads other guests' private Q&A or unpublished drafts | Per-thread ACL; only published versions visible (ROOM-01/04) | L | E18, `neg/guest_draft_hidden` (planned) |
| T-032 | F5 / TB-12 | I | AV-GST | Guest downloads original file or text layer from browser | Serve bitmaps only unless policy allows; no original URL exposure (ROOM-03) | M (screenshots remain) | `neg/guest_no_original_fetch` (planned) |
| T-033 | F5 / TB-12 | E | AV-GST | Revoked guest continues fetching new pages | Per-page lease check (ROOM-03, POLICY-04) | L | `neg/revoked_guest_next_page` (planned) |
| T-034 | F5 / TB-12 | T | AV-GST | XSS/CSRF in Q&A or file names → steal admin session | Output encoding, CSP, SameSite + CSRF tokens (ROOM-04, QA-02) | L | `neg/qa_xss_payloads` (planned) |
| T-035 | F5 | R | provider (UI copy, sales) | Browser view advertised as screenshot-proof | Tier label, forbidden-claims lint (ROOM-03, THREAT-03) | L | `neg/forbidden_claims_lint` (planned) |
| T-036 | IdP / TB-10 | S | AV-EXT | Token with wrong issuer/audience, expired, callback replay, mix-up | Full OIDC validation, PKCE, state, nonce (IAM-01) | L | `neg/oidc_wrong_iss_aud_exp_replay` (planned, IAM-01 AC) |
| T-037 | IAM / TB-10 | S | AV-END | Stolen refresh token reused | Rotation + reuse detection revokes family; OS vault storage (IAM-03) | M (window until reuse) | `neg/old_refresh_token_rejected` (planned, IAM-03 AC) |
| T-038 | IAM / TB-10 | E | AV-TEN, AV-EXT | Federated IdP group/domain claim grants admin | Explicit group mapping, untrusted domain cannot map to admin (IAM-04) | L | `neg/untrusted_group_no_admin` (planned) |
| T-039 | IAM | S | AV-EXT | TOTP brute force/replay; recovery-code abuse | Rate limit, used-code cache per period, WebAuthn for admins (IAM-02) | L | `neg/totp_replay_and_rate` (planned, IAM-02 AC) |
| T-040 | Device approve / TB-1 | E | AV-ADM, AV-END | Compromised admin session approves attacker device | Step-up WebAuthn on `/devices/{id}/approve`; notify device owner; optional dual approval for high-class tenants (DEVICE-02, IAM-02) | M | `neg/device_approve_without_stepup` (planned) |
| T-041 | Admin / TB-13 | E | AV-ADM | Tenant admin grants self access to everything, then deletes audit | Admin actions audited to sink admins cannot write/delete; audit deletion not an API (AUDIT-02) | M (admin is trusted for own tenant data) | `neg/admin_cannot_delete_audit` (planned) |
| T-042 | Admin / TB-13 | T, D | AV-ADM | Rogue admin purges tenant data or deletes KEK (crypto-shred) | Dual approval + delay + legal hold check for purge/KEK deletion (CRYPTO-04, DATA-04, abuse-and-recovery §3) | L | `neg/kek_delete_single_approver` (planned) |
| T-043 | Ops / TB-13 | I | AV-OPR | Provider operator reads tenant content via DB/KMS/KAS admin | Content never in DB; KMS unwrap only by KAS identity; support grants explicit, audited, time-boxed (ADMIN-04, OPS-04, CRYPTO-03) | M (SaaS operator with KMS admin + KAS host is ultimately trusted; BYOK reduces) | `neg/support_no_content_default` (planned, ADMIN-04 AC) |
| T-044 | Ops / TB-13 | R | AV-OPR | Operator actions not attributable | Personal accounts only, JIT, session logging to sink (OPS-04) | L | break-glass drill (OPS-04 AC) |
| T-045 | Audit / TB-7 | R | AV-ADM, AV-OPR | Privileged change succeeds while audit unavailable | Mandatory audit: privileged mutations fail if outbox/sink unavailable (AUDIT-02) | L | `neg/privileged_change_audit_down_fails` (planned, AUDIT-02 AC) |
| T-046 | Audit / TB-7 | I | any | Secrets/plaintext/filenames in logs, telemetry, diagnostics | Closed audit schema (exists), redaction fixtures, diagnostics redaction (AUDIT-01, ADMIN-04, OPS-01) | L | `contracts_test.go` (exists), `neg/log_redaction_fixtures` (planned) |
| T-047 | Audit / TB-11 | I | AV-TEN | Tenant A reads tenant B audit via SIEM export or cursor | Tenant-bound export and cursors (AUDIT-03) | L | E08 |
| T-048 | F7 / TB-15 | E | AV-OPR, fault | Restore resurrects revoked grant/device/deleted data | Revocation journal replay before serving; restore not exposed until consistent (DATA-04, OPS-02, CRYPTO-04) | L | E13 |
| T-049 | F7 / TB-15 | I | AV-OPR, AV-EXT | Backup theft gives data + keys together | KEK backup separate custody, backups encrypted, immutable, access audited (OPS-02, CRYPTO-04) | L | `neg/backup_without_kek_unreadable` (planned) |
| T-050 | Supply / TB-14 | T | AV-SUP | Tampered installer/update or downgrade to vulnerable version | Signed artifacts, version floor, update signature verification in client (SUPPLY-02, DESKTOP-02) | L | E14 |
| T-051 | Supply / TB-14 | T | AV-SUP | Compromised dependency/action/base image | Pinned digests/SHAs, go.sum, SBOM, SCA, gitleaks, review (SUPPLY-01, FOUND-03) | M | `govulncheck` in `make ci` (exists), SUPPLY-04 simulated vuln drill |
| T-052 | Supply / TB-14 | E | AV-SUP | Release signing key stolen | HSM/keyless signing from CI only, dual control on key ops, trust revocation procedure (SUPPLY-02/04) | M | SUPPLY-04 drill |
| T-053 | Supply | T | AV-SUP | Upstream (OpenTDF) semantic flaw, e.g. revocation not enforced at KAS | Qualification before use, adapter boundary, own negative tests (OSS-01/02) | M | OSS-02 report |
| T-054 | Desktop / TB-8 | E | AV-FILE, AV-EXT | Rendered document or remote content invokes privileged Tauri command | Command allowlist, CSP, no remote scripts, documents rendered outside privileged webview (DESKTOP-01, VIEW-01) | L | `neg/webview_cannot_call_native` (planned, DESKTOP-01 AC) |
| T-055 | Viewer / TB-9 | E | AV-FILE | Malicious PDF/Office runs script, macro, external link | Scripts/macros/links disabled, sandboxed parser, no network (VIEW-01/02) | M | `neg/malicious_pdf_no_exec_no_net` (planned, VIEW-01 AC) |
| T-056 | DESKTOP-02 / TB-9 | T | AV-EXT | Path injection/UNC path in file association triggers SMB credential leak or overwrite | Canonicalise path, refuse UNC/device paths by default, read-only open (DESKTOP-02) | L | `neg/file_assoc_malformed_paths` (planned) |
| T-057 | API-04 / TB-16 | I, E | AV-TEN | Webhook/connector SSRF to metadata service or internal network; DNS rebinding | Egress policy, resolve-and-pin, block private ranges (API-03/04) | L | `neg/webhook_private_target_and_rebind` (planned, API-04 AC) |
| T-058 | API-02 | S | AV-TEN | Service-account token replay across tenants; replayed writes | Tenant-bound scoped tokens, idempotency keys scoped to tenant+actor+op (API-02) | L | `neg/service_account_cross_tenant` (planned, API-02 AC) |
| T-059 | API-03 | E | AV-TEN | Connector credentials broader than read-only; kept after disconnect | Read-only scope check, delete on disconnect (API-03) | L | `neg/connector_disconnect_revokes` (planned) |
| T-060 | Billing / ADMIN-03 | T, D | AV-EXT | Forged/duplicated billing webhook; quota hit deletes or exposes data | Signature verification, idempotent events; quota blocks writes only, never deletes (ADMIN-03) | L | E19, `neg/quota_exceeded_no_delete` (planned) |
| T-061 | All / TB-1 | D | AV-DOS | Volumetric/algorithmic flood of API, KAS rewrap, render | Per-tenant and per-subject rate limits, render quotas, KAS separate capacity (OPS-01, QA-03) | M | `perf/rate_limit_kas_rewrap` (planned, QA-03) |
| T-062 | SaaS / TB-11 | D | AV-TEN | Noisy neighbour starves other tenants (queue, storage, workers) | Per-tenant quotas and fair scheduling (ADMIN-03, INGEST-04) | M | `perf/noisy_tenant_isolation` (planned) |
| T-063 | Recovery / DEVICE-04 | E | AV-EXT, AV-ADM | Social-engineered "lost device" recovery used as bypass | Separate custodians, quorum, delay + owner notification, no global bypass (DEVICE-04, abuse-and-recovery §5) | M | E17, `neg/recovery_single_custodian` (planned) |
| T-064 | Break-glass / TB-13 | E | AV-OPR | Break-glass account used routinely | Sealed creds, dual approval, alerting, mandatory post-review (OPS-04, abuse-and-recovery §4) | L | OPS-04 break-glass drill |
| T-065 | Clock / TB-3 | T | fault, AV-END | Clock skew extends lease or rejects valid ones; client clock rewound | Server-time validation only; bounded skew; desktop never trusts local clock for expiry (POLICY-04, QA-04) | L | `fail/clock_skew` (planned, QA-04) |
| T-066 | Watermark | I | AV-INS | Watermark removed/cropped; pseudonym re-identifies to wrong person | Varying position, documented limits; mapping in protected store (WATER-01) | M | E16 |
| T-067 | Camera deterrence | I (privacy) | provider | Camera feature records or identifies people | Local-only, consent, no recording/biometrics by default (WATER-02/03, AUDIT-04) | L | `neg/camera_no_frames_leave_device` (planned) |
| T-068 | Tenancy / AI | I | provider | Customer data used for training or pooled across tenants | Prohibited by product contract; no such pipeline; privacy inventory (AUDIT-04) | L | AUDIT-04 data inventory review |
| T-069 | On-prem / E20 | I | AV-OPR (provider) | Hidden telemetry or licence check leaks metadata from isolated install | No external calls; egress-deny install test (INFRA-03) | L | E20 |
| T-070 | Upgrade / INFRA-04 | T | fault | Failed migration leaves policy inconsistent (fail-open) | Expand/contract, backup prerequisite, rollback drill (INFRA-04) | L | INFRA-04 drill |
| T-071 | F1 / TB-8, TB-1 | T, I | AV-END, AV-EXT | Webview content or tampered response substitutes KAS public key or policy, so the file is wrapped to an attacker-controlled key | Native core (not webview) selects policy; KAS public key verified against tenant trusted-KAS config pinned in client (CRYPTO-01, DESKTOP-01) | L (M if endpoint already compromised) | `neg/protect_rejects_untrusted_kas_key` (planned) |
| T-072 | F1 / TB-9 | T, D | fault, AV-END | Crash or disk-full during protect corrupts the source or leaves a partial `.blackbox` that looks valid | Write temp + fsync + atomic rename, source never modified, partial output removed, manifest integrity covers full payload (CRYPTO-02) | L | `neg/protect_crash_atomic_output` (planned), E01 |

Coverage check: every flow F1–F7 and every TB-1..TB-17 appears at least once; every adversary in §2.1 appears at least once.

### 2.3 Out of scope / accepted by design
- Recall of plaintext already rendered (R-001), physical camera (R-002), fully compromised endpoint (R-003).
- A tenant admin reading their own tenant's content: the admin is the data controller; we only guarantee attribution (audit) and dual approval for destructive acts.
- SaaS provider holding both KMS admin and KAS host can, with collusion, decrypt. Mitigation is BYOK/on-prem + OPS-04 + audit, not cryptographic impossibility (R-014).

## 3. Assurance tiers (THREAT-03)
See `docs/security/assurance-tiers.md`. Summary: `assurance_tier` ∈ {`managed_desktop`, `desktop_unattested`, `browser_guest`, `server_rendered`, `encrypted_export`, `unprotected_export`}, server-computed, present on every view session, export and audit event.

## 4. Abuse and recovery (THREAT-04)
See `docs/security/abuse-and-recovery.md`. Rule AR-1: no code path may modify, delete, or re-encrypt a local or stored object as a consequence of a denied or failed open.

## 5. Maintenance
Any task that adds a trust boundary or asset updates §1.3/§1.4 and adds STRIDE rows in the same PR. Rows flagged `(planned)` move to an exact test path when the test lands, mirrored in `docs/work/traceability.md`.

---
## Scope expansion (2026-11-29, master directive)
The directive widens BLACKBOX from a file vault to secure infrastructure for secrets, devices and AI agents. New assets and adversaries, not yet analysed to the depth of the sections above:
- **New assets:**
  - remote-control sessions (terminal, GUI, screenshots, files)
  - agent identities and their workspaces
  - vault secrets (API keys, OAuth tokens, SSH keys, certificates)
  - approval capabilities
  - device keys (mobile, desktop)
  - the revocation ledger and its MAC key
  - update-signing keys
- **New adversaries:**
  - **A compromised relay or cloud:** may observe, drop, reorder and inject (E2EE must hold).
  - **A prompt-injected agent:** obeys malicious content; must be contained by OS sandboxing and brokers, not by the model.
  - **A malicious update distributor:** a critical threat, since the desktop agent has broad host access.
  - **A same-user local process:** can read local secret stores.
  - **An external model provider:** sees whatever the agent sends it.
  - **An operator who restores backups:** handled by the revocation authority, except a joint DB+ledger rollback.
- Boundaries: `trust-boundaries.md`. Invariants: `security-invariants.md`. Residual risks: `residual-risks.md`. Each new track (E2EE, VAULT, AGENT/SANDBOX) adds its own threat table; those tables must be merged here before its gate.
