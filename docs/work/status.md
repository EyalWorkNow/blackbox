# Engineering status

Generated from `docs/plan/BLACKBOX_CLAUDE_ENGINEERING_MASTER_PLAN.md` (sha256 883b5659…), then maintained by hand.
Workflow states: NOT_STARTED, READY, IN_PROGRESS, BLOCKED.
Evidence levels (cumulative, product-owner directive 2026-11-29): IMPLEMENTED → LOCALLY_TESTED → INTEGRATION_TESTED → AI_REVIEWED → HUMAN_REVIEWED → VERIFIED → RELEASE_APPROVED.
AI review is never human review. A clean vulnerability scan is not evidence of security. VERIFIED requires HUMAN_REVIEWED for security-sensitive tasks.

> 2026-11-30 (workstream F): the status vocabulary is now NOT_IMPLEMENTED, PARTIALLY_IMPLEMENTED, IMPLEMENTED, UNIT_TESTED, INTEGRATION_TESTED, ADVERSARIAL_TESTED, AI_REVIEWED, HUMAN_REVIEWED, RELEASE_APPROVED (`AGENT_BRIEF_COMMON.md` round 2). Rows updated on that date carry levels re-run or read on that date; the per-product view is `docs/product/readiness.md`. Rows not mentioned there were not re-verified.

Packages: 23 · Tasks: 92

## FOUND — Repository and developer foundation
Roles: ARCH,OPS · Prerequisites: none

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| FOUND-01 | Inventory repository and upstream candidates | Fresh checkout inventory matches actual files. | LOCALLY_TESTED · AI_REVIEWED | FOUND-01.md |
| FOUND-02 | Bootstrap reproducible toolchain | Clean checkout builds without undocumented manual edits. | LOCALLY_TESTED · AI_REVIEWED (findings fixed) | FOUND-02.md |
| FOUND-03 | Establish CI and review | A deliberately failing check blocks merge. | INTEGRATION_TESTED (GitHub) · human approval impossible (OPEN-002) | FOUND-03.md |
| FOUND-04 | Define contracts and ADRs | Contract validation runs in CI. | LOCALLY_TESTED · AI_REVIEWED (findings fixed) | FOUND-04.md |

## THREAT — Threat model and security invariants
Roles: SEC,ARCH · Prerequisites: FOUND

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| THREAT-01 | Map assets and trust boundaries | Every asset has owner location retention and trust classification. | IMPLEMENTED (doc) · AI_AUTHORED; awaiting human SEC | THREAT-01.md |
| THREAT-02 | Analyze adversaries | Each threat has mitigation residual risk and test reference. | IMPLEMENTED (doc) · AI_AUTHORED; awaiting human SEC | THREAT-02.md |
| THREAT-03 | Define assurance tiers | UI and API cannot misrepresent tier. | IMPLEMENTED (doc) · AI_AUTHORED; acceptance needs API-01 enums | THREAT-03.md |
| THREAT-04 | Define abuse and recovery rules | Unauthorized attempts never cause permanent data loss. | IMPLEMENTED (doc) · AI_AUTHORED; awaiting human SEC | THREAT-04.md |

## OSS — Upstream qualification
Roles: SEC,ARCH,BE · Prerequisites: FOUND,THREAT

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| OSS-01 | Qualify OpenTDF | Record source references and run actual encrypt decrypt interoperability tests. | INTEGRATION_TESTED as recorded in OSS-01.md/TDF-GW.md (dev stack, Go SDK only; no cross-SDK interop; not re-run 2026-11-30) · merged #14/#24 | OSS-01.md, TDF-GW.md |
| OSS-02 | Prove policy and revocation | Document actual behavior and any adapter gap; reject if core invariants fail. | NOT_STARTED | — |
| OSS-03 | Qualify supporting components | SBOM and fit-gap matrix with pinned versions and alternatives. | IN_PROGRESS — storage+PG desk-qualified; identity/keys/desktop in progress | docs/oss/ |
| OSS-04 | Decide build versus buy | SEC approves algorithm and library selection before production work. | NOT_STARTED | — |

## DATA — Persistence and tenancy
Roles: BE,SEC · Prerequisites: FOUND,THREAT

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| DATA-01 | Design schema | ERD and migrations enforce tenant-scoped foreign keys. | INTEGRATION_TESTED (local+CI PG 18.7) · AI_REVIEWED r1 fixed · awaiting human SEC | DATA-01-02.md |
| DATA-02 | Enforce tenant scope | Two-tenant negative tests for every query and mutation. | INTEGRATION_TESTED (local+CI PG 18.7) · AI_REVIEWED r1 fixed · awaiting human SEC | DATA-01-02.md |
| DATA-03 | Implement transaction boundaries | Concurrent updates do not lose policy changes. | INTEGRATION_TESTED (local+CI PG 18.7) · AI_REVIEWED r1 fixed · awaiting human SEC | DATA-03.md |
| DATA-04 | Design deletion lifecycle | Legal hold blocks purge and restore does not resurrect revoked access. | ADVERSARIAL_TESTED (re-run 2026-11-30) · AI review rounds 1-2 recorded · joint rollback detected only by the anchor library, not wired in services · awaiting human SEC | DATA-04.md, DATA-05.md, ROLLBACK.md |

## IAM — Identity and sessions
Roles: BE,SEC · Prerequisites: DATA,OSS

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| IAM-01 | Integrate OIDC | Wrong issuer audience expired token and callback replay rejected. | NOT_STARTED | — |
| IAM-02 | Implement MFA | Repeated TOTP and recovery abuse tests pass. | NOT_STARTED | — |
| IAM-03 | Manage sessions | Stolen old refresh token cannot create new session. | NOT_STARTED | — |
| IAM-04 | Federate enterprise identity | Untrusted domain or group cannot grant administrator role. | NOT_STARTED | — |

## DEVICE — Device enrollment and network policy
Roles: DESK,SEC,BE · Prerequisites: IAM

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| DEVICE-01 | Generate device identity | Copied enrollment material fails challenge on another device. | NOT_STARTED | — |
| DEVICE-02 | Enroll and revoke | Revoked device cannot obtain new lease. | NOT_STARTED | — |
| DEVICE-03 | Enforce network constraints | Spoofed forwarded headers and NAT ambiguity do not bypass device proof. | NOT_STARTED | — |
| DEVICE-04 | Recover single-device deployment | Lost approved device recovery drill succeeds without global bypass. | NOT_STARTED | — |

## CRYPTO — Encryption and key lifecycle
Roles: SEC,BE,DESK · Prerequisites: OSS,DATA,IAM

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| CRYPTO-01 | Specify container profile | Malformed or modified container fails without network requests to arbitrary hosts. | ADVERSARIAL_TESTED for the profile validator (`TestMaliciousContainerRefusedBeforeNetwork`, 2026-11-30); profile `bbx-tdf3-v1` not SEC-approved | ADVERSARIAL.md, container-profile-bbx-tdf3-v1.md |
| CRYPTO-02 | Encrypt arbitrary bytes | Round-trip hashes match for empty binary Unicode and large fixtures. | NOT_STARTED | — |
| CRYPTO-03 | Implement key custody | Cross-tenant unwrap and unauthorized KMS calls fail. | NOT_STARTED | — |
| CRYPTO-04 | Implement rotation and recovery | Rotation and restore tests preserve authorized access without reviving revoked grants. | NOT_STARTED | — |

## POLICY — Authorization and KAS
Roles: BE,SEC · Prerequisites: DATA,IAM,DEVICE,CRYPTO

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| POLICY-01 | Define policy grammar | Truth table covers conflicts missing claims and inheritance. | NOT_STARTED | — |
| POLICY-02 | Implement decision endpoint | Client-supplied role or policy cannot override server. | NOT_STARTED | — |
| POLICY-03 | Bind KAS requests | Direct KAS call cannot bypass control plane. | INTEGRATION_TESTED (dev stack, demo step 10; a user's own valid capability works directly at KAS by design, ADR-0011) | TDF-GW.md |
| POLICY-04 | Revoke active access | Race tests measure exposure window; no claim of recalling plaintext. | NOT_STARTED | — |

## STORAGE — Encrypted object storage and upload
Roles: BE,OPS · Prerequisites: DATA,CRYPTO

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| STORAGE-01 | Implement multipart lifecycle | Interrupted uploads resume or clean up without orphan publication. | NOT_STARTED | — |
| STORAGE-02 | Separate object authorization | Foreign tenant URL minting and path manipulation fail. | NOT_STARTED | — |
| STORAGE-03 | Implement versioning | Concurrent upload and retry produce deterministic version state. | NOT_STARTED | — |
| STORAGE-04 | Implement storage reconciliation | Reconciliation never deletes referenced objects automatically. | NOT_STARTED | — |

## INGEST — Ingestion and hostile file processing
Roles: BE,SEC,OPS · Prerequisites: STORAGE,POLICY

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| INGEST-01 | Define ingestion modes | Opaque upload never claims malware scanned or content indexed. | NOT_STARTED | — |
| INGEST-02 | Isolate workers | Zip bomb and malicious document cannot exhaust shared control plane. | NOT_STARTED | — |
| INGEST-03 | Implement quarantine | Malware test fixture remains inaccessible; scanner outage fails closed for required mode. | NOT_STARTED | — |
| INGEST-04 | Implement job durability | Worker crash and duplicate delivery do not publish twice. | NOT_STARTED | — |

## DESKTOP — Native desktop application
Roles: DESK,SEC · Prerequisites: DEVICE,CRYPTO,POLICY

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| DESKTOP-01 | Build shell and IPC | Untrusted web content cannot call privileged native commands. | UNIT_TESTED (CI Windows/Linux/macOS, Tauri mock runtime) · merged #6/#19 | DESKTOP-01.md, DESKTOP.md |
| DESKTOP-02 | Implement file association | Malformed path and file association tests pass. | UNIT_TESTED (CI) · merged #6 | DESKTOP-02.md |
| DESKTOP-03 | Implement session lifecycle | No persistent plaintext or key cache by default; forensic checks documented. | INTEGRATION_TESTED on macOS (recorded by DESKTOP.md, not re-run) · CI forensic run on Windows (test-double helper) | DESKTOP-03.md, DESKTOP.md |
| DESKTOP-04 | Implement denial experience | Hash unchanged after denial and offline open. | UNIT_TESTED (CI) · merged #6 | DESKTOP-04.md |

## VIEW — Protected rendering and endpoint controls
Roles: DESK,SEC,QA · Prerequisites: DESKTOP,INGEST

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| VIEW-01 | Implement PDF image text viewers | Malicious fixture cannot execute or access network. | NOT_STARTED | — |
| VIEW-02 | Extend supported formats | Format matrix lists exact tested versions and limits. | NOT_STARTED | — |
| VIEW-03 | Control plaintext lifecycle | Forensic tests document residual traces and unsupported guarantees. | NOT_STARTED | — |
| VIEW-04 | Test capture controls | Publish actual pass/fail matrix rather than universal guarantee. | NOT_STARTED | — |

## WATER — Watermarking and optional physical-camera deterrence
Roles: DESK,FE,SEC · Prerequisites: VIEW

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| WATER-01 | Implement dynamic watermark | Captured test images can be attributed with documented limitations. | NOT_STARTED | — |
| WATER-02 | Evaluate camera detection | Measure false positives and false negatives across lighting and device conditions. | NOT_STARTED | — |
| WATER-03 | Implement privacy behavior | Camera disabled or unavailable follows explicit tenant policy. | NOT_STARTED | — |
| WATER-04 | Integrate endpoint DLP | Managed test device enforces supported policies; ciphertext copy remains allowed unless external DLP blocks it. | NOT_STARTED | — |

## POOL — Startup Data Pool
Roles: BE,FE,UX · Prerequisites: DATA,STORAGE,INGEST,POLICY

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| POOL-01 | Build workspace and catalog | User sees only authorized metadata and counts. | ADVERSARIAL_TESTED (re-run 2026-11-30) · merged #8 | POOL-01.md, POOL.md |
| POOL-02 | Build upload and version UX | Refresh and retry preserve state without duplicate assets. | PARTIALLY_IMPLEMENTED (2026-11-30, #38: protected ciphertext upload/download, INTEGRATION_TESTED) · purge of stored ciphertext in a running deployment NOT_IMPLEMENTED (no storage worker calls `Lifecycle.DeleteObject`) | POOL-UPLOAD.md |
| POOL-03 | Implement search | Search snippets facets and counts cannot leak foreign assets. | NOT_STARTED | — |
| POOL-04 | Implement lifecycle controls | Lifecycle tests include index cleanup and backup retention semantics. | NOT_STARTED | — |

## ROOM — Investor data rooms
Roles: BE,FE,UX · Prerequisites: POOL,IAM,POLICY

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| ROOM-01 | Build room templates | Only explicitly published versions visible to authorized guests. | INTEGRATION_TESTED (re-run 2026-11-30) · merged #8 | ROOM-01.md |
| ROOM-02 | Implement invitations | Forwarded link alone grants no access. | ADVERSARIAL_TESTED (re-run 2026-11-30, `TestPoolRedeemR1Adversarial`) · merged #8 | ROOM-02.md, POOL.md |
| ROOM-03 | Implement guest viewing | Browser never advertised as screenshot-proof; revoked guest cannot fetch new pages. | NOT_STARTED | — |
| ROOM-04 | Implement Q&A | Guests cannot read other guests' private threads. | INTEGRATION_TESTED (re-run 2026-11-30) · merged #8 | ROOM-04.md |

## API — Public API and integrations
Roles: BE,OPS · Prerequisites: POOL,ROOM

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| API-01 | Publish OpenAPI | Generated clients pass contract tests. | NOT_STARTED | — |
| API-02 | Implement service accounts | Cross-tenant tokens and replayed writes fail. | NOT_STARTED | — |
| API-03 | Implement connectors | Incremental sync deduplicates and disconnect revokes credentials. | NOT_STARTED | — |
| API-04 | Implement webhooks | Private network targets and DNS rebinding blocked by egress policy. | NOT_STARTED | — |

## ADMIN — Administration and product operations
Roles: FE,BE,UX · Prerequisites: POOL,ROOM,DEVICE,POLICY

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| ADMIN-01 | Build organization console | Every privileged UI action has negative API test. | NOT_STARTED | — |
| ADMIN-02 | Build onboarding | New tenant completes workflow without developer access. | NOT_STARTED | — |
| ADMIN-03 | Build entitlements | Quota or billing failure does not silently destroy or expose data. | NOT_STARTED | — |
| ADMIN-04 | Build support tools | Support staff cannot read content by default. | NOT_STARTED | — |

## AUDIT — Audit and privacy
Roles: SEC,BE,OPS · Prerequisites: IAM,POLICY,DATA

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| AUDIT-01 | Define event schema | Schema tests and redaction fixtures pass. | NOT_STARTED | — |
| AUDIT-02 | Implement durable audit | Privileged changes cannot succeed silently when mandatory audit unavailable. | ADVERSARIAL_TESTED for the Data Pool API and the KAS gateway (`TestAdversarialAuditUnavailable`, `TestAuditUnavailableWithholdsKeyRelease`); denials are not stored while the audit store is down (open) | ADVERSARIAL.md |
| AUDIT-03 | Implement reporting | Auditor reconstructs share open deny revoke sequence. | NOT_STARTED | — |
| AUDIT-04 | Define privacy controls | Privacy review and technical evidence complete; no certification claim. | NOT_STARTED | — |

## INFRA — Deployment profiles
Roles: OPS,SEC · Prerequisites: FOUND,OSS,DATA

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| INFRA-01 | Build local and staging environments | One documented command starts dependencies and smoke tests. | NOT_STARTED | — |
| INFRA-02 | Build SaaS infrastructure | Clean staging deployment from source passes smoke tests. | NOT_STARTED | — |
| INFRA-03 | Build on-prem package | Clean isolated install works without external telemetry. | NOT_STARTED | — |
| INFRA-04 | Build upgrade and rollback | Upgrade from supported prior version and rollback drill succeed. | NOT_STARTED | — |

## SUPPLY — Supply chain and release security
Roles: OPS,SEC · Prerequisites: FOUND,INFRA

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| SUPPLY-01 | Scan dependencies | Known critical/high findings block release until resolved. | NOT_STARTED | — |
| SUPPLY-02 | Sign artifacts | Tampered update and downgrade rejected. | NOT_STARTED | — |
| SUPPLY-03 | Harden runtime | Runtime security checks and configuration review pass. | NOT_STARTED | — |
| SUPPLY-04 | Document patch process | Simulated vulnerable dependency triggers tested patch workflow. | NOT_STARTED | — |

## QA — Verification and adversarial testing
Roles: QA,SEC · Prerequisites: API,ADMIN,AUDIT,WATER,INFRA,SUPPLY

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| QA-01 | Build end-to-end suite | No mocked trust boundary in release evidence. | NOT_STARTED | — |
| QA-02 | Build security suite | All security invariants traced to negative tests. | NOT_STARTED | — |
| QA-03 | Build performance suite | Approved SLO and resource budgets met without hidden errors. | NOT_STARTED | — |
| QA-04 | Build failure suite | Fail closed and recover without lost committed data. | NOT_STARTED | — |

## OPS — Reliability and recovery
Roles: OPS,SEC,QA · Prerequisites: INFRA,AUDIT,CRYPTO

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| OPS-01 | Define SLOs and telemetry | Dashboards and actionable alerts tested. | NOT_STARTED | — |
| OPS-02 | Implement backup and restore | Restore drill proves data integrity and policy consistency. | NOT_STARTED | — |
| OPS-03 | Implement incident runbooks | Tabletop and technical drills record decisions and evidence. | NOT_STARTED | — |
| OPS-04 | Implement operational access | Access review and break-glass drill pass. | NOT_STARTED | — |

## RELEASE — Production release and acceptance
Roles: ARCH,QA,SEC,OPS · Prerequisites: QA,OPS

| Task | Title | Acceptance | State | Evidence |
|---|---|---|---|---|
| RELEASE-01 | Run independent assessment | Findings remediated and retested; no unresolved critical/high issues. | NOT_STARTED | — |
| RELEASE-02 | Validate install and documentation | No undocumented developer intervention required. | NOT_STARTED | — |
| RELEASE-03 | Validate product acceptance | Signed evidence for every mandatory requirement. | NOT_STARTED | — |
| RELEASE-04 | Authorize release | Human CTO SEC QA and OPS approval recorded; no automatic production deployment. | NOT_STARTED | — |
