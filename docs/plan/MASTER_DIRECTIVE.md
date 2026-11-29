# BLACKBOX — Master Engineering & Security Directive

Status: **governing document**, issued by the product owner on 2026-11-29. It takes precedence over
`BLACKBOX_CLAUDE_ENGINEERING_MASTER_PLAN.md` wherever they conflict; the master plan remains the
task catalogue for the original 23 packages. The text below is a faithful English rendering of the
owner's Hebrew directive (sections and numbering preserved).

## 1. Immediate decisions on existing work
- Gitleaks finding: **option 1 approved**: rewrite the history of the draft branch that holds the fake
  test token. Conditions:
  - Independently verify the value is fake.
  - Verify the branch is unmerged and nothing depends on its history.
  - Keep every legitimate change.
  - Use force-with-lease only.
  - Verify the value is not reachable through other scanned refs.
  - Re-run the secret scan over all relevant history.
  - Never weaken gitleaks, add broad exclusions, or change security policy to make CI pass.
  - If the value could be real, treat it as exposed and revoke it. A history rewrite does not undo an exposure.
- Proposed integration order:
  1. #5 DATA-03
  2. #7 DATA-04
  3. #8 Data Pool
  4. #9 OpenTDF
  5. #6 Desktop, once complete

  This is a dependency order, **not** authorization for unconditional or automatic merging. Verify the
  real dependency graph and update the order where needed.
- Every PR passes CI, integration tests, regression tests, and review proportional to its risk. Never
  bypass human-review requirements, branch protection, or security approvals.
- Parallel tracks continue while a merge is blocked.

## 2. Product vision
BLACKBOX is secure infrastructure for managing information, secrets, permissions, computers and AI
agents, with remote work from anywhere. It comprises:
- iOS and Android apps.
- macOS, Windows and Linux desktop apps.
- Secure connection to personal and corporate computers.
- Control of Claude Code, Codex and other agents: create, manage and resume agent sessions.
- Controlled access to terminal, files, programs and GUI.
- E2EE screenshots and file transfer.
- A document/information vault.
- A secrets vault (API keys, OAuth tokens, certificates).
- External integrations.
- Mobile approval of sensitive actions.
- Data Pools and secure data rooms.
- User, organisation, device and permission management.
- Audit, revocation, recovery and kill switch.
- Self-hosting for enterprise customers.

The architecture must allow extension without replacing the core security mechanisms.

## 3. Non-negotiable security principles
Zero Trust · Defense in Depth · Least Privilege · Secure by Default · Fail Closed · Separation of
Duties · Explicit Authorization · Cryptographic Device Identity · Minimized TCB · Verifiable Security
Guarantees.
- Never rely on an AI model obeying security instructions.
- Never rely on frontend-only authorization checks.
- Never rely on a single layer of defence for a critical operation.
- Do not invent cryptographic algorithms where established protocols and implementations exist.
- Never present a capability as completely secure. State the threat model, protection boundaries and
  residual risk.

## 4. Target architecture
- **Mobile client:**
  - user authentication and cryptographic device identity (hardware-backed keys where available)
  - trusted-device management
  - encrypted task submission
  - viewing results, files and screenshots
  - signing approvals
  - revoking access and devices; kill switch
- **Cloud control plane:**
  - accounts, organisations, subscriptions and devices
  - routing of encrypted messages
  - queues and push notifications
  - minimal operational metadata
  - session coordination

  The relay must **not** be able to decrypt E2EE content. Separate the control plane from the data
  plane, and document every cloud component that can actually decrypt or release keys.
- **Desktop Security Supervisor** (multi-platform, preferably Rust):
  - authenticates remote devices and establishes encrypted channels
  - manages sessions and processes, and launches brokers
  - enforces policy and revocation
  - handles security events

  Minimal attack surface and privileges.
- **Agent runtime:** agents run outside the trust boundary of the security components. Each agent has its
  own identity, a defined workspace and minimal permissions. It cannot widen its permissions, change
  security policy, or approve its own requests.
- **Brokers:** Secrets, Filesystem, Terminal, Network, Computer-Control, Screenshot and Approval. Isolation must
  stop an agent from bypassing a broker through direct resource access.

## 5. E2EE and identity
Design and document a full mobile↔desktop E2EE protocol:
- **Session establishment:** authenticated key exchange, forward secrecy, replay protection, device-identity
  verification, QR-verified pairing.
- **Keys:** per-session and per-purpose key separation, rotation, device revocation.
- **Attack resistance:** no key substitution by a malicious relay, no downgrade, safe disconnect and reconnect.
- **Payloads:** encryption of files, screenshots, terminal output and messages.
- **Limits and storage:** message and queue size limits, and encryption of sensitive data at rest.

Pick an existing protocol and a suitably licensed implementation after a comparative review. TLS is not
E2EE. Separately document the trust boundary with external model providers: data sent to Claude, Codex
or another cloud service may be visible to that provider.

## 6. Secrets vault (track VAULT)
- **Supported secrets:** API keys, OAuth access and refresh tokens, DB credentials, SSH credentials, certificates,
  service accounts, encryption keys.
- **Lifecycle and access:** versioning, rotation, revocation, expiry, scoped access, machine identity, audit,
  tenant isolation.
- **Candidates:** evaluate OpenBao for the managed enterprise vault. Locally, evaluate macOS Keychain, Windows
  DPAPI/CNG, and Linux Secret Service/TPM per the threat model. Do not assume local stores isolate against a
  process running as the same user.
- Separate secret **storage** from secret **use**.
- **Mandatory order of preference:**
  1. brokered action (the secret is never handed over)
  2. ephemeral, scoped credential
  3. raw secret, only when there is no alternative and under explicit policy
- **Where secrets must never appear:** in an AI model's context by default, or in logs, chat history,
  terminal output, crash reports or metadata.
- Prevent brokers from becoming confused deputies.

## 7. Agent isolation and computer control
- **macOS:** App Sandbox, TCC, ScreenCaptureKit, Accessibility, Keychain, Virtualization.framework,
  user/process separation.
- **Windows:** AppContainer, restricted tokens, Job Objects, Windows Graphics Capture, UI Automation, DPAPI,
  TPM, Hyper-V.
- **Linux:** namespaces, seccomp, Bubblewrap, AppArmor, SELinux, gVisor, PipeWire, Wayland portals.

Job Objects, GUI permissions or a plain container are not complete isolation on their own.

Modes:
- **Protected Workspace** (default): only the assigned folders, services and tools.
- **Interactive Desktop:** controlled screen/GUI access with OS permissions and user approval.
- **Unrestricted Access:** explicit consent, risk disclosure and logging. Never presented as having
  Protected-Workspace guarantees.

Never bypass OS security to fake cross-platform uniformity.

## 8. Action approval
Capability-based authorization. Each sensitive approval is cryptographically bound to:
- user, device, agent, session and task
- the exact action, its parameters and its target
- policy version
- expiry, nonce and allowed use count

Prevent replay, post-approval parameter changes, and reuse for another action. Re-check authorization at
execution time. Define explicit policy for races between approval, execution and revocation.

Sensitive actions: data deletion, secret disclosure, permission changes, external sharing, production
deployment, system-setting changes, sensitive file transfer, payments, software installation, enabling
unrestricted access.

## 9. Existing findings
- **DATA-03:**
  - Keep every protection.
  - Extend tests: irreversible revocation where that is the policy; no reinstatement of revoked devices or
    members; quarantine; SECURITY DEFINER; search_path; transaction-bound scopes; outbox replay;
    idempotency; lease expiry; concurrent policy updates.
  - Human review of privileged functions.
- **DATA-04:**
  - A 60-second window in which some restores go undetected is **not sufficient** as an immediate
    revocation guarantee.
  - Research an independent trust anchor outside the main DB: a monotonic security epoch, an external
    checkpoint, an independent revocation authority, signed freshness attestations, WORM storage, or
    KMS/HSM-backed signing.
  - Define behaviour when the anchor is unavailable. Sensitive actions and key release fail closed without
    sufficient freshness proof.
  - Test explicitly: same-disk snapshot restore, `pg_restore` to the same DB, partial restore, ledger
    rollback, combined DB+ledger rollback, network partition, wrong system clock, production clone, and
    revocation/restore/key-release races.
  - Never claim full-rollback protection when every anchor can be restored together.
  - Complete a multi-tenant purge scheduler with safety, idempotency and documentation.
- **OpenTDF:**
  - Continue, but it is not production-ready.
  - Mandatory: TLS, PKCE, replace the demo JSON grants, wire to `bb.access_allowed` and revocation, no
    direct-KAS bypass, policy-binding verification, tenant-isolation tests, KAS/gateway privilege
    separation, HA, KMS/HSM design, independent crypto review, licence/patent review.
  - Evaluate RSA-OAEP-SHA1 and alternatives against upstream compatibility. Make no non-standard crypto
    change just to clear a finding.
  - Revocation prevents future key release but cannot recall keys or data already delivered. A lease
    alone does not revoke a copied key.
- **Data Pool:**
  - Step-up MFA; guest revocation API; expiring, single-use invitations; rate limiting.
  - File upload and secure viewing.
  - Tenant and metadata isolation, audit, retention, and wiring to DATA-04.
  - Review `pool.redeem_invitation` and every privileged function.
  - Clean rebase, with no path that bypasses the new revocation mechanism.
- **Desktop:**
  - Complete the E2E encrypt/decrypt path.
  - CI matrix: macOS, Windows, Linux; supported architectures; clean install, update, uninstall; crash
    recovery; secure storage; device revocation; E2EE; file and screenshot transfer; permission enforcement.
  - Compilation alone is not OS support.

## 10. Prompt injection
Treat every website, file, document, terminal output, screenshot and API response as untrusted.
Separate content from authority. Defences must hold even when the agent obeys a malicious instruction.

Test attempts to:
- access secrets
- bypass a broker
- exfiltrate to an unapproved destination
- escalate privileges
- change policy
- use an unassigned tool
- reuse an approval
- cross workspaces or tenants

Another model is never the only layer of defence.

## 11. Audit, recovery, kill switch
- **Event log contents:** user and device identity, agent identity, action, authorization decision, user approval,
  policy version, result, revocations, permission changes, restore events.
- **Log protection:** no raw secrets in the log. Protect it from modification, deletion and rollback with
  independent anchors per the threat model.
- **Kill switch can:**
  - stop an agent or a task
  - revoke a session or a device
  - revoke temporary credentials
  - block future actions
  - disconnect integrations
  - disable remote access
- Document actions that cannot be undone, and the kill switch's limits when the computer is offline.

## 12. Open-source research
- **Do not rebuild existing components without engineering justification.**
- **Projects to review:** OpenBao, Infisical, OpenTDF, Happy, OPA, Cedar, Keycloak, WireGuard, Headscale,
  Bubblewrap, gVisor, Tauri, RustCrypto, Noise implementations, TUF, Sigstore, Gitleaks.
- **Check for each:**
  - exact licence of the chosen version, and commercial fit
  - maintenance activity
  - architecture
  - CVEs and existing security audits
  - enterprise dependencies
  - integration cost
  - support for all three OSes
  - fit to our threat model
- **Selection rules:**
  - Never choose by GitHub stars.
  - No critical dependency before a code and licence review proportional to risk.

## 13. Supply chain
- **Dependencies:** pinning, SBOM, SCA.
- **Scanning and testing:** SAST, secret scanning, container scanning, fuzzing, mutation testing.
- **Releases and updates:** signed releases, build provenance, secure updates with rollback protection, code signing.
- **Repository and CI:** protected branches, least-privilege CI credentials.
- **Evaluation:** consider TUF and Sigstore.
- A malicious Desktop Agent update is a **critical** threat.

## 14. Tracks
| Track | Responsibility |
|---|---|
| DATA | data integrity, transactions, revocation |
| TDF | encryption, KAS, policy binding |
| POOL | Data Pools, investor rooms |
| DESKTOP | macOS, Windows, Linux |
| E2EE | secure transport, device pairing |
| VAULT | secrets management |
| AGENT | agent runtime, Claude, Codex |
| SANDBOX | process isolation |
| POLICY | authorization, capabilities |
| COMPUTER | screenshots, GUI, files, terminal |
| MOBILE | iOS, Android |
| AUDIT | logging, recovery, kill switch |
| SUPPLY | supply-chain security |
| SEC | threat modelling, independent review |
| QA | integration, adversarial testing |

Not all tracks open at once. Set dependencies, ownership, priority and acceptance criteria. Use a
separate worktree per track where appropriate, each with an up-to-date work document.

## 15. Mandatory method (per task)
1. Understand the requirement and threat model.
2. Inspect existing code.
3. Research existing solutions.
4. Define security invariants.
5. Define acceptance criteria.
6. Write positive and negative tests.
7. Implement.
8. Run the tests.
9. Review critically.
10. Mutation or adversarial testing as appropriate.
11. Fix the findings.
12. Run regression tests.
13. Document limitations.
14. Commit.
15. Update the dependency graph.

Rules:
- Before rewriting anything, check existing worktrees, commits, branches and work documents.
- No mocks to prove critical capabilities when real components can be tested.
- Never report a test as passed unless it was actually run.
- Say when you rely on another agent's report.

## 16. Statuses
NOT_STARTED · RESEARCHED · DESIGNED · IMPLEMENTED · UNIT_TESTED · INTEGRATION_TESTED ·
ADVERSARIAL_TESTED · AI_REVIEWED · HUMAN_REVIEWED · SECURITY_APPROVED · PRODUCTION_READY · BLOCKED.
Do not skip relevant stages. AI_REVIEWED ≠ HUMAN_REVIEWED. INTEGRATION_TESTED ≠ PRODUCTION_READY.

## 17. Central documentation
Create or update:
- `docs/architecture/master-architecture.md`
- security:
  - `docs/security/threat-model.md`, `trust-boundaries.md`, `security-invariants.md`
  - `e2ee-protocol.md`, `secrets-architecture.md`, `agent-isolation.md`, `computer-control.md`
  - `revocation-recovery.md`, `supply-chain.md`, `residual-risks.md`, `release-gates.md`
- work:
  - `docs/work/dependency-graph.md`, `master-roadmap.md`, `human-blockers.md`
  - `docs/work/workstreams/README.md`

The documents must reflect the real implementation, not only the desired architecture.

## 18. Autonomy
- **Continue independently** wherever no human approval is needed. Never halt all work because one track
  is blocked; pick the next task the graph allows.
- **Stop and ask** for:
  - security-policy changes
  - branch-protection changes or bypass
  - unapproved irreversible actions
  - use of production secrets
  - production infrastructure changes
  - spending
  - legal decisions
  - cryptographic approval
  - mandatory human review
  - significant privilege expansion
- Autonomy is never licence to bypass security controls.

## 19. Report format
1. What changed.
2. Commits and PRs.
3. Tests actually run.
4. Relevant raw results.
5. Security findings.
6. Findings fixed.
7. Findings open.
8. Limitations and assumptions.
9. State of each track.
10. Dependencies and blockers.
11. Next tasks.
12. Decisions needing a human.

Prefer measurable facts to marketing language.

## 20. Commercial-release threshold
Never declare production readiness before it is shown that:
- **Transport and identity:**
  - a compromised relay cannot decrypt E2EE
  - an unauthorised device cannot act
- **Isolation and secrets:**
  - an isolated agent cannot bypass its permissions
  - secrets are never exposed outside policy
- **Revocation and keys:**
  - revocation is not undone by a restore within the stated threat model
  - there is no unauthorised key-release path
- **Tenancy and approvals:**
  - there is no cross-tenant leakage
  - approvals cannot be reused
- **Updates and recovery:**
  - forged updates are rejected
  - recovery was actually tested
- **Platforms:** every supported OS passed integration and security tests.
- **Review and risk:**
  - an independent human security review was done
  - no unaddressed Critical or High finding remains
  - every residual risk is documented and accepted

## 21. Immediate task
1. Save this as the central directive.
2. Map the repo against the target architecture.
3. Delete or replace nothing without justification.
4. Handle gitleaks as approved.
5. Re-verify the PR dependency order.
6. Update the threat model and security invariants.
7. Build a full gap analysis.
8. Build a detailed task graph with acceptance criteria.
9. Continue active tracks.
10. Open new tracks as dependencies allow.
11. Continue research, implementation, tests and reviews autonomously.
12. Report with evidence on significant progress or a real blocker.

The goal is not to finish many tasks quickly. It is a system whose security guarantees can be proven,
maintained for years, and put before independent professional review.
