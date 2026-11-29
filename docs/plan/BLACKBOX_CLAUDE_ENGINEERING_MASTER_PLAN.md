# BLACKBOX --- Production Engineering Master Directive

**Audience:** Claude Code, engineering agents, CTO, security reviewers and implementation team.\
**Scope:** engineering only; no calendar estimates, sales activities or marketing.\
**Status:** proposed implementation specification, not evidence of a working or certified product.

## 0. Operating instructions for Claude

Treat this file as a living engineering contract. Inspect the actual repository before changing anything. Never assume a dependency, API, test, credential or deployment exists. If the repository is empty, initialize the foundation described below. If it is not empty, inventory existing behavior and preserve compatible working code. Never overwrite user changes. Do not deploy to production, destroy keys, rotate real credentials, migrate production data or purchase infrastructure without explicit authorization. Use synthetic fixtures and isolated environments. Do not claim a test passed unless you ran it and retained its output. A mock is not evidence of integration. Do not mark a feature complete merely because a UI exists. Do not invent upstream SDK methods; inspect pinned source and documentation. Record unresolved questions in `docs/decisions/open.md`; choose reversible defaults for nonblocking questions and stop only the affected workstream for security-critical ambiguity.

### Product contract

Build two products on a common security core: (A) persistent file protection using `.blackbox` encrypted containers and a managed desktop viewer; (B) Startup Data Pool, a private tenant-scoped document and dataset repository with investor data rooms, ingestion, catalog, controlled sharing and APIs. Data Pool means private company storage, not a cross-company data marketplace. No cross-tenant pooling, model training on customer data or secondary use is authorized. A future marketplace requires a separate product and legal decision.

Encryption supports arbitrary byte streams; protected viewing supports only explicitly tested formats. An unauthorized open in the official viewer displays a local cat illustration and a clear denial message; it never destroys a file. Copying ciphertext is not detectable universally and is not a security breach by itself. A revoked user cannot obtain new decryption authorization; plaintext already acquired cannot be recalled. Physical cameras, compromised endpoints and privileged insiders remain residual risks. IP is a supplementary condition, not identity. Support a single approved device policy with a separately controlled recovery path. TOTP uses a standard 30-second period, but phishing-resistant WebAuthn is preferred for privileged actions. Do not promise universal screenshot prevention, zero knowledge in server-side rendering mode, or compliance certification.

### Roles and approval boundaries

  --------------------------------------------------------------------------------------------------------
  Role                       Owns                                             Independent approval
  -------------------------- ------------------------------------------------ ----------------------------
  CTO/architect (ARCH)       boundaries, ADRs, contracts, dependency graph    release architecture

  Security lead (SEC)        threat model, crypto, IAM, incident controls     security-sensitive changes

  Backend engineer (BE)      policy, control API, storage, jobs               peer review

  Desktop engineer (DESK)    native client, device proof, viewer, installer   SEC for trust boundary

  Frontend engineer (FE)     admin, pool, guest portal, accessibility         QA and BE contract review

  Platform engineer (OPS)    infrastructure, CI, deployment, recovery         SEC for production access

  QA engineer (QA)           test design, evidence, release verification      independent release veto

  Product/UX engineer (UX)   workflows, error states, acceptance semantics    ARCH for scope changes
  --------------------------------------------------------------------------------------------------------

One human may hold several roles, but no author may independently approve their own security-sensitive change. Claude agents may propose changes and run tests; they do not substitute for independent human security approval. QA and SEC can block release. CTO signs only after evidence is complete.

### Agent execution protocol

Maintain `docs/work/status.md`, `docs/work/evidence/`, `docs/adr/`, `docs/security/threat-model.md` and `docs/release/gates.md`. Each task has ID, owner, dependencies, implementation, tests, evidence, risk and status. States: NOT_STARTED, READY, IN_PROGRESS, REVIEW, VERIFIED, BLOCKED. Select only tasks whose dependencies are verified. Before implementation write a small plan, list files to change, and identify affected invariants. After implementation run targeted tests, then relevant integration tests, inspect diff, record exact commands and results, and request review. Never silently relax a failing assertion. If blocked, record cause, reproduction, impact and next action; continue independent tasks. Parallel agents use isolated branches/worktrees and agreed contracts; no concurrent edits to migrations or shared schemas without coordination. Merge small changes via protected branches and CODEOWNERS. Keep an explicit traceability matrix from requirements to tasks to tests to release evidence.

### Architecture baseline (subject to ADR and proof)

Prefer a modular control-plane service in Go, PostgreSQL, S3-compatible object storage, OpenTDF as candidate KAS and format implementation, Keycloak for OIDC, OpenBao or customer KMS/HSM for keys, Tauri/Rust native viewer, React/TypeScript web interfaces, durable database outbox and workers. Do not introduce microservices without a justified trust or scaling boundary. Separate untrusted parsing workers from control plane and key service. Use TLS, workload identity, network isolation, no public database or KAS administration. Support SaaS multi-tenant and isolated on-prem profiles; prove each separately. Start with managed Windows for strongest endpoint controls; macOS/Linux are unsupported until their own matrix passes. Browser guest viewing is a weaker explicit policy tier.

``` text
Desktop / Admin / Guest portal / API clients
             | authenticated gateway
             v
 Control API -- policy decision -- identity provider
      |             |                  |
 PostgreSQL      KAS adapter ------ KMS/HSM
      |             |
 Outbox/jobs    encrypted object store
      |             |
 isolated ingestion/render workers
      |
 separate audit sink / SIEM
```

Repository proposal: `apps/desktop`, `apps/admin`, `apps/portal`, `services/control`, `services/worker`, `packages/contracts`, `packages/sdk`, `infra/helm`, `infra/terraform`, `tests/{unit,integration,e2e,security,performance}`, `docs/{adr,security,operations,work,release}`. Use generated API clients and schema checks. Keep upstream dependencies pinned and unmodified where feasible.

## Engineering backlog

Each work package below is mandatory unless explicitly removed by an approved scope ADR. Dependencies refer to work package IDs; tasks within a package are ordered. Each package must produce actual code, tests, operational documentation and evidence where applicable. No time estimates are implied.

## FOUND --- Repository and developer foundation

**Accountable roles:** ARCH,OPS. **Prerequisites:** none.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### FOUND-01 --- Inventory repository and upstream candidates

**Implementation objective:** Record current tree, build commands, existing tests, licenses and missing components.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for FOUND-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Record current tree, build commands, existing tests, licenses and missing components. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Fresh checkout inventory matches actual files.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/FOUND-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### FOUND-02 --- Bootstrap reproducible toolchain

**Implementation objective:** Pin Go Rust Node and container versions; add lockfiles and make targets for build lint test and local startup.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for FOUND-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Pin Go Rust Node and container versions; add lockfiles and make targets for build lint test and local startup. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Clean checkout builds without undocumented manual edits.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/FOUND-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### FOUND-03 --- Establish CI and review

**Implementation objective:** Configure protected branches CODEOWNERS isolated runners and required checks; document agent worktrees.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for FOUND-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Configure protected branches CODEOWNERS isolated runners and required checks; document agent worktrees. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** A deliberately failing check blocks merge.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/FOUND-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### FOUND-04 --- Define contracts and ADRs

**Implementation objective:** Create OpenAPI skeleton event schema error taxonomy and ADR template; record assumptions.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for FOUND-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Create OpenAPI skeleton event schema error taxonomy and ADR template; record assumptions. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Contract validation runs in CI.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/FOUND-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## THREAT --- Threat model and security invariants

**Accountable roles:** SEC,ARCH. **Prerequisites:** FOUND.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### THREAT-01 --- Map assets and trust boundaries

**Implementation objective:** Inventory plaintext ciphertext keys metadata tokens logs backups and administrators; draw flows for both deployment profiles.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for THREAT-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Inventory plaintext ciphertext keys metadata tokens logs backups and administrators; draw flows for both deployment profiles. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Every asset has owner location retention and trust classification.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/THREAT-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### THREAT-02 --- Analyze adversaries

**Implementation objective:** Apply STRIDE to each flow including malicious tenant guest admin endpoint compromise supply chain and denial of service.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for THREAT-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Apply STRIDE to each flow including malicious tenant guest admin endpoint compromise supply chain and denial of service. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Each threat has mitigation residual risk and test reference.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/THREAT-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### THREAT-03 --- Define assurance tiers

**Implementation objective:** Specify managed desktop browser guest encrypted export and server-rendered modes; distinguish guarantees.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for THREAT-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Specify managed desktop browser guest encrypted export and server-rendered modes; distinguish guarantees. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** UI and API cannot misrepresent tier.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/THREAT-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### THREAT-04 --- Define abuse and recovery rules

**Implementation objective:** Prohibit automatic destruction on denied open; define dual approval and break glass.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for THREAT-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Prohibit automatic destruction on denied open; define dual approval and break glass. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Unauthorized attempts never cause permanent data loss.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/THREAT-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## OSS --- Upstream qualification

**Accountable roles:** SEC,ARCH,BE. **Prerequisites:** FOUND,THREAT.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### OSS-01 --- Qualify OpenTDF

**Implementation objective:** Inspect github.com/opentdf/platform and spec at pinned commit; verify license patents SDK KAS policy and maintenance.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for OSS-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Inspect github.com/opentdf/platform and spec at pinned commit; verify license patents SDK KAS policy and maintenance. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Record source references and run actual encrypt decrypt interoperability tests.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/OSS-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### OSS-02 --- Prove policy and revocation

**Implementation objective:** Test policy changes after distribution, stale tokens, cached keys and unsupported claims.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for OSS-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Test policy changes after distribution, stale tokens, cached keys and unsupported claims. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Document actual behavior and any adapter gap; reject if core invariants fail.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/OSS-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### OSS-03 --- Qualify supporting components

**Implementation objective:** Evaluate Keycloak OpenBao Tauri PostgreSQL object store renderers and transitive licenses.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for OSS-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Evaluate Keycloak OpenBao Tauri PostgreSQL object store renderers and transitive licenses. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** SBOM and fit-gap matrix with pinned versions and alternatives.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/OSS-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### OSS-04 --- Decide build versus buy

**Implementation objective:** Record ADR for each component and fallback; do not implement custom crypto.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for OSS-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Record ADR for each component and fallback; do not implement custom crypto. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** SEC approves algorithm and library selection before production work.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/OSS-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## DATA --- Persistence and tenancy

**Accountable roles:** BE,SEC. **Prerequisites:** FOUND,THREAT.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### DATA-01 --- Design schema

**Implementation objective:** Create tenants workspaces memberships devices assets versions policies grants rooms invitations sessions audit references jobs and retention rules.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for DATA-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Create tenants workspaces memberships devices assets versions policies grants rooms invitations sessions audit references jobs and retention rules. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** ERD and migrations enforce tenant-scoped foreign keys.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/DATA-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### DATA-02 --- Enforce tenant scope

**Implementation objective:** Derive tenant from verified membership; add RLS as defense in depth with non-bypass application role.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for DATA-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Derive tenant from verified membership; add RLS as defense in depth with non-bypass application role. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Two-tenant negative tests for every query and mutation.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/DATA-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### DATA-03 --- Implement transaction boundaries

**Implementation objective:** Use transactions for version publication policy updates and outbox; optimistic concurrency for edits.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for DATA-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Use transactions for version publication policy updates and outbox; optimistic concurrency for edits. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Concurrent updates do not lose policy changes.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/DATA-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### DATA-04 --- Design deletion lifecycle

**Implementation objective:** Separate tombstone retention legal hold purge and backup expiry; document restore semantics.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for DATA-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Separate tombstone retention legal hold purge and backup expiry; document restore semantics. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Legal hold blocks purge and restore does not resurrect revoked access.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/DATA-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## IAM --- Identity and sessions

**Accountable roles:** BE,SEC. **Prerequisites:** DATA,OSS.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### IAM-01 --- Integrate OIDC

**Implementation objective:** Use authorization code PKCE state nonce issuer audience and signature validation; no password handling in app.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for IAM-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Use authorization code PKCE state nonce issuer audience and signature validation; no password handling in app. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Wrong issuer audience expired token and callback replay rejected.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/IAM-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### IAM-02 --- Implement MFA

**Implementation objective:** Require WebAuthn for admins where supported; standard TOTP fallback with replay prevention and rate limits.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for IAM-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Require WebAuthn for admins where supported; standard TOTP fallback with replay prevention and rate limits. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Repeated TOTP and recovery abuse tests pass.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/IAM-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### IAM-03 --- Manage sessions

**Implementation objective:** Rotate refresh tokens; store desktop credentials in OS vault; revoke on logout and membership removal.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for IAM-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Rotate refresh tokens; store desktop credentials in OS vault; revoke on logout and membership removal. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Stolen old refresh token cannot create new session.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/IAM-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### IAM-04 --- Federate enterprise identity

**Implementation objective:** Support tenant-specific OIDC configuration and SAML via identity provider; map groups explicitly.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for IAM-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Support tenant-specific OIDC configuration and SAML via identity provider; map groups explicitly. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Untrusted domain or group cannot grant administrator role.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/IAM-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## DEVICE --- Device enrollment and network policy

**Accountable roles:** DESK,SEC,BE. **Prerequisites:** IAM.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### DEVICE-01 --- Generate device identity

**Implementation objective:** Use nonexportable hardware-backed key where supported; attest or label assurance accurately.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for DEVICE-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Use nonexportable hardware-backed key where supported; attest or label assurance accurately. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Copied enrollment material fails challenge on another device.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/DEVICE-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### DEVICE-02 --- Enroll and revoke

**Implementation objective:** Implement pending approved suspended revoked states with administrator approval and signed challenges.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for DEVICE-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Implement pending approved suspended revoked states with administrator approval and signed challenges. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Revoked device cannot obtain new lease.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/DEVICE-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### DEVICE-03 --- Enforce network constraints

**Implementation objective:** Evaluate CIDR IPv4 IPv6 and trusted proxy configuration at gateway; use mTLS where required.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for DEVICE-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Evaluate CIDR IPv4 IPv6 and trusted proxy configuration at gateway; use mTLS where required. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Spoofed forwarded headers and NAT ambiguity do not bypass device proof.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/DEVICE-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### DEVICE-04 --- Recover single-device deployment

**Implementation objective:** Implement separate recovery custodians and audited replacement without weakening normal access.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for DEVICE-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Implement separate recovery custodians and audited replacement without weakening normal access. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Lost approved device recovery drill succeeds without global bypass.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/DEVICE-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## CRYPTO --- Encryption and key lifecycle

**Accountable roles:** SEC,BE,DESK. **Prerequisites:** OSS,DATA,IAM.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### CRYPTO-01 --- Specify container profile

**Implementation objective:** Use compatible TDF profile with .blackbox extension; validate version manifest bounds and trusted KAS routing.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for CRYPTO-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Use compatible TDF profile with .blackbox extension; validate version manifest bounds and trusted KAS routing. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Malformed or modified container fails without network requests to arbitrary hosts.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/CRYPTO-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### CRYPTO-02 --- Encrypt arbitrary bytes

**Implementation objective:** Use vetted SDK streaming where supported; unique content key per version and atomic output.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for CRYPTO-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Use vetted SDK streaming where supported; unique content key per version and atomic output. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Round-trip hashes match for empty binary Unicode and large fixtures.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/CRYPTO-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### CRYPTO-03 --- Implement key custody

**Implementation objective:** Use tenant-scoped KEK and KMS wrapping; separate service identities and prohibit raw key logs.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for CRYPTO-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Use tenant-scoped KEK and KMS wrapping; separate service identities and prohibit raw key logs. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Cross-tenant unwrap and unauthorized KMS calls fail.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/CRYPTO-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### CRYPTO-04 --- Implement rotation and recovery

**Implementation objective:** Separate rewrap revocation and irreversible deletion; document backup key copies and dual approval.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for CRYPTO-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Separate rewrap revocation and irreversible deletion; document backup key copies and dual approval. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Rotation and restore tests preserve authorized access without reviving revoked grants.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/CRYPTO-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## POLICY --- Authorization and KAS

**Accountable roles:** BE,SEC. **Prerequisites:** DATA,IAM,DEVICE,CRYPTO.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### POLICY-01 --- Define policy grammar

**Implementation objective:** RBAC plus ABAC for tenant subject device network asset classification action expiry; deny precedence and default deny.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for POLICY-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: RBAC plus ABAC for tenant subject device network asset classification action expiry; deny precedence and default deny. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Truth table covers conflicts missing claims and inheritance.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/POLICY-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### POLICY-02 --- Implement decision endpoint

**Implementation objective:** Resolve authoritative current policy and membership; return bounded reason codes and policy version.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for POLICY-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Resolve authoritative current policy and membership; return bounded reason codes and policy version. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Client-supplied role or policy cannot override server.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/POLICY-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### POLICY-03 --- Bind KAS requests

**Implementation objective:** Validate token device proof challenge audience asset version and lease; prevent replay and arbitrary unwrap.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for POLICY-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Validate token device proof challenge audience asset version and lease; prevent replay and arbitrary unwrap. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Direct KAS call cannot bypass control plane.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/POLICY-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### POLICY-04 --- Revoke active access

**Implementation objective:** Stop new leases and notify connected viewer; enforce bounded lease expiration and fail closed.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for POLICY-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Stop new leases and notify connected viewer; enforce bounded lease expiration and fail closed. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Race tests measure exposure window; no claim of recalling plaintext.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/POLICY-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## STORAGE --- Encrypted object storage and upload

**Accountable roles:** BE,OPS. **Prerequisites:** DATA,CRYPTO.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### STORAGE-01 --- Implement multipart lifecycle

**Implementation objective:** Create scoped upload sessions with quotas checksum and expiration; finalize only after verification.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for STORAGE-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Create scoped upload sessions with quotas checksum and expiration; finalize only after verification. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Interrupted uploads resume or clean up without orphan publication.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/STORAGE-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### STORAGE-02 --- Separate object authorization

**Implementation objective:** Use opaque tenant-scoped object keys and short-lived signed URLs for ciphertext only.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for STORAGE-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Use opaque tenant-scoped object keys and short-lived signed URLs for ciphertext only. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Foreign tenant URL minting and path manipulation fail.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/STORAGE-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### STORAGE-03 --- Implement versioning

**Implementation objective:** Immutable content versions and transactional publication; prevent overwriting active ciphertext.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for STORAGE-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Immutable content versions and transactional publication; prevent overwriting active ciphertext. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Concurrent upload and retry produce deterministic version state.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/STORAGE-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### STORAGE-04 --- Implement storage reconciliation

**Implementation objective:** Compare DB references to object inventory; quarantine orphans and alert missing objects.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for STORAGE-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Compare DB references to object inventory; quarantine orphans and alert missing objects. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Reconciliation never deletes referenced objects automatically.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/STORAGE-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## INGEST --- Ingestion and hostile file processing

**Accountable roles:** BE,SEC,OPS. **Prerequisites:** STORAGE,POLICY.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### INGEST-01 --- Define ingestion modes

**Implementation objective:** Separate client-encrypted opaque upload from trusted server ingestion with scanning; disclose plaintext boundary.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for INGEST-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Separate client-encrypted opaque upload from trusted server ingestion with scanning; disclose plaintext boundary. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Opaque upload never claims malware scanned or content indexed.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/INGEST-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### INGEST-02 --- Isolate workers

**Implementation objective:** Run parsers non-root with resource limits no default network and ephemeral workspace.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for INGEST-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Run parsers non-root with resource limits no default network and ephemeral workspace. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Zip bomb and malicious document cannot exhaust shared control plane.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/INGEST-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### INGEST-03 --- Implement quarantine

**Implementation objective:** Scan supported files and validate MIME before publication; record scanner version and result.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for INGEST-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Scan supported files and validate MIME before publication; record scanner version and result. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Malware test fixture remains inaccessible; scanner outage fails closed for required mode.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/INGEST-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### INGEST-04 --- Implement job durability

**Implementation objective:** Use outbox leases retries idempotency dead-letter and cancellation.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for INGEST-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Use outbox leases retries idempotency dead-letter and cancellation. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Worker crash and duplicate delivery do not publish twice.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/INGEST-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## DESKTOP --- Native desktop application

**Accountable roles:** DESK,SEC. **Prerequisites:** DEVICE,CRYPTO,POLICY.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### DESKTOP-01 --- Build shell and IPC

**Implementation objective:** Tauri with restricted commands CSP no remote scripts and strict argument validation.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for DESKTOP-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Tauri with restricted commands CSP no remote scripts and strict argument validation. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Untrusted web content cannot call privileged native commands.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/DESKTOP-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### DESKTOP-02 --- Implement file association

**Implementation objective:** Register .blackbox with signed installer; safely handle paths and concurrent opens.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for DESKTOP-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Register .blackbox with signed installer; safely handle paths and concurrent opens. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Malformed path and file association tests pass.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/DESKTOP-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### DESKTOP-03 --- Implement session lifecycle

**Implementation objective:** Authenticate enroll request lease decrypt in native boundary and close on revoke or lock.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for DESKTOP-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Authenticate enroll request lease decrypt in native boundary and close on revoke or lock. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** No persistent plaintext or key cache by default; forensic checks documented.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/DESKTOP-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### DESKTOP-04 --- Implement denial experience

**Implementation objective:** Bundle local cat asset and accessible reason message; never mutate denied file.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for DESKTOP-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Bundle local cat asset and accessible reason message; never mutate denied file. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Hash unchanged after denial and offline open.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/DESKTOP-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## VIEW --- Protected rendering and endpoint controls

**Accountable roles:** DESK,SEC,QA. **Prerequisites:** DESKTOP,INGEST.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### VIEW-01 --- Implement PDF image text viewers

**Implementation objective:** Use sandboxed maintained parsers; disable scripts external links macros and executable content.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for VIEW-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Use sandboxed maintained parsers; disable scripts external links macros and executable content. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Malicious fixture cannot execute or access network.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/VIEW-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### VIEW-02 --- Extend supported formats

**Implementation objective:** Qualify Office and media renderers independently; unsupported files remain encrypted with explicit export policy.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for VIEW-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Qualify Office and media renderers independently; unsupported files remain encrypted with explicit export policy. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Format matrix lists exact tested versions and limits.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/VIEW-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### VIEW-03 --- Control plaintext lifecycle

**Implementation objective:** Minimize buffers and temporary files; review crash dumps swap thumbnails clipboard and print paths.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for VIEW-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Minimize buffers and temporary files; review crash dumps swap thumbnails clipboard and print paths. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Forensic tests document residual traces and unsupported guarantees.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/VIEW-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### VIEW-04 --- Test capture controls

**Implementation objective:** Use supported Windows capture exclusion and managed endpoint policies; test screenshot recording remote desktop and multiple displays.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for VIEW-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Use supported Windows capture exclusion and managed endpoint policies; test screenshot recording remote desktop and multiple displays. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Publish actual pass/fail matrix rather than universal guarantee.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/VIEW-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## WATER --- Watermarking and optional physical-camera deterrence

**Accountable roles:** DESK,FE,SEC. **Prerequisites:** VIEW.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### WATER-01 --- Implement dynamic watermark

**Implementation objective:** Overlay pseudonymous session ID timestamp and varying position; map identifier in protected audit store.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for WATER-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Overlay pseudonymous session ID timestamp and varying position; map identifier in protected audit store. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Captured test images can be attributed with documented limitations.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/WATER-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### WATER-02 --- Evaluate camera detection

**Implementation objective:** Optional local-only processing with consent; no recording or biometric identification by default.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for WATER-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Optional local-only processing with consent; no recording or biometric identification by default. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Measure false positives and false negatives across lighting and device conditions.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/WATER-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### WATER-03 --- Implement privacy behavior

**Implementation objective:** Show camera status and reversible hide action; define fail behavior and accessible alternative.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for WATER-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Show camera status and reversible hide action; define fail behavior and accessible alternative. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Camera disabled or unavailable follows explicit tenant policy.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/WATER-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### WATER-04 --- Integrate endpoint DLP

**Implementation objective:** Document MDM EDR controls for USB clipboard print and export; avoid destructive interception.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for WATER-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Document MDM EDR controls for USB clipboard print and export; avoid destructive interception. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Managed test device enforces supported policies; ciphertext copy remains allowed unless external DLP blocks it.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/WATER-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## POOL --- Startup Data Pool

**Accountable roles:** BE,FE,UX. **Prerequisites:** DATA,STORAGE,INGEST,POLICY.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### POOL-01 --- Build workspace and catalog

**Implementation objective:** Tenant-scoped datasets folders assets tags provenance owner classification and retention.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for POOL-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Tenant-scoped datasets folders assets tags provenance owner classification and retention. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** User sees only authorized metadata and counts.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/POOL-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### POOL-02 --- Build upload and version UX

**Implementation objective:** Support resumable upload progress quarantine status version history and controlled export.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for POOL-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Support resumable upload progress quarantine status version history and controlled export. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Refresh and retry preserve state without duplicate assets.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/POOL-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### POOL-03 --- Implement search

**Implementation objective:** Metadata-only default; optional content index in separately approved trusted mode with authorization filtering before results.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for POOL-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Metadata-only default; optional content index in separately approved trusted mode with authorization filtering before results. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Search snippets facets and counts cannot leak foreign assets.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/POOL-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### POOL-04 --- Implement lifecycle controls

**Implementation objective:** Archive restore legal hold deletion and export manifest with checksums.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for POOL-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Archive restore legal hold deletion and export manifest with checksums. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Lifecycle tests include index cleanup and backup retention semantics.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/POOL-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## ROOM --- Investor data rooms

**Accountable roles:** BE,FE,UX. **Prerequisites:** POOL,IAM,POLICY.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### ROOM-01 --- Build room templates

**Implementation objective:** Provide company financial legal IP product team folders and draft published states.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for ROOM-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Provide company financial legal IP product team folders and draft published states. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Only explicitly published versions visible to authorized guests.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/ROOM-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### ROOM-02 --- Implement invitations

**Implementation objective:** Bind single-use token to verified identity room and expiry; require configured MFA and NDA acknowledgment.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for ROOM-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Bind single-use token to verified identity room and expiry; require configured MFA and NDA acknowledgment. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Forwarded link alone grants no access.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/ROOM-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### ROOM-03 --- Implement guest viewing

**Implementation objective:** Watermarked browser view for allowed classifications; require managed desktop for high assurance.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for ROOM-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Watermarked browser view for allowed classifications; require managed desktop for high assurance. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Browser never advertised as screenshot-proof; revoked guest cannot fetch new pages.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/ROOM-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### ROOM-04 --- Implement Q&A

**Implementation objective:** Per-room and per-document questions with private visibility and approved responses.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for ROOM-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Per-room and per-document questions with private visibility and approved responses. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Guests cannot read other guests' private threads.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/ROOM-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## API --- Public API and integrations

**Accountable roles:** BE,OPS. **Prerequisites:** POOL,ROOM.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### API-01 --- Publish OpenAPI

**Implementation objective:** Define assets versions uploads policies grants devices rooms invitations audit and jobs; pagination and stable errors.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for API-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Define assets versions uploads policies grants devices rooms invitations audit and jobs; pagination and stable errors. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Generated clients pass contract tests.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/API-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### API-02 --- Implement service accounts

**Implementation objective:** Scoped credentials with expiration rotation and tenant binding; quotas and idempotency.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for API-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Scoped credentials with expiration rotation and tenant binding; quotas and idempotency. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Cross-tenant tokens and replayed writes fail.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/API-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### API-03 --- Implement connectors

**Implementation objective:** Start S3 import with read-only credentials; add Drive or SharePoint only after scoped OAuth review.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for API-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Start S3 import with read-only credentials; add Drive or SharePoint only after scoped OAuth review. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Incremental sync deduplicates and disconnect revokes credentials.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/API-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### API-04 --- Implement webhooks

**Implementation objective:** Signed events timestamp replay protection retries DLQ and SSRF-safe destinations.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for API-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Signed events timestamp replay protection retries DLQ and SSRF-safe destinations. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Private network targets and DNS rebinding blocked by egress policy.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/API-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## ADMIN --- Administration and product operations

**Accountable roles:** FE,BE,UX. **Prerequisites:** POOL,ROOM,DEVICE,POLICY.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### ADMIN-01 --- Build organization console

**Implementation objective:** Files policies users devices rooms audit recovery and settings; enforce server-side authorization.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for ADMIN-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Files policies users devices rooms audit recovery and settings; enforce server-side authorization. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Every privileged UI action has negative API test.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/ADMIN-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### ADMIN-02 --- Build onboarding

**Implementation objective:** Create tenant verify owner require MFA set policy enroll device upload first file.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for ADMIN-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Create tenant verify owner require MFA set policy enroll device upload first file. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** New tenant completes workflow without developer access.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/ADMIN-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### ADMIN-03 --- Build entitlements

**Implementation objective:** Define storage seat room and feature limits; optional billing adapter with verified idempotent events.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for ADMIN-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Define storage seat room and feature limits; optional billing adapter with verified idempotent events. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Quota or billing failure does not silently destroy or expose data.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/ADMIN-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### ADMIN-04 --- Build support tools

**Implementation objective:** Redacted diagnostics correlation IDs tenant feature flags and explicit audited support grants.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for ADMIN-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Redacted diagnostics correlation IDs tenant feature flags and explicit audited support grants. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Support staff cannot read content by default.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/ADMIN-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## AUDIT --- Audit and privacy

**Accountable roles:** SEC,BE,OPS. **Prerequisites:** IAM,POLICY,DATA.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### AUDIT-01 --- Define event schema

**Implementation objective:** Record actor tenant target action decision reason policy version correlation and UTC time; exclude secrets and plaintext.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for AUDIT-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Record actor tenant target action decision reason policy version correlation and UTC time; exclude secrets and plaintext. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Schema tests and redaction fixtures pass.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/AUDIT-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### AUDIT-02 --- Implement durable audit

**Implementation objective:** Use transactional outbox and separate append-only sink with restricted access.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for AUDIT-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Use transactional outbox and separate append-only sink with restricted access. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Privileged changes cannot succeed silently when mandatory audit unavailable.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/AUDIT-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### AUDIT-03 --- Implement reporting

**Implementation objective:** Filter and export tenant-scoped events to SIEM; protect pagination and retention.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for AUDIT-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Filter and export tenant-scoped events to SIEM; protect pagination and retention. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Auditor reconstructs share open deny revoke sequence.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/AUDIT-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### AUDIT-04 --- Define privacy controls

**Implementation objective:** Document data inventory residency retention camera consent deletion and subprocessors.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for AUDIT-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Document data inventory residency retention camera consent deletion and subprocessors. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Privacy review and technical evidence complete; no certification claim.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/AUDIT-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## INFRA --- Deployment profiles

**Accountable roles:** OPS,SEC. **Prerequisites:** FOUND,OSS,DATA.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### INFRA-01 --- Build local and staging environments

**Implementation objective:** Compose or equivalent for development; isolated credentials and synthetic fixtures.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for INFRA-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Compose or equivalent for development; isolated credentials and synthetic fixtures. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** One documented command starts dependencies and smoke tests.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/INFRA-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### INFRA-02 --- Build SaaS infrastructure

**Implementation objective:** IaC private networks workload identity TLS encrypted storage backups and tenant isolation.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for INFRA-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: IaC private networks workload identity TLS encrypted storage backups and tenant isolation. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Clean staging deployment from source passes smoke tests.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/INFRA-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### INFRA-03 --- Build on-prem package

**Implementation objective:** Signed images Helm values preflight offline bundle where supported and customer-owned key configuration.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for INFRA-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Signed images Helm values preflight offline bundle where supported and customer-owned key configuration. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Clean isolated install works without external telemetry.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/INFRA-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### INFRA-04 --- Build upgrade and rollback

**Implementation objective:** Version compatibility migration expand-contract and backup prerequisites.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for INFRA-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Version compatibility migration expand-contract and backup prerequisites. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Upgrade from supported prior version and rollback drill succeed.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/INFRA-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## SUPPLY --- Supply chain and release security

**Accountable roles:** OPS,SEC. **Prerequisites:** FOUND,INFRA.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### SUPPLY-01 --- Scan dependencies

**Implementation objective:** SAST SCA secrets containers licenses and SBOM; pin digests and transitive dependencies.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for SUPPLY-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: SAST SCA secrets containers licenses and SBOM; pin digests and transitive dependencies. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Known critical/high findings block release until resolved.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/SUPPLY-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### SUPPLY-02 --- Sign artifacts

**Implementation objective:** Sign installers containers manifests and provenance with protected signing keys.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for SUPPLY-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Sign installers containers manifests and provenance with protected signing keys. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Tampered update and downgrade rejected.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/SUPPLY-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### SUPPLY-03 --- Harden runtime

**Implementation objective:** Non-root read-only filesystem network policies least privilege and restricted debug endpoints.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for SUPPLY-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Non-root read-only filesystem network policies least privilege and restricted debug endpoints. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Runtime security checks and configuration review pass.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/SUPPLY-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### SUPPLY-04 --- Document patch process

**Implementation objective:** Track upstream advisories and supported versions; define emergency release and revocation of signing trust.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for SUPPLY-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Track upstream advisories and supported versions; define emergency release and revocation of signing trust. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Simulated vulnerable dependency triggers tested patch workflow.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/SUPPLY-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## QA --- Verification and adversarial testing

**Accountable roles:** QA,SEC. **Prerequisites:** API,ADMIN,AUDIT,WATER,INFRA,SUPPLY.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### QA-01 --- Build end-to-end suite

**Implementation objective:** Real identity KAS DB object store desktop and browser; test upload share open revoke audit.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for QA-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Real identity KAS DB object store desktop and browser; test upload share open revoke audit. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** No mocked trust boundary in release evidence.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/QA-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### QA-02 --- Build security suite

**Implementation objective:** Test IDOR cross-tenant SQL injection XSS SSRF CSRF replay malformed files and privilege escalation.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for QA-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Test IDOR cross-tenant SQL injection XSS SSRF CSRF replay malformed files and privilege escalation. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** All security invariants traced to negative tests.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/QA-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### QA-03 --- Build performance suite

**Implementation objective:** Measure latency throughput memory concurrency and large files with documented hardware and workload.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for QA-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Measure latency throughput memory concurrency and large files with documented hardware and workload. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Approved SLO and resource budgets met without hidden errors.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/QA-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### QA-04 --- Build failure suite

**Implementation objective:** Inject dependency outage clock skew disk full duplicate jobs and network partitions.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for QA-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Inject dependency outage clock skew disk full duplicate jobs and network partitions. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Fail closed and recover without lost committed data.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/QA-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## OPS --- Reliability and recovery

**Accountable roles:** OPS,SEC,QA. **Prerequisites:** INFRA,AUDIT,CRYPTO.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### OPS-01 --- Define SLOs and telemetry

**Implementation objective:** Measure API KAS queue storage DB and viewer errors without content or keys.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for OPS-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Measure API KAS queue storage DB and viewer errors without content or keys. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Dashboards and actionable alerts tested.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/OPS-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### OPS-02 --- Implement backup and restore

**Implementation objective:** PITR object versioning encrypted key backup and isolated restore procedure.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for OPS-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: PITR object versioning encrypted key backup and isolated restore procedure. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Restore drill proves data integrity and policy consistency.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/OPS-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### OPS-03 --- Implement incident runbooks

**Implementation objective:** Cover stolen tokens compromised devices key exposure cross-tenant suspicion and KAS outage.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for OPS-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Cover stolen tokens compromised devices key exposure cross-tenant suspicion and KAS outage. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Tabletop and technical drills record decisions and evidence.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/OPS-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### OPS-04 --- Implement operational access

**Implementation objective:** Just-in-time privileged access separate accounts MFA and audit; no routine developer production access.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for OPS-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Just-in-time privileged access separate accounts MFA and audit; no routine developer production access. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Access review and break-glass drill pass.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/OPS-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## RELEASE --- Production release and acceptance

**Accountable roles:** ARCH,QA,SEC,OPS. **Prerequisites:** QA,OPS.

Work in dependency order. The package owner must coordinate contract changes with downstream owners and publish a package-level verification report.

### RELEASE-01 --- Run independent assessment

**Implementation objective:** External penetration test and cryptographic review covering desktop API KAS tenant isolation and update channel.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for RELEASE-01. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: External penetration test and cryptographic review covering desktop API KAS tenant isolation and update channel. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Findings remediated and retested; no unresolved critical/high issues.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/RELEASE-01.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### RELEASE-02 --- Validate install and documentation

**Implementation objective:** Independent operator follows admin deployment user recovery and upgrade guides.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for RELEASE-02. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Independent operator follows admin deployment user recovery and upgrade guides. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** No undocumented developer intervention required.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/RELEASE-02.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### RELEASE-03 --- Validate product acceptance

**Implementation objective:** Execute enterprise and startup journeys on each supported profile; verify capability matrix.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for RELEASE-03. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Execute enterprise and startup journeys on each supported profile; verify capability matrix. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Signed evidence for every mandatory requirement.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/RELEASE-03.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

### RELEASE-04 --- Authorize release

**Implementation objective:** Assemble SBOM signatures test reports risk register recovery evidence and support runbooks.

**Execution checklist** - \[ \] Inspect current implementation, upstream interfaces and relevant ADRs; record the actual starting state for RELEASE-04. - \[ \] Specify inputs, outputs, authorization context, error behavior and affected data lifecycle before coding. Identify whether this task crosses a trust boundary and update the threat model if it does. - \[ \] Implement the following concrete change: Assemble SBOM signatures test reports risk register recovery evidence and support runbooks. Keep configuration explicit and validate it at startup or at the relevant boundary. Avoid implicit insecure fallback behavior. - \[ \] Add deterministic positive tests for the intended behavior and negative tests for unauthorized, malformed or unavailable inputs where applicable. Exercise the real dependency in an isolated integration environment when the task crosses a service boundary. - \[ \] Review concurrency, retry, cancellation, observability, privacy and upgrade implications; document any non-applicable item rather than silently omitting it. - \[ \] Update relevant API contracts, operator instructions, capability matrix and migration notes. Record any residual risk and downstream dependency.

**Acceptance criterion:** Human CTO SEC QA and OPS approval recorded; no automatic production deployment.

**Evidence required:** link the implementation diff, exact verification commands and observed results to `docs/work/evidence/RELEASE-04.md`. Include fixture identifiers, component versions and configuration assumptions. Record failed tests and remediation. Obtain independent review where required by the role matrix. Do not mark VERIFIED on the basis of this written plan alone.

## Cross-cutting API contract

Use `/v1` endpoints and opaque UUIDs. Never trust tenant IDs from headers without verified membership. All mutations use explicit authorization and audit; return generic not-found for inaccessible resources where enumeration is a risk. Use cursor pagination with tenant-bound cursors. Use idempotency keys scoped to tenant, actor and operation; reject same key with different payload. Example resource routes (names are proposed, not upstream APIs):

  Method   Route                          Required authorization
  -------- ------------------------------ --------------------------------
  POST     /v1/uploads                    asset:create
  POST     /v1/uploads/{id}/complete      upload owner + asset:create
  GET      /v1/assets/{id}                asset:metadata
  POST     /v1/assets/{id}/versions       asset:write
  POST     /v1/assets/{id}/grants         asset:share
  POST     /v1/grants/{id}/revoke         grant:revoke
  POST     /v1/devices/enroll             authenticated subject
  POST     /v1/devices/{id}/approve       device:approve + step-up
  POST     /v1/view-sessions              asset:view + device policy
  POST     /v1/view-sessions/{id}/renew   bound session + current policy
  POST     /v1/rooms/{id}/invitations     room:invite
  GET      /v1/audit/events               audit:read

Never expose raw DEKs through general API. KAS protocol must be implemented according to verified upstream interfaces. Define standardized errors: AUTH_REQUIRED, ACCESS_DENIED, DEVICE_UNAPPROVED, POLICY_EXPIRED, UNSUPPORTED_FORMAT, QUARANTINED, CONFLICT, QUOTA_EXCEEDED, DEPENDENCY_UNAVAILABLE. Keep detailed internal reasons out of untrusted responses.

## Required acceptance scenarios

  -------------------------------------------------------------------------------------------------------------------------------------------
  ID                      Setup and action                                         Expected outcome
  ----------------------- -------------------------------------------------------- ----------------------------------------------------------
  E01                     Encrypt arbitrary bytes; compare decrypted hash          Exact match

  E02                     Copy ciphertext to unapproved device on approved IP      Denied; file unchanged

  E03                     Approved device on forbidden network                     Denied

  E04                     Replay captured enrollment challenge                     Denied

  E05                     Revoke grant while viewer open                           New leases denied; viewer closes within measured bound

  E06                     Disconnect KAS                                           No new decrypt authorization

  E07                     Modify manifest or ciphertext                            Integrity failure; no plaintext released

  E08                     Tenant A requests tenant B asset, job, audit or search   No data or metadata leakage

  E09                     Guest forwards invitation                                Recipient cannot redeem as another identity

  E10                     Upload malware test fixture in scanned mode              Quarantine

  E11                     Upload opaque encrypted file                             Explicit unscanned status

  E12                     Crash worker during publication                          Consistent retry without duplicate version

  E13                     Restore backup after revocation                          Revocation remains enforced before service resumes

  E14                     Attempt tampered installer update                        Rejected

  E15                     Attempt supported screenshot paths                       Actual results match published OS matrix

  E16                     Photograph screen physically                             Watermark attribution evaluated; no prevention guarantee

  E17                     Lose sole approved device                                Audited recovery without ordinary bypass

  E18                     Guest asks private question                              Other guests cannot see it

  E19                     Billing event duplicated                                 Entitlement change applied once

  E20                     Install on isolated customer network                     Supported workflows operate without external services
  -------------------------------------------------------------------------------------------------------------------------------------------

## Release gates and Definition of Done

G0: repository inventory, scope, threat model and upstream qualification approved. G1: crypto, identity, tenancy and policy integration verified. G2: managed viewer, Data Pool, guest room and administration end-to-end verified. G3: security, reliability, deployment, recovery and upgrade evidence complete. G4: independent security assessment and human release authorization. A gate is not a date. A failed gate blocks dependent work and release. Optional features may be disabled only with an explicit scope ADR, tests proving they are inaccessible and accurate product documentation.

Before G3, approve numeric targets for supported file sizes, concurrent viewers, lease duration and revocation exposure, p95 latency, throughput, storage quotas, RPO/RTO and availability. Derive them from deployment requirements and measured baselines, not fabricated benchmarks. Record hardware, software versions, workload, sample size and error rates. No production-ready claim until all required gates pass.

### First action for Claude

Read this entire directive. Inventory the repository. Create the status and evidence structure. Produce a dependency-aware execution queue and begin FOUND tasks in the local environment. Report actual commands, results, blockers and next ready tasks. Do not merely rewrite this plan or create empty placeholder services. Continue through independent ready work until a genuine approval or external dependency is required. Never imply background execution after the session ends.
