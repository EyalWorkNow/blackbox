# BLACKBOX: human security review package (index)

> **Nothing in BLACKBOX has been human-reviewed, security-approved or declared production-ready.** Every design, test, mutation result and finding listed here was produced and checked **by AI agents only**, at status AI_REVIEWED or lower (MASTER_DIRECTIVE §16). This package exists so that an independent human reviewer (HB-2, OPEN-003) can start. It does not replace that review, and it records no approval.

- Compiled: 2026-11-29, by a Claude agent (documentation/research track), from the `origin/` heads of the branches below.
- Most work is on **open, unmerged PRs**. To read a file on a branch: `git show origin/<branch>:<path>`.

| PR | Branch | Track | State on 2026-11-29 |
|---|---|---|---|
| #5 | `data-03-tx-boundaries` | DATA-03 | merged into `main` |
| #7 | `data-04-deletion-lifecycle` | DATA-04 | open |
| #8 | `pool/vertical-slice` | POOL | draft |
| #14 | `ent/vertical-slice-r3` | TDF (OpenTDF slice r3; supersedes closed #9) | draft |
| #6 | `desk/windows-viewer` | DESKTOP | draft |
| #10 | `plan/master-directive` | PLAN (directive, architecture, invariants, risks, gates) | draft |
| #11 | `vault/architecture` | VAULT | draft |
| #12 | `e2ee/protocol` | E2EE | draft |
| #13 | `agent/isolation-research` | AGENT / SANDBOX | draft |
| this PR | `docs/review-package` | H, I, legal, this index | draft |

## 1. Suggested review order and scope

The order follows the release gates (MASTER_DIRECTIVE §20) and blast radius. Estimates are AI guesses for planning only.

| # | Scope | Why first | Main files | Est. effort |
|---|---|---|---|---|
| 1 | **Key-release path**: the gateway as KAS's only issuer, the control-plane decision, the revocation authority | A bug here releases keys to the wrong party (F-B-1) | #14: `services/bbhelper/internal/gateway/gateway.go`, `internal/decision/decision.go`, `internal/tokens/tokens.go`, `internal/dpop/dpop.go`, `services/control/cmd/bbkasdecide/main.go`; #7: `services/control/internal/db/lifecycle.go` (`AccessAllowed`, `ledgerPermits`), `internal/ledger/ledger.go` | 3–5 days |
| 2 | **Privileged SQL**: every SECURITY DEFINER function, RLS policies, guards, receipts | Tenant isolation and revocation permanence rest on it (INV-T1/T2, INV-D1..D8) | `services/control/internal/db/migrations/0001…0005*.sql` (#7), `0100_datapool.sql`, `0101_pool_lifecycle.sql` (#8); `docs/security/pool-privileged-functions.md` (#8) | 3–5 days |
| 3 | **Crypto choices**: TDF wrap (OAEP-SHA1), E2EE Noise composition, ledger MAC design, the agility plan | Directive §18 "cryptographic approval" | `docs/security/crypto-inventory.md`, `docs/adr/0013-crypto-agility.md`, `docs/security/noise-snow-assessment.md` (this PR); `kas-key-wrapping-evaluation.md` (#14); `opentdf-sha1.md` (separate agent); `docs/security/e2ee-protocol.md` + `crates/e2ee-proto/src/*` (#12) | 3–4 days, plus an external crypto reviewer for E2EE |
| 4 | **Data Pool invitations and identity assertions** | POOL R1: the DB trusts the API's identity claim | #8: `services/control/internal/pool/invitations.go`, `pool.redeem_invitation` in `0100_datapool.sql`, `internal/auth/auth.go` | 1–2 days |
| 5 | **Desktop IPC boundary** | Untrusted web content versus native commands (INV-W1/W2) | #6: `apps/desktop/src-tauri/src/{ipc,lib,path,state,helper}.rs`, `capabilities/default.json`, `tauri.conf.json`, `apps/desktop/isolation/` | 1–2 days |
| 6 | **Secrets broker and agent sandbox prototypes** | Design soundness before they become product | #11: `prototypes/vault/broker.go`; #13: `prototypes/agent-sandbox/*.go`; docs below | 1–2 days |
| 7 | **Legal research** (to counsel, not to a security reviewer) | Patent and export questions | `docs/legal/*.md` (this PR) | counsel |

## 2. Architecture
- `docs/architecture/master-architecture.md` (#10): target versus implemented, and gap analysis G1–G12.
- `docs/plan/MASTER_DIRECTIVE.md` (#10): the governing requirements.
- `docs/architecture/mobile.md` and `docs/adr/0014-mobile-architecture.md` (this PR): planning only.
- **ADRs:**
  - `docs/adr/0001…0005` (main)
  - `0006-kas-enforcement-path.md` (#14)
  - `0007-secrets-vault-and-broker.md` (#11)
  - `0008-e2ee-protocol.md` (#12; renumbered from 0007, DOC-F-1 resolved)
  - `0013-crypto-agility.md` (this PR)
  - `0014-mobile-architecture.md` (this PR)
  - All are *proposed*.
- **Component and design docs:**
  - `docs/security/kas-gateway-privilege-separation.md`, `kas-ha-kms-design.md`, `container-profile-bbx-tdf3-v1.md` (#14)
  - `docs/security/secrets-architecture.md` (#11)
  - `docs/security/agent-runtime.md`, `computer-control.md` (#13)
  - `docs/security/pool-upload-viewing-design.md` (#8)

## 3. Threat models
- `docs/security/threat-model.md` (main, updated in #10)
- `docs/security/abuse-and-recovery.md`, `assurance-tiers.md`, `risk-register.md` (main)
- E2EE threat table E-01..E-20: `docs/security/e2ee-protocol.md` §12 (#12)
- Secrets threat table V1..V14: `docs/security/secrets-architecture.md` §10 (#11)
- Agent isolation threat model: `docs/security/agent-isolation.md` §1 (#13); prompt-injection test plan: `docs/security/prompt-injection-test-plan.md` (#13)
- Deletion and revocation: `docs/security/deletion-lifecycle.md`, `revocation-recovery.md` (#7)
- Mobile residual risks MR-1..MR-6: `docs/architecture/mobile.md` §9 (this PR)

## 4. Trust boundaries
`docs/security/trust-boundaries.md` (#10), TB1–TB9.
- **TB5** (mobile ↔ relay ↔ desktop) and **TB6** (agent ↔ supervisor) have **no implemented protection**. Only prototypes exist (#12, #13).
- **TB7**: anything sent to a model provider is visible to that provider.

## 5. Cryptographic inventory
`docs/security/crypto-inventory.md` (this PR): every algorithm, library and version, with the file it is used in and its status.

## 6. Security invariants
- `docs/security/security-invariants.md` (#10): INV-T1/T2, INV-D1..D8, INV-O1, INV-K1/K2, INV-W1/W2, plus an explicit "NOT an invariant" list.
- E2EE-INV-1..8: `e2ee-protocol.md` §11 (#12).
- Secrets S1..: `secrets-architecture.md` §1 (#11).
- ISO-1..: `agent-isolation.md` / `AGENT-SBX-01.md` (#13).

## 7. Residual risks
- `docs/security/residual-risks.md` (#10): RR-1..RR-12. **None is accepted** (acceptance is a human act, §20).
- Mobile MR-1..MR-6 (this PR, proposed).

## 8. Unresolved findings (collected across branches)
Severities are the authoring agents' own views, not a human rating. "Open" means no fix exists on any branch.

| ID | Source | Finding | State |
|---|---|---|---|
| F-B-1 | #14 `kas-gateway-privilege-separation.md` §4 | High (design). The gateway is the single crypto-relevant trust anchor: a compromised gateway releases any key. | open (PDP seam or a second check in KAS; SEC-Q11) |
| F-B-2 | #14 | Medium. Gateway→KAS is server-auth TLS only, no mTLS. | open |
| F-B-3 | #14 | Medium. Grant *creation* is not ledgered, so a restore can silently drop or keep grants. | open (needs a core DB change) |
| F-B-4 | #14 | Medium. The decision endpoint trusts the gateway's (issuer, subject). A stolen gateway client cert becomes a decision oracle. | open |
| F-B-5 | #14 | Low, dev only. Platform DB connects as superuser; dev keys are unencrypted in `.state/`. | open (dev) |
| F-B-6 | #14 | Low. `bb.resolve_subject` inserts rows for unknown subjects. | accepted by the author (bounded) |
| G-OTDF-1/2/3 | `docs/oss/opentdf-qualification.md` §4.6 (main) | Upstream KAS: an attribute-less policy is permitted without the PDP; `dissem` is ignored; KAS sees only token and FQNs | mitigated in the profile and gateway (#14). Upstream behaviour unchanged. |
| SEC-Q2 / OAEP-SHA1 | #14 `kas-key-wrapping-evaluation.md`; `opentdf-sha1.md` (separate agent) | RSA-2048 OAEP-SHA1 KAS wrap | open (human decision) |
| OTDF-root-eq | #14 `kas-key-wrapping-evaluation.md` §4 | Low, upstream. Root signature compared with `==`, not constant time. | not reported upstream yet |
| RR-1..RR-12 | #10 `residual-risks.md` | Residual risks, e.g. RR-1 superuser bypasses RLS; RR-5 delivered keys cannot be recalled; RR-6 no per-object crypto-erasure; RR-9 desktop ACL tested on Tauri's mock runtime | documented, none accepted |
| RR-2 / joint rollback | #7 `revocation-recovery.md` §5, test `KNOWN_LIMITATION:_combined_rollback` | Rolling back the main DB **and** the ledger together resurrects access, and this is **not detected** | open (WORM + KMS checkpoint designed; HB-5) |
| DATA-04 M1 | #7 `revocation-recovery.md` (review table) | A fabricated grant row (DBA-level write) is not in the ledger and is not caught | open, documented (hardening: ledger `grant.create`; overlaps F-B-3) |
| DATA-04 window | #7 / #14 | Decisions use the last reconciled state for up to `max_staleness` (default 60 s) after the ledger becomes unreachable. This matters for restore scenarios; the directive says 60 s is not sufficient. | partly addressed by the online authority (INV-D4); not AI-reviewed (master-architecture row) |
| POOL R1 | #8 `pool-privileged-functions.md` | The DB trusts the API's identity and step-up assertion (`p_subject`, `p_email`, `p_email_verified`, `p_strong_auth`) | open (needs a design decision) |
| POOL R2 | #8 | `pool.redeem_invitation` signs scopes with `bb.scope_key`: a second scope signer | open, for human review |
| POOL R3 / R4 | #8 | Deny-event volume (rate limits are per process); `actor.id` semantics | open |
| POOL-01 R3 | #8 `POOL-01.md` | No API to withdraw guest access (room grants, invitations, room close) | open |
| POOL gaps | #8 PR body | No MFA for redemption; no rate limit on redeem; denials not audited; no upload or viewing | open |
| E2EE-Q2 / snow unaudited | #12, `noise-snow-assessment.md` | `snow` has no formal audit; `ring` is linked in (DOC-F-7) | open (human decision) |
| E2EE-Q3 | #12 | No PQ in E2EE v1 (harvest-now-decrypt-later on recorded traffic) | open (ADR-0013 §5) |
| E2EE-Q4 | #12 | Noise static key is software, wrapped at rest, not in hardware | open |
| E2EE-T1..T9 | #12 §14 | Not done: test vectors, mobile and other-OS builds, fuzzing, hardware at-rest, revocation freshness, SCA, real relay, HPKE, human review | open |
| IKpsk2 design flaw | #12 | Found and fixed in the prototype by switching to `IKpsk1` | fixed in prototype, **needs crypto review** |
| AGENT-1 / Seatbelt | #13 `agent-isolation.md` §2.3, §8 | The macOS tier uses **deprecated** `sandbox-exec` (SBPL undocumented). Is it acceptable as a labelled fallback, or VM-only? | open (human) |
| AGENT-2 | #13 §9 | Windows not run; HTTPS/CONNECT allowlisting not shown; real Claude Code or Codex binaries not tested; no seccomp or Landlock; lab-only outer-container relaxations | open |
| AGENT-3 | #13 §9 | Mutant `no-connect-deny` was killed only by the audit assertion (behaviour stayed safe through the route allowlist) | info |
| VAULT O1..O7 | #11 `secrets-architecture.md` §11 | e.g. O7: the capability use counter is in memory per broker, so replicas need a shared single-use store | open |
| DESK-1 | #6 `C-desktop.md` §4 | Decryption is **stubbed**: `bbhelper-stub` always denies | open (integrate the #14 helper) |
| DESK-2 | #6 `DESKTOP-03.md` | Plaintext is not zeroized after hand-out | open |
| DESK-3 | #10 G8 | macOS desktop not in CI; no install, update, uninstall or crash tests; builds unsigned (HB-6) | open |
| DOC-F-1 | this PR | **ADR number collision**: `0007-secrets-vault-and-broker.md` (#11) and `0007-e2ee-protocol.md` (#12) | **resolved**: E2EE renumbered to `0008-e2ee-protocol.md` before #12 merged (vault ADR keeps 0007) |
| DOC-F-2 | `crypto-inventory.md` | Scope tokens, ledger MACs and answers, and cursors have no key id or version | open (ADR-0013 §2) |
| DOC-F-3 | `crypto-inventory.md` | Ad-hoc `subKey` KDF | open (low) |
| DOC-F-4 | `crypto-inventory.md` | Symmetric ledger MAC: every verifier can forge | open (design question) |
| DOC-F-5 | `crypto-inventory.md` | TLS 1.2 minimum on gateway and dev clients | open (low) |
| DOC-F-6 | `bsl-dependencies.md` §2.4 | Test images `rustfs/rustfs:1.0.6` and `postgres:18.7-bookworm` (in several Makefile lines) are not digest-pinned | open (supply chain, test only) |
| DOC-F-7 | `crypto-inventory.md` C-44 | `ring` is compiled into the E2EE crate despite the minimal-feature intent | open (low) |
| LEGAL-1 | `docs/legal/opentdf-patents.md` | **No patent grant (BSD-3-Clause-Clear), no PATENTS file, no pledge; the licensor holds key-distribution patents** | open (counsel, OPEN-008) |
| LEGAL-2 | `docs/legal/bsl-dependencies.md` | 7 MPL-2.0 crates in the desktop graph; UniFFI (MPL-2.0) planned; OpenBao MPL-2.0. **No BSL, SSPL or AGPL found.** | open (counsel to confirm obligations) |
| LEGAL-3 | `docs/legal/commercial-distribution.md` | Export classification (EAR 5D002 vs 5D992.c, ENC (b)(1) vs (b)(3)); app-store encryption declarations; public repo with no licence | open (counsel) |

## 9. Test evidence index
- **What these results are.** They were recorded by agents in each PR's evidence files and **were not re-run for this package**. To reproduce, check out the branch.
- **Ports and containers.** Commands that start containers use the default names and ports in each Makefile. Pass `IT=<name> IT_PG_PORT=… IT_S3_PORT=…` where supported to avoid clashes.

| PR | Command(s) | Recorded result (source) | Mutations recorded |
|---|---|---|---|
| main / #5 | `make ci`; `make integration` | `docs/work/evidence/DATA-03.md`, `DATA-01-02.md` | in those files |
| #7 | `make integration`; `make integration IT_ARGS="-v -run 'TestRestoreReconciliation\|TestDeletionLifecycle\|TestTenantOffboarding'"`; `make integration IT_ARGS="-v -run 'TestRevocationAuthority'"`; also `TestPurgeScheduler`, `TestAuthorityReviewR2`, `TestLedgerPermits` | `docs/work/evidence/DATA-04.md` (PG 18.7, RustFS 1.0.6, real `pg_dump`/`pg_restore`) | R12', R12'', R13 and others in `revocation-recovery.md` / `DATA-04.md` |
| #8 | `docker run … postgres:18.7-bookworm` then `BLACKBOX_TEST_PG_OWNER_DSN=… go test -count=1 -tags integration ./...`; real Keycloak: `infra/dev/datapool` (`./gen-secrets.sh && docker compose up -d && ./kc-setup.sh`), then `BLACKBOX_TEST_KEYCLOAK_ISSUER=… BLACKBOX_TEST_KEYCLOAK_USERS_FILE=… go test -count=1 -tags integration ./services/control/cmd/control/ -run DataPool -v`; `make ci` | `docs/work/evidence/POOL-01.md`, `ROOM-01/02/04.md`, `POOL-SEC-01.md`: `--- PASS: TestDataPoolE2E` | 12/12 KILLED (M1–M12, `POOL-01.md`) |
| #14 | `make ent-build`; `make ent-demo`; `make ent-mutation`; `go test -race ./services/control/cmd/bbkasdecide/` | `docs/work/evidence/OSS-01.md`: Run B, 64 checks, `--- PASS: TestEnterpriseDemo (38.64s)` | M1–M5 killed (`mutation: 5/5 killed`) |
| #6 | `cd apps/desktop && npm ci && npm test && npm run typecheck && npm run build`; `cd src-tauri && cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked` | `docs/work/evidence/DESKTOP-01..04.md`; CI run 46288810107 (Windows + Linux pass) | in `C-desktop.md` §7 / DESKTOP evidence |
| #11 | `make vault-it` (OpenBao 2.7.3 dev container); `go test ./prototypes/vault/` (unit, part of `make test`) | `docs/security/secrets-architecture.md` §12: `--- PASS: TestOpenBaoBrokeredSecrets (1.82s)`, 11/11 | spot checks in §12 |
| #12 | `cd crates/e2ee-proto && cargo test && cargo clippy --all-targets -- -D warnings` | `docs/security/e2ee-protocol.md` §14: `27 passed; 0 failed` (aarch64-apple-darwin, Rust 1.100.1) | 5 manual mutations, incl. IKpsk2 |
| #13 | `cd prototypes/agent-sandbox && go test -count=1 -race ./...`; `CGO_ENABLED=0 go build -o /tmp/probe ./cmd/probe && go run ./cmd/bbsbx demo --probe /tmp/probe --control`; Linux lab container per `AGENT-SBX-01.md` | `docs/work/evidence/AGENT-SBX-01.md`: 45 checks, 0 failed (macOS and Linux) | 8 mutants (§9 of `agent-isolation.md`) |
| #10, this PR | docs only | — | — |

**Not covered by any test:** joint DB+ledger rollback detection (asserted as a known limitation), real-WebView desktop ACL (RR-9), Windows agent isolation, mobile anything, E2EE over a real network relay, HA of KAS, gateway or ledger, update signing.

## 10. Implementation references (entry points)
- **Tenant scope and RLS:** `services/control/internal/db/db.go` (`Scoper`, `InTenant`), `migrations/0001_core.sql`, `0002_isolation_review_2.sql`.
- **Transactions and outbox:** `services/control/internal/db/tx.go`, `relay.go`, `0003_concurrency.sql`.
- **Lifecycle, ledger, revocation authority, purge:** `services/control/internal/db/lifecycle.go`, `reconcile.go`, `scheduler.go`, `internal/ledger/ledger.go`, `internal/storage/s3.go`, `0004_lifecycle.sql`, `0005_purge_scheduler.sql` (#7).
- **Data Pool:** `services/control/internal/pool/*.go`, `cmd/control/datapool.go`, `internal/auth/{auth,membership}.go`, `0100_datapool.sql`, `0101_pool_lifecycle.sql` (#8).
- **TDF:** `services/bbhelper/main.go`, `internal/{gateway,decision,tokens,dpop,idp,profile,devtls,audit}`, `cmd/bbkasgw`, `cmd/bbent-admin`, `services/control/cmd/bbkasdecide`, `infra/dev/opentdf/*` (#14).
- **Desktop:** `apps/desktop/src-tauri/src/*.rs`, `capabilities/default.json`, `tauri.conf.json`, `apps/desktop/src/*.ts`, `apps/desktop/isolation/` (#6).
- **E2EE:** `crates/e2ee-proto/src/{lib,pairing,session,identity,frame,relay}.rs`, `tests/adversarial.rs` (#12).
- **Secrets broker:** `prototypes/vault/broker.go` (#11).
- **Agent sandbox:** `prototypes/agent-sandbox/{launcher*.go,broker.go,suite.go}` (#13).

## 11. Review status, stated plainly
- **Everything above is AI-authored and at most AI_REVIEWED.** Several items are not AI-reviewed at all:
  - #7 freshness and the scheduler (`master-architecture.md`);
  - the #14 rev 2 slice ("Review: none yet", `OSS-01.md`);
  - the #11 prototype ("not AI_REVIEWED", `secrets-architecture.md`);
  - this PR's documents.
- **No document may be cited as human-reviewed, approved or production-ready.**
- **Human decisions that block progress are tracked in:**
  - `docs/work/human-blockers.md` (HB-1..HB-10, #10);
  - `docs/decisions/open.md` (OPEN-001..010, main);
  - `crypto-architecture-proposal.md` §8 (SEC-Q1..Q11);
  - `e2ee-protocol.md` §13 (E2EE-Q1..Q9);
  - `agent-isolation.md` §8;
  - ADR-0013, ADR-0014 Q1–Q5;
  - the "Decisions required from a human" sections of `docs/legal/*.md`.

## 12. What the reviewer is asked to produce (suggested)
For each scope in §1:
1. A findings list with severities.
2. An explicit statement of which invariants and claims they could and could not verify.
3. For crypto: an accept or reject decision on each SEC-Q / E2EE-Q item.
4. Whether any RR-* risk can be accepted.

Only then may a status move to HUMAN_REVIEWED, and only for the scope actually reviewed.
