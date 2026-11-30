# BLACKBOX: external security review package (index)

> **Nothing in BLACKBOX has been human-reviewed, security-approved or declared production-ready.** Every design, test, mutation result and finding listed here was produced and checked **by AI agents only** (MASTER_DIRECTIVE §16). This package exists so that an independent human reviewer (HB-2, OPEN-003) can start. It records no approval and asks for none in bulk: each decision is a separate question in `adr-decisions.md`.

- Updated 2026-11-30 by workstream F (verification) against `main` **42c0448**. The 2026-11-29 edition listed PRs #5-#14 as open; **all of them are merged** (`git log origin/main`), so every path below is on `main`.
- Severities are the agents' own ratings.

## 0. Contents

| File | What it gives the reviewer |
|---|---|
| this README | scope and review order, known/fixed vulnerabilities with fix commits and regression tests, open findings, unresolved risks, verification commands |
| `architecture.md` | component and trust-boundary diagram, key-release and Pool data flows (mermaid), authorization, device, tenant-isolation, revocation, backup/rollback and sandbox models, key lifecycle |
| `adr-decisions.md` | ADR 0007-0014: decision, alternatives, security consequences, and yes/no questions for the human approver |
| `../adversarial-matrix.md` | 18 attacker classes: capabilities, boundary (file:function), reproducible test, observed raw result, residual risk |
| `../../product/readiness.md` | per-product capability status with the exact command run or file:line read for each status |
| `../threat-model.md`, `../trust-boundaries.md`, `../security-invariants.md`, `../residual-risks.md` | threat model, TB1-TB9, invariants, RR-1..RR-12 |
| `../crypto-inventory.md`, `../../adr/0013-crypto-agility.md` | every algorithm/library/key and the agility plan |

## 1. Suggested review order

| # | Scope | Why first | Main files |
|---|---|---|---|
| 1 | Key release: capability authority, gateway, decision | a bug releases keys to the wrong party | `services/control/internal/kascap/kascap.go`, `services/control/cmd/bbkasdecide/main.go`, `services/bbhelper/internal/gateway/gateway.go`, `services/bbhelper/internal/dpop`, `services/control/internal/db/lifecycle.go` (`accessAllowed`, `ledgerPermits`) |
| 2 | Privileged SQL: SECURITY DEFINER functions, RLS, guards, receipts | tenant isolation and revocation permanence rest on it | `services/control/internal/db/migrations/0001`-`0008`, `0100`-`0103`, `0200_supervisor.sql` |
| 3 | Revocation ledger + rollback anchor | restore resistance (directive §9) | `internal/ledger/ledger.go`, `internal/db/reconcile.go`, `internal/checkpoint/checkpoint.go` |
| 4 | Crypto choices | directive §18 "cryptographic approval" | `crypto-inventory.md`, ADR-0011/0013, `opentdf-sha1.md`, `kas-key-wrapping-evaluation.md`, `crates/e2ee-proto` |
| 5 | Security Supervisor (approvals, kill switch, audit chain) | approval reuse / self-approval | `internal/supervisor/*.go`, `cmd/bbauditverify` |
| 6 | Data Pool invitations and principal assertion | POOL R1' | `internal/pool/invitations.go`, `internal/db/pool_principal.go`, `0102`/`0103` |
| 7 | Desktop IPC + helper boundary | untrusted content vs native | `apps/desktop/src-tauri/src/{ipc,helper,session,path}.rs`, `capabilities/default.json`, `services/bbhelper/main.go` |
| 8 | Agent sandbox + Secrets Broker | agent bypass / secret exposure | `services/sandbox/*.go`, `cmd/bbinit`, `services/secretsbroker/*.go`, `bao/*.hcl` |
| 9 | Legal (counsel, not security) | patents, export | `docs/legal/*.md` |

## 2. PR → squash commit on `main`

| PR | Commit | Track | PR | Commit | Track |
|---|---|---|---|---|---|
| #3 | 3982c7c | DATA-01/02 | #20 | 8f7ca01 | Security Supervisor |
| #5 | d357b5f | DATA-03 | #18 | 7baac55 | Secrets Broker |
| #7 | 3ae5533 | DATA-04 | #17 | c0e864c | ROLLBACK anchor |
| #14 | ccc6dcf | TDF slice | #24 | 73456b0 | TDF-GW / ADR-0011 |
| #8 | 2d199ba | POOL / ROOM | #19 | 22e2421 | DESKTOP decrypt path |
| #21 | cb22292 | DATA-05 | #25 | 42c0448 | SANDBOX launcher |
| #6 | e5526ea | DESKTOP shell | #12 | 7105c33 | E2EE prototype |
| #10, #11, #13, #16 | caa413e, 4260707, 410db07, f181808 | plan, vault design, agent research, docs | | | |

## 3. Known and fixed vulnerabilities

"Regression test" = the test the evidence file shows failing when the fix is removed (mutation). Detail and raw output: the evidence file named in the ID prefix (`docs/work/evidence/<TRACK>.md`).

### Data layer
| ID | Sev | Finding | Fix | Regression test |
|---|---|---|---|---|
| DATA-01 H1 | High | app role could read/rewrite global `subjects` | 3982c7c | `TestTenantIsolation/app_can_resolve_subjects_only_through_the_function` |
| DATA-01 H2 | High | session-level scope forgeable / leaked across pool | 3982c7c | `TestTenantIsolation/forged/invalid_scope_sees_nothing…`, `…/injected_session-level_scope…` |
| DATA-01 H3 | High | legal-hold bypass | 3982c7c | `TestTenantIsolation/legal_hold` |
| DATA-01 M1-M5 | Med | vacuous tables, no restrictive policy, UNIQUE oracles, app altering tenants, FORCE RLS unexercised | 3982c7c | `TestTenantIsolation/catalog…`, `…/positive_control…`, `…/role_hardening` |
| DATA-03 (5) | Med/Low | lost update via blind version bump; direct publish; pending publishable; quarantine overwritten; idempotency drop | d357b5f | `TestTransactionBoundaries`, `TestSecuritySensitiveUpdates`, `TestOutboxDelivery` |
| DATA-04 r1 | High | lifecycle/hold/retention/expiry changeable without a ledger entry | 3ae5533 | `TestLifecycleReviewRound1/H2_no_tracked_change_without_a_ledger_receipt…` |
| DATA-04 r2 H2 | High | non-canonical UUID failed open | 3ae5533 | `TestRevocationAuthority/H2_non-canonical_ids_are_refused…` |
| DATA-04 window | High (directive §9) | same-DB restore undetected for up to 60 s | 3ae5533 | `TestRevocationAuthority/pg_restore_into_the_SAME_database…` |
| DATA-04 r2 M2/L1/L2 | Med/Low | last-write-wins; app-clock expiry; scheduler widening | 3ae5533 | `TestLedgerPermits`, `TestLedgerPermitsClock`, `TestRevocationAuthority/L2…` |
| DATA-05 F1 | High | main DB held the key authenticating the ledger's answers | cb22292 | `TestGrantReviewR1/F1…` |
| DATA-05 F2 | Med-High | grant bound the membership, not the person | cb22292 | `TestGrantReviewR1/F2…` |
| DATA-05 F3 | Med | expiry by a DBA-controlled clock; unqualified `now()` | cb22292 | `TestGrantClockSkew` |
| DATA-05 F4 | Med | `AdoptGrant` could bless forged rows | cb22292 | `TestGrantReviewR1/F4…`, `TestGrantLegacyMigration` |
| F-B-3 | Med | grant creation not ledgered | cb22292 | `TestGrantTampering` |

### Key release
| ID | Sev | Finding | Fix | Regression test |
|---|---|---|---|---|
| F-B-1 | High | compromised gateway was a key-release oracle | 73456b0 (ADR-0011 **proposed**) | `make ent-demo` steps G0-G8; mutations M6-M10 |
| F-B-4 | Med | decision trusted the gateway's (issuer, subject) | 73456b0 | `TestHandler`; demo T5/G7 |
| TDF-GW rev2 #1-#7 | Med/Low | gateway-asserted decision endpoint; unkilled checks; O(n) replay cache; clearance; roles/username in capability; no azp allow-list | 73456b0 | `TestHandler`, `TestVerifyUserAdversarial`, `TestReplayCache`, `TestMintBindsUserKeyAndAsset`, `TestPolicyAPIAdminOnly` |
| TDF-GW rev3 N1 | Med | replay-cache global flood | 73456b0 | `TestReplayFloodIsolatedPerSubject` |
| G-OTDF-1/2 | — | upstream: attribute-less policy skips PDP; `dissem` ignored | ccc6dcf (profile) | `TestValidateContainer`, `TestMaliciousContainerRefusedBeforeNetwork` |

### Data Pool / rooms
| ID | Sev | Finding | Fix | Regression test |
|---|---|---|---|---|
| POOL R1 | High | DB trusted API-supplied identity/step-up | 2d199ba | `TestPoolRedeemR1Adversarial` |
| POOL review #1-#3 | Med | NAT lock-out; guest limiter starvation; missing allow audits | 2d199ba | `TestPoolAuthFailureLimitBehindTrustedProxy`, `TestPoolGuestLimiterDoesNotStarveThePool`, `TestEveryMutatingRouteHasAnAuditAction` |
| POOL review #4-#8 | Low | tenant predicates; hidden dataset; failed grant; email compare; invitation UPDATE | 2d199ba | `TestMigrateRefusesPrivilegedOwner`, `TestPoolFailedGrantRequestAbandonsTheGrant`, `TestCanonicalEmail` |

### Security Supervisor
| ID | Sev | Finding | Fix | Regression test |
|---|---|---|---|---|
| SUP-1 | High | one approval → unlimited sensitive capabilities | 8f7ca01 | `TestPGCompromisedSupervisorRole`, `TestPGSensitivityListMatchesGo` |
| SUP-2 | High | DB row not bound to the token | 8f7ca01 | `TestPGRowDerivedFromToken` |
| SUP-3 | Med | fake `approve` event (now detected, not prevented) | 8f7ca01 | `TestPGForgedApprovalIsAudited` |
| SUP-4/5 | Med | cross-tenant audit-lock DoS; tx-start ordering | 8f7ca01 | `TestPGEnforcerBoundToTenant`, `TestPGRevokeAllOrderedByLockNotTxStart` |
| SUP-6..10 | Low | enforcer global; negative anchor; supervisor as approver; bidi chars; PUBLIC EXECUTE | 8f7ca01 | `TestCompromisedIssuerCannotSkipApproval`, `TestCanonicalisation`, `TestPGNoPublicExecuteInSup` |

### Secrets Broker
| ID | Sev | Finding | Fix | Regression test |
|---|---|---|---|---|
| VAULT r1 #1-#4 | Med | lease-admin re-enable; revoke-accessor unproven; policies only in tests; `Validate` missing | 7baac55 | `TestOpenBaoSecretsBroker/terminate_*` (R1-R4) |
| VAULT r1 #5-#10, r2, r3 | Low/Med | redirects, dropped revocations, never-used scopes, result after kill, truncation, operator scope, idempotency, rotator wildcard, alias check, TLS DSN, tampered pre-existing state | 7baac55 | `TestOpenBaoRedirectNotFollowed`, `TestScrubBeforeTruncation`, `…/provision_refuses_tampered_preexisting_state`, `TestRotatorPolicyIsPerSecret`, `TestNewRejectsUnsafeConfig` |

### Rollback anchor
| ID | Sev | Finding | Fix | Regression test |
|---|---|---|---|---|
| ROLLBACK H1 | High | row paste onto an old backup bypassed the anchor | c0e864c | `TestRollbackAnchor/H1_row_paste…` |
| ROLLBACK M1/M2 | Med | false alarms under concurrency; nil Anchor failed open | c0e864c | `TestRollbackAnchor/M1_*`, `…/M2/L1/L2_configuration_fails_closed` |
| ROLLBACK L1-L6, N2-N5 | Low | bootstrap, retain, put error, I/O under lock, config, cold start, permissions, coalescing | c0e864c | `TestAnchor/*` |

### Desktop, sandbox, E2EE
| ID | Sev | Finding | Fix | Regression test |
|---|---|---|---|---|
| DESK-1 | High | decryption stubbed | 22e2421 | `apps/desktop/scripts/e2e-real.sh` (macOS) |
| DESK r1 #1 | Med | login-URL policy accepted duplicate/foreign params | 22e2421 | `session::tests::only_pkce_requests_…` |
| DESK r1 #2/#3, r2 N1 | Med | false SIGNED status; secrets in PR CI; secrets exposed to build code | 22e2421 | CI payload verifier; `scripts/check-release-workflow.rb` |
| DESK r1 #4-#10, r2 N2-N4 | Low | keystore size; logout; reuse cap; stderr framing; state mismatch; deadline; sign-out race; scope | 22e2421 | cargo tests named in `DESKTOP.md` |
| SBX r2 #1 | High | image config acted outside bbinit | 42c0448 | `TestHostileImages` |
| SBX r2 #2-#9, r3 #4/#7 | Med/Low | audit forging; denylist; symlink race; reflection; token in argv; handshake stall; FIFO; flood lock-out | 42c0448 | `TestBrokerAuditBoundedAndEscaped`, `TestPolicyRejectsSymlinkComponents`, `TestBrokerAuthorizerQueryAndReflection`, `TestAgentAndRelayArgs`, `TestBrokerHandshakeFloodDoesNotLockOut`, `TestBrokerFloodWhileRelayWorks` |
| E2EE IKpsk2 | High (design) | responder accepted msg1 without PSK proof | 7105c33 (IKpsk1) | `crates/e2ee-proto/tests/adversarial.rs` — **needs crypto review** |

## 4. Open findings (no fix on `main`)

| ID | Sev | Finding | Source | State |
|---|---|---|---|---|
| ADV-1 | Med | object storage can substitute an **older version** of an asset; key release binds tenant+asset, not version | adversarial-matrix row 11 | open |
| ADV-2 | Low | `payload.mimeType` not integrity-protected (viewer refuses non-PDF) | row 11 | open |
| ADV-3 | Low | gateway `key.capability` audit is best-effort | `TestCapabilityAuditIsBestEffort` | open |
| ADV-4 | Low/Med | denials only logged while the audit store is down; revocation blocked while audit is down | `TestAdversarialAuditUnavailable` | open, human decision |
| ADV-5 | Low | `bbhelper open --file <FIFO>` blocks before the regular-file check (viewer pre-checks) | `services/bbhelper/main.go:362-370` | open |
| ADV-6 | Med | Data Pool tokens not sender-constrained | `services/control/internal/auth/auth.go:135` | open |
| ADV-7 | High (product) | rollback anchor not wired in `cmd/control` (`datapool.go:212`) or `bbkasdecide` (dev opt-out) | readiness 7.5 | in progress (other workstream) |
| DATA-05 F2(a) | Med | membership re-pointed before grant creation | DATA-05.md | in progress (other workstream) |
| VAULT F1 | Med | identity issuer signs any valid workload for the broker | VAULT.md | in progress (other workstream) |
| VAULT F2-F4 | Low | exact-value redaction; scope disable coverage; no `jti` replay in OpenBao JWT auth | VAULT.md | open |
| F-B-2, F-B-5, F-B-11 | Med/Low | gateway→KAS no mTLS; dev keys unencrypted; `bb_app` EXECUTE on `resolve_subject` | TDF-GW.md | open |
| F-B-7/F-B-9 | Info/Low | own capability usable directly at KAS; asset-less policies on direct path | ADR-0011 R5/R6 | documented |
| POOL R1', R2-R4 | Med/Low | API holds the scope key; second scope signer; deny volume; actor semantics; no MFA after redemption | POOL.md | open |
| SUP limits | Med | software approver keys; no external audit anchor; global supervisor/auditor roles; restore revives capabilities | SUPERVISOR.md | open |
| SBX limits | Med | shared VM mounts home; root-ful engine; HTTP-only broker; UDP; no Windows | SANDBOX.md | open |
| DESK-2/3 | Low/Med | zeroization gaps; Windows/Linux E2E; unsigned; glib advisory decision | DESKTOP.md | open |
| DOC-F-2..7 | Low | key ids, `subKey`, symmetric ledger MAC, TLS 1.2, unpinned test images, `ring` | crypto-inventory.md | open |
| E2EE-Q2..Q4, T1-T9 | — | unaudited `snow`, no PQ, software static key, no vectors/fuzz/relay | e2ee-protocol.md | open |
| LEGAL-1..3 | — | patents, MPL obligations, export | docs/legal | counsel |
| flaky-1 | — | `TestDeletionLifecycle/concurrent_legal_hold_and_purge` failed once in a DATA-05 run; passed in the 2026-11-30 baseline | DATA-05.md | unattributed |

## 5. Unresolved risks (not accepted; acceptance is a human act)
- `docs/security/residual-risks.md` RR-1..RR-12 (e.g. superuser bypasses RLS; delivered keys cannot be recalled; no per-object crypto-erasure; desktop ACL on mock runtime).
- Window after the newest rollback checkpoint; trust in the WORM/KMS administrative separation (ADR-0010).
- Gateway availability and re-check oracle (ADR-0011 R1-R6).
- Agent isolation rests on a root-ful engine and a shared VM (ADR-0012).
- Harvest-now-decrypt-later on RSA-2048 wrapped keys and on recorded E2EE traffic (ADR-0013).
- Fully compromised authorized endpoint: out of scope by design.

## 6. Reproducible verification commands

All commands run from the repository root; containers are throwaway, bound to loopback, with per-run secrets. Choose your own container prefix/ports to avoid clashes.

```
make lint && make test                                           # gofmt, vet, staticcheck, unit (-race)
make integration IT=rv-it IT_PG_PORT=55432 IT_S3_PORT=55434 IT_BAO_PORT=55436 IT_ARGS='-v'
make secrets-broker-it SB_IT=rv-sb SB_BAO_PORT=56600 SB_PG_PORT=56601
make vault-it                                                    # prototype broker
make ent-build                                                   # bbhelper module: build, vet -tags ent, go test -race
BB_ENT_NAME=rv BB_ENT_PORT_BASE=181 make ent-demo                # OpenTDF dev stack, TestEnterpriseDemo
BB_ENT_NAME=rv BB_ENT_PORT_BASE=181 MUTANTS=M6,M7 make ent-mutation
# adversarial ent tests on a running stack:
BB_ENT_NAME=rv BB_ENT_PORT_BASE=181 bash infra/dev/opentdf/up.sh && source infra/dev/opentdf/.state/env && \
  (cd services/bbhelper && go test -count=1 -tags ent -run TestAdversarialStorageAndOutage -v -timeout 30m ./enttest/)
cd crates/e2ee-proto && cargo test --locked
cd apps/desktop && npm ci && npm test && bash scripts/stage-helper.sh && (cd src-tauri && cargo test --locked)
cd apps/desktop && bash scripts/e2e-real.sh                      # macOS only, real decrypt path
# audit chain verifier (cmd/bbauditverify) is exercised by TestPGTamperedAuditDetected in make integration
```

The 2026-11-30 baseline outputs of these commands are in `docs/work/evidence/ADVERSARIAL.md`.

## 7. What the reviewer is asked to produce
1. Findings with severities for each scope in §1.
2. Which invariants (`security-invariants.md`) and claims (`adversarial-matrix.md`) could and could not be verified.
3. A yes/no on each question in `adr-decisions.md`.
4. Whether any RR-* or ADV-* risk can be accepted.

Only then may a status move to HUMAN_REVIEWED, and only for the scope actually reviewed.
