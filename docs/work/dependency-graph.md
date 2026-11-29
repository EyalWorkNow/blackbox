# Dependency graph and acceptance criteria (2026-11-29)

Statuses use the vocabulary of `MASTER_DIRECTIVE.md` §16. PR numbers are GitHub PRs in this repository.

```mermaid
graph TD
  FOUND[FOUND ✓] --> DATA02[DATA-01/02 isolation ✓IT·AIR]
  DATA02 --> DATA03[DATA-03 tx boundaries #5 ✓IT·AIR]
  DATA03 --> DATA04[DATA-04 lifecycle + revocation authority #7 ✓IT·AIR-r1]
  DATA03 --> POOL[POOL/ROOM #8 IT·AIR]
  DATA04 --> POOL
  DATA04 --> TDF[TDF gateway/KAS #9 IT]
  TDF --> DESK[DESKTOP viewer #6 IT, decrypt stubbed]
  E2EE[E2EE protocol: research] --> SUP[Desktop Security Supervisor]
  SANDBOX[SANDBOX: research] --> AGENT[AGENT runtime]
  VAULT[VAULT: research] --> BROKERS[Brokers]
  SUP --> AGENT
  AGENT --> BROKERS
  BROKERS --> POLICY[POLICY approvals/capabilities]
  E2EE --> MOBILE[MOBILE iOS/Android]
  POLICY --> MOBILE
  DATA04 --> AUDIT[AUDIT store + kill switch]
  POLICY --> AUDIT
  SUPPLY[SUPPLY signing/update] --> RELEASE[RELEASE gates §20]
  AUDIT --> RELEASE
  MOBILE --> RELEASE
  DESK --> RELEASE
  QA[QA adversarial] --> RELEASE
  SEC[SEC human review] --> RELEASE
```

## Merge order (re-verified against the actual git graph)
1. **#5 DATA-03** — base `main`. Contains the merged isolation review 2. All checks green.
2. **#7 DATA-04** — base #5. Stacked on #5's history; must merge after it.
3. **#8 POOL** — currently based on #5. It is being rebased onto #7 because it must use `bb.apply_entry`. Merge after #7.
4. **#9 TDF** — currently based on `main` (independent history). It is being rebased onto #7 to use `bb.access_allowed`. Merge after #7. Independent of #8.
5. **#6 DESKTOP** — base `main`, independent code. Once the real helper from #9 replaces the stub, it depends on #9.
6. Research branches (`e2ee/protocol`, `vault/architecture`, `agent/isolation-research`) and `plan/master-directive` are docs and prototypes. They are independent and can merge in any order.

This is a dependency order, not merge authorisation. Every merge needs green CI and a human approval (OPEN-002).

## Next tasks with acceptance criteria
| Task | Track | Acceptance criterion | Depends on |
|---|---|---|---|
| DATA-04 AI review r2 (freshness + scheduler) | DATA | independent review; every High fixed with a test and a mutation | #7 |
| WORM + KMS ledger checkpoint | DATA/INFRA | joint DB+ledger rollback older than the checkpoint interval → reconcile and decisions refuse; the KNOWN LIMITATION test flips | cloud account + KMS decision (human) |
| Clock-skew tests | DATA | DB/app clock ±N s: no ALLOW that would be DENY with a correct clock | — |
| Rebase POOL on #7; guest revocation, rate limits, step-up | POOL | forwarded link, revoked guest and replayed invitation all fail; every tracked change is ledgered | #7 |
| TDF: TLS, PKCE, `bb.access_allowed` | TDF | demo 1–10 over TLS; unreconciled DB → key release denied; direct KAS 401 | #7 |
| E2EE protocol selection + prototype | E2EE | relay tamper/replay/substitution/downgrade fail in tests; SEC approval recorded | — |
| VAULT architecture + OpenBao prototype | VAULT | agent identity uses a secret without reading it; revocation effective; cross-tenant fails | — |
| Protected Workspace prototype (macOS/Linux) | SANDBOX | child cannot read outside its dir, reach the network directly, or see the brokered secret | — |
| Approval capability design | POLICY | the §8 binding list enforced by signature and re-checked at execution; replay and parameter-swap tests fail | AGENT, E2EE |
| Desktop macOS CI + lifecycle tests | DESKTOP | install/update/uninstall/crash recovery pass on 3 OSes | — |
| Supply chain: SBOM + signing plan | SUPPLY | SBOM in CI; signing/update design with TUF/Sigstore evaluation | certificates (human, cost) |
