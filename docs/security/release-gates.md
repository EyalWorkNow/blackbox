# Release gates (master directive §20), evidence status (2026-11-29)

| Gate | Evidence required | Current evidence | State |
|---|---|---|---|
| A compromised relay cannot decrypt the E2EE channel | protocol + implementation + tests where a malicious relay tampers, replays, substitutes and downgrades; independent crypto review | none (research running) | BLOCKED on E2EE |
| An unauthorised device cannot act | hardware-backed device keys, enrolment/revocation tests per OS | DB row + revocation permanence only | NOT_STARTED |
| An isolated agent cannot bypass its permissions | per-OS sandbox + brokers + adversarial suite (§10) | none | NOT_STARTED |
| Secrets are never exposed outside policy | vault + brokered use + redaction/canary tests | none | NOT_STARTED |
| A restore does not undo revocation (within the stated model) | real restore tests | same-DB `pg_restore`, partial restore, new-DB restore, ledger rollback/tamper: all deny. **Joint DB+ledger rollback: not covered** | PARTIAL (INTEGRATION_TESTED) |
| No unauthorised key-release path | direct-KAS tests, policy binding, tenant isolation | demo step 10 (dev); hardening in progress | PARTIAL |
| No cross-tenant leakage | two-tenant negative tests everywhere | DB, pool API, lifecycle, scheduler | PARTIAL (no human review) |
| Approvals cannot be reused | capability design + replay tests | none (ledger receipts show the pattern) | NOT_STARTED |
| Forged updates are rejected | signed update channel + tests | none | NOT_STARTED (HB-6) |
| Recovery mechanisms tested | restore drills | DB/ledger restore tests | PARTIAL |
| Every supported OS passed integration and security tests | CI matrix + real devices | Windows and Linux CI for the desktop shell; no macOS; no device tests | PARTIAL |
| Independent human security review | report | none | BLOCKED (HB-2) |
| No open Critical/High | tracker | all AI-review Highs fixed; human review pending | PENDING |
| Every residual risk documented and accepted | `residual-risks.md` + sign-off | documented, not accepted | PENDING (human) |
