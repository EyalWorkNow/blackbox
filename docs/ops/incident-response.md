# Incident response playbooks

Status: DOCUMENTED. None of these playbooks has been drilled with people. Each lists what the system does by
itself (verified by a test) and what humans must do. Severity: SEV1 = possible unauthorized key release or
data exposure. Always: open an incident record, preserve logs (`control` JSON logs, reconciler logs,
`bb.outbox` audit events, ledger `entries`), and do not "fix" evidence (no ledger edits, no `DISABLE TRIGGER`).

## 1. Key compromise
| Key | Immediate containment | Recovery |
|---|---|---|
| Scope key | it lets the holder mint tenant scopes in the main DB **only with DB access**; revoke DB network access of unknown hosts; rotate DB passwords | rotate (key-rotation.md §Scope key, maintenance window) |
| Ledger receipt key | the holder can forge ledger receipts that `bb.apply_entry` accepts → could forge "restore"/"un-revoke" changes in the main DB (the online state check uses the STATE key and still denies) | cannot be rotated (OPS-K2): re-found the ledger (new id), re-reconcile, treat history as unverified |
| Ledger state key | the holder can forge online state answers → could make decisions allow | overwrite the state key + restart decision processes (fail-closed window); review KAS decisions since compromise |
| Capability signing key (process memory) | restart `bbkasdecide` (new key, new kid); capabilities expire ≤ 5 min | investigate host |
| KAS private key | stop the KAS; every TDF wrapped to it is exposed to the holder | upstream key rotation + re-wrap (OPS-K3); notify affected tenants |
| Desktop signing keys | revoke certificates with the CA / Apple; pull releases | code-signing.md |

## 2. Gateway compromise (`bbkasgw`)
System behaviour (tested, TDF-GW/ADR-0011): the KAS releases keys only against a control-plane capability bound
to the end user's DPoP key; the gateway alone cannot obtain keys for users who are not present.
Human steps: isolate the gateway host; rotate its mTLS client certificate (certificate-rotation.md) so the
control plane rejects it; restart `bbkasdecide` (capability key); review decisions logged by `bbkasdecide`
for unusual subjects/volumes; rebuild the gateway from a verified artifact (`gh attestation verify`).

## 3. Rollback detected
Signals: reconcile refused with `ledger rolled back` / `entry missing`; anchor `ErrRolledBack`;
ops-listener `/readyz` `authz_ready` fail; `bb_check_ok{check="authz_ready"} 0`.
System behaviour (tested): decisions fail closed until a consistent, current state is reconciled
(`TestRestoreReconciliation`, `TestOpsBackupRestoreDrill`, `TestRollbackAnchor` when wired).
Human steps: do NOT re-bootstrap the anchor or point the reconciler at another ledger to "get green".
Establish which store went back (compare MANIFEST seqs, WORM checkpoints, audit events in the SIEM); restore
the newest trustworthy ledger; reconcile; only then re-bootstrap the anchor with the inspected head
(`BootstrapHead`). Revocations that exist only in the audit trail must be re-issued.

## 4. Audit / ledger chain broken
Signals: `ledger: hash chain broken at seq N`; `bbauditverify` failure.
System behaviour (tested, DATA-04 M20): reconcile refuses; decisions stay closed.
Human steps: freeze the ledger database (revoke writer role logins), snapshot it, compare with backups and
WORM checkpoints to find the first divergent seq; the ledger is append-only for the writer, so a break means
owner/superuser access — treat as SEV1 database compromise (rotate all DB credentials, keys per §1).

## Contacts / escalation
Not defined (no on-call exists). A human must fill in owners and paging before any production use.
