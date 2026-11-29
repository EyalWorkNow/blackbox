# THREAT-04 evidence — abuse and recovery rules

- Date: 2026-11-29 · Author: Claude (SEC workstream agent) · Review: none yet
- State: **IMPLEMENTED (doc) · AI_AUTHORED · awaiting AI_REVIEW and HUMAN_REVIEW (SEC)**. No human approval has been given or is implied.

## Produced
`docs/security/abuse-and-recovery.md`:
- AR-1..AR-8: no destruction/mutation on denied, failed, offline or malformed open; no self-destruct feature; denial UI local-only; failed auth never triggers deletion; quota/billing never deletes; reconciliation never deletes referenced objects; revoke ≠ delete; rotation never deletes keys mid-way.
- Reversibility classes and a 12-row dual-approval operations list (KEK destruction, KAS key destruction, tenant purge, early asset purge, legal-hold lift, backup deletion, restore to production, recovery custodian action, break-glass, support content grant, trusted KAS/IdP mapping change, signing-key rotation) with approvers, delay and preconditions.
- Break-glass procedure (7 steps; never grants KEK unwrap or KAS rewrap).
- Single-device recovery: custodian quorum, immediate suspension, delay with notifications, recovery authorises exactly one normal enrollment, explicit prohibitions.
- Audited event catalogue conforming to the existing audit action pattern, and the mandatory-audit rule.

## Acceptance criterion: "Unauthorized attempts never cause permanent data loss"
Specified (AR-1..AR-8, mapped to T-010, T-042, T-060). Verification requires DESKTOP-04's `neg/denied_open_hash_unchanged` and E02/E17/E19 — all **planned**, none exist.

## Not yet verifiable / open
- Provider-side dual approval cannot currently be satisfied (single human, OPEN-002/003) → R-016.
- Delay and expiry durations: OPEN-006.
- Pending-operation data model belongs to DATA-01.
- Audit schema gap noted (abuse-and-recovery §6): target.type enum lacks pending_operation/key_version/backup/legal_hold/privileged_session/support_grant — AUDIT-01 to add.
