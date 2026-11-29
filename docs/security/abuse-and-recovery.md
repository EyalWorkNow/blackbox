# Abuse and recovery rules (THREAT-04)

Status: IMPLEMENTED (doc) · AI_AUTHORED · awaiting AI_REVIEW and HUMAN_REVIEW (SEC). Normative for DESKTOP-04, DEVICE-04, CRYPTO-04, DATA-04, OPS-02, OPS-04, ADMIN-01/04.

Acceptance criterion: **unauthorized attempts never cause permanent data loss.**

## 1. No destruction on denial (rule set AR)

| ID | Rule | Implementing task | Test |
|---|---|---|---|
| AR-1 | No code path may modify, truncate, delete, rename, re-encrypt, or change timestamps/ACLs of a `.blackbox` file or stored object as a consequence of a denied, failed, offline, or malformed open. The viewer opens containers read-only (OS share mode read). | DESKTOP-04 | `neg/denied_open_hash_unchanged` (planned): sha256 + mtime before/after for deny reasons ACCESS_DENIED, DEVICE_UNAPPROVED, POLICY_EXPIRED, network-denied, KAS down, malformed, offline; E02 |
| AR-2 | No "self-destruct", "wipe after N failed attempts", or "remote kill" feature for files. Repeated failures may only rate-limit and alert. Policy grammar (POLICY-01) has no destructive action. | POLICY-01 | grammar truth table has no destructive verb; `lint/forbidden_security_claims` ("self-destruct") |
| AR-3 | Denial UI = bundled local cat illustration + accessible reason text from bounded reason codes; no network fetch for the asset. | DESKTOP-04 | `neg/denial_screen_no_network` (planned) |
| AR-4 | Server-side, failed authorization never triggers deletion, purge, KEK disable, or grant removal. Automatic responses are limited to: rate limit, session revoke for the *attacking* session, device suspend (reversible), alert. | POLICY-02, OPS-03 | `neg/failed_auth_no_state_mutation` (planned) |
| AR-5 | Quota or billing failure blocks new writes only; never deletes or exposes data (ADMIN-03 AC). | ADMIN-03 | `neg/quota_exceeded_no_delete` (planned), E19 |
| AR-6 | Storage reconciliation never deletes referenced objects; orphans are quarantined (STORAGE-04 AC). | STORAGE-04 | STORAGE-04 tests |
| AR-7 | Revocation ≠ deletion. Revoke removes future authorization; ciphertext, versions and audit remain. Irreversible deletion is a separate, dual-approved operation (§3). | CRYPTO-04, DATA-04 | `neg/revoke_keeps_ciphertext` (planned) |
| AR-8 | Rotation/rewrap writes new versions and switches atomically; the old wrapped key remains usable until rewrap verified (no key deleted mid-rotation). | CRYPTO-04 | CRYPTO-04 rotation test |

## 2. Reversibility classes
| Class | Examples | Required approval |
|---|---|---|
| Reversible | grant revoke, device suspend, guest revoke, room unpublish, tombstone (soft delete) | Single authorized admin + step-up for privileged ones; audited |
| Delayed-irreversible | tenant purge, asset purge after tombstone, KEK/KAS key destruction, backup early expiry | Dual approval + cooling-off delay + legal-hold check (§3) |
| Bypass-of-control | recovery custodian replacement of sole device, break-glass, support content grant | Dual approval or quorum + notifications + post-review (§4, §5) |

## 3. Dual-approval operations
Two distinct humans, each authenticated with WebAuthn step-up, neither may be the requester's alias; the approver sees the exact operation diff. Approvals expire (OPEN-006). Server enforces; UI only displays. All entries below are implemented as a generic `pending_operation` with `requester`, `approver`, `delay_until`, `legal_hold_checked`, `executed_at`.

| Operation | Approvers (both required) | Delay before execute | Preconditions | Task |
|---|---|---|---|---|
| Delete / disable tenant KEK (crypto-shred) | Tenant owner + second tenant admin (SaaS: plus provider SEC acknowledgment) | Yes (cancellable) | No legal hold; backup copy policy stated; impact report (assets affected) shown | CRYPTO-04 |
| Destroy KAS private key version | Provider SEC + OPS (on-prem: customer key custodians) | Yes | No container references key version (reference scan) or rewrap complete | CRYPTO-04 |
| Tenant purge (all data) | Tenant owner + second admin; SaaS offboarding also provider OPS | Yes | Export offered; no legal hold; backups expire per schedule, not instantly | DATA-04 |
| Asset purge before retention end | Data owner + tenant admin | Yes | No legal hold | DATA-04, POOL-04 |
| Lift legal hold | Two tenant admins with `legal_hold` role | No | — | DATA-04 |
| Backup early deletion / retention-lock change | OPS + SEC | Yes | — | OPS-02 |
| Restore into production | OPS + SEC | No | Revocation journal replay plan verified (E13) | OPS-02 |
| Recovery custodian action (§5) | Two custodians (quorum) | Yes | Owner notified | DEVICE-04 |
| Break-glass activation (§4) | Requester + one approver from break-glass roster | No (emergency) | Incident ID | OPS-04 |
| Support content-access grant | Tenant admin grants, provider support lead approves | No | Time-box, scope to asset/job | ADMIN-04 |
| Change trusted KAS / IdP / federation admin mapping | Two tenant admins | No | — | CRYPTO-01, IAM-04 |
| Release signing key rotation / revocation of trust | OPS + SEC | No | — | SUPPLY-02/04 |

Single-admin tenants: dual-approval operations are **unavailable** (not bypassed) until a second admin exists or a recovery custodian is configured; the UI says so during onboarding (ADMIN-02). Single human staffing of the provider (OPEN-002/003) means provider-side dual approval cannot yet be satisfied — recorded as R-016.

## 4. Break-glass procedure (provider or on-prem operator)
1. **Preconditions:** declared incident (OPS-03) with ID; normal JIT path (OPS-04) unavailable or too slow.
2. **Credentials:** dedicated per-person break-glass accounts, WebAuthn hardware key, held offline; no shared password. Not usable for tenant content: break-glass grants infra/admin access, never KMS unwrap for tenant KEKs and never KAS rewrap.
3. **Activation:** requester + one approver from roster (§3); system issues time-boxed elevation (short, OPEN-006), session recorded.
4. **Alerting:** immediate alert to SEC channel and, where a tenant's scope is touched, tenant admin notification (unless the incident is a confirmed tenant-admin compromise; then delayed with justification recorded).
5. **Logging:** every command/API call through the elevated session to the append-only audit sink (TB-7) under a principal that cannot write/delete audit.
6. **Close:** elevation auto-expires; credentials rotated; post-incident review within the incident record lists every action; findings to risk register.
7. **Drill:** OPS-04 AC requires a successful break-glass drill before G3.

## 5. Single-device policy recovery (DEVICE-04, E17)
Context: tenant policy "one approved device per user". Losing it must not create a global bypass.

| Step | Rule |
|---|---|
| Setup | Tenant designates ≥2 recovery custodians (not the user; at least one not a tenant admin if possible). Custodians are identities in the IdP with WebAuthn. No shared recovery secret or master key exists. |
| Request | User (re-authenticated, MFA) or admin opens a recovery request naming the lost device. Lost device is **suspended immediately** (reversible) — new leases fail (E02/DEVICE-02 AC). |
| Approval | Quorum of 2 custodians approves after out-of-band identity verification recorded as free-form checklist outcome (not content). |
| Delay | Cooling-off delay with notifications to user's verified contacts and tenant admins; any custodian or the user can cancel. |
| Replacement | New device enrolls through the normal path (challenge, TPM key, approval) — recovery does not issue a lease, token, or key; it only authorises *one* replacement enrollment. Old device moves to `revoked`. |
| Prohibited | Recovery cannot: grant access to assets the user did not have, bypass network/classification conditions, extend leases, export plaintext, or be applied tenant-wide. |
| Test | E17 + `neg/recovery_single_custodian` (planned), `neg/recovery_does_not_issue_lease` (planned). |

## 6. What is audited
Event names follow `^[a-z_]+\.[a-z_]+$` (AUDIT-01 schema). All carry actor, tenant, target, decision, reason_code, policy_version, correlation_id, UTC time; none carry plaintext, keys, tokens, or recovery answers.

| Category | Events |
|---|---|
| Access | `view.open` (allow/deny + reason), `view.renew`, `view.close`, `view.revoked_close`, `room.view`, `export.encrypted`, `export.plaintext` |
| Authorization changes | `grant.create`, `grant.revoke`, `policy.change`, `room.publish`, `invite.create`, `invite.redeem`, `invite.redeem_denied` |
| Device | `device.enroll`, `device.approve`, `device.suspend`, `device.revoke`, `device.challenge_replay` |
| Identity | `session.login`, `session.mfa_fail`, `session.refresh_reuse`, `role.change` |
| Dual approval | `pending_op.request`, `pending_op.approve`, `pending_op.cancel`, `pending_op.execute`, `pending_op.expire` |
| Destructive | `asset.tombstone`, `asset.purge`, `tenant.purge`, `key.rotate`, `key.destroy`, `legal_hold.set`, `legal_hold.lift` |
| Recovery / emergency | `recovery.request`, `recovery.approve`, `recovery.complete`, `breakglass.activate`, `breakglass.command`, `breakglass.expire`, `support.grant`, `support.access` |
| Integrity | `backup.restore_start`, `backup.revocation_replay`, `backup.restore_complete`, `audit.sink_unavailable` |

Schema gap: the current `target.type` enum in `packages/contracts/audit-event.schema.json` has no value for pending operations, keys, backups, legal holds, break-glass sessions or support grants. AUDIT-01 must add them (e.g. `pending_operation`, `key_version`, `backup`, `legal_hold`, `privileged_session`, `support_grant`) before these events can be emitted; not edited here (out of THREAT scope).

Mandatory-audit rule: every event in Authorization changes, Device (except challenge_replay), Dual approval, Destructive, and Recovery/emergency is written through the transactional outbox in the same transaction as the change; if the outbox write fails the change fails (AUDIT-02 AC).
