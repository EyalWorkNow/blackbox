# Decisions and actions that need a human (2026-11-29)

These are tracked separately from active work. Nothing here is bypassed or self-approved.

| ID | Needs | Blocks | Default meanwhile |
|---|---|---|---|
| HB-1 | Merge approvals for #5 → #7 → #8/#9 → #6 (one human account, so no second reviewer: OPEN-002) | integration into `main` | keep developing on stacked branches |
| HB-2 | Human security reviewer (OPEN-003): every SECURITY DEFINER function, ledger receipts, the revocation authority, the KAS gateway | every HUMAN_REVIEWED / SECURITY_APPROVED status | AI review only, labelled as such |
| HB-3 | Crypto approvals (OPEN-009): E2EE protocol choice, RSA-OAEP-SHA1 vs alternatives in OpenTDF, ledger HMAC-SHA256 design | E2EE implementation beyond prototype, TDF production | everything marked PROPOSED |
| HB-4 | Counsel: OpenTDF patents (OPEN-008), object-storage licences (OPEN-010), licences of E2EE/vault candidates | commercial release | prototypes only |
| HB-5 | Cloud account + KMS for the WORM ledger checkpoint (cost) | closing the joint-rollback limitation (G5) | documented KNOWN LIMITATION + test |
| HB-6 | Code-signing certificates (Apple Developer ID, Windows Authenticode/EV), plus an update-signing key ceremony (cost) | signed desktop releases, secure update (G7) | unsigned CI builds, never distributed |
| HB-7 | Windows hardware with TPM/MDM (OPEN-004) | DEVICE-01 attestation, capture-protection testing | CI runners only |
| HB-8 | Make the desktop CI jobs required checks (branch-protection change) | — | jobs run, not required |
| HB-9 | Licence for BLACKBOX itself (OPEN-007) | external distribution | all rights reserved |
| HB-10 | Numeric targets: revocation window, p95, RPO/RTO, max file size (OPEN-006) | G3 load gates | measured baselines |

## Resolved on 2026-11-29
- Gitleaks false positive (fake test token in `desk/windows-viewer` history). Option 1 was approved and done:
  - The value was verified synthetic (`0123456789abcdef` × 2). It is not a secret, so no revocation was needed.
  - The branch was verified unmerged with no dependents.
  - It was rewritten in an isolated clone; the final tree is byte-identical.
  - It was pushed with `--force-with-lease` pinned to the observed head (`7144cf5 → 6030de9`).
  - gitleaks reported "no leaks found" across every ref the CI scans.
  - No allowlist was added.
  - The same string remains in synthetic audit-contract fixtures on `main`, which gitleaks does not flag. That is outside the approval and was left untouched.
