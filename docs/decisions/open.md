# Open decisions

| ID | Question | Blocking? | Interim default | Owner | Status |
|---|---|---|---|---|---|
| OPEN-001 | Dev machine has ~4 GB free disk; Colima VM + Keycloak/OpenBao/OpenTDF/Postgres/MinIO images need ~20 GB. | Blocks INFRA-01 and every real-integration test (OSS-01/02, DATA, IAM…). | Continue non-container work; run container-based integration in GitHub Actions Linux runners where possible. | Product owner (free disk) | OPEN |
| OPEN-002 | Single human GitHub account: a required second-reviewer rule cannot be satisfied, and the author cannot approve their own PR. | Partial (FOUND-03 independent-approval part). | Require status checks + PR; human review count 0 until a second human (SEC/QA) joins. Recorded as unresolved control. | Product owner | OPEN |
| OPEN-003 | No human SEC / QA reviewer named. Plan requires independent human security approval for security-sensitive changes and SEC approval of crypto selection (OSS-04). | Blocks VERIFIED on security-sensitive tasks and G1. Does not block implementation. | Mark such tasks `REVIEW (awaiting human SEC)`. | Product owner | OPEN |
| OPEN-004 | Windows hardware with TPM 2.0, MDM/Intune and interactive session for DEVICE-01, VIEW-04, WATER-04, E15. | Blocks those tasks' verification only. | Windows CI runners for build/unit tests; document gaps. | Product owner | OPEN |
| OPEN-005 | GitHub plan features for private repos (branch protection/rulesets, secret scanning, push protection, code scanning) may require Pro / Secret Protection. | Partial FOUND-03. | Configure whatever API accepts; gitleaks + govulncheck in CI as compensating controls. | Product owner (cost) | OPEN — see FOUND-03 evidence |
| OPEN-006 | Numeric targets (file sizes, concurrent viewers, lease/revocation window, p95, RPO/RTO). | Before G3 only. | None; derived from measured baselines later. | ARCH + product owner | OPEN |
| OPEN-007 | Project licence (proprietary vs. source-available) and copyright holder entity. | No (before first external distribution). | All rights reserved; no LICENSE file. | Product owner | OPEN |
