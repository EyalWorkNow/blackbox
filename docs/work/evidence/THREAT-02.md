# THREAT-02 evidence — adversary analysis (STRIDE)

- Date: 2026-11-29 · Author: Claude (SEC workstream agent) · Review: none yet
- State: **IMPLEMENTED (doc) · AI_AUTHORED · awaiting AI_REVIEW and HUMAN_REVIEW (SEC)**. No human approval has been given or is implied.

## Produced
| Artifact | Location |
|---|---|
| Adversary catalogue (external, malicious tenant, malicious guest, malicious/compromised tenant admin, provider/infra operator, compromised endpoint, authorized insider, supply chain, DoS, hostile file author) | `docs/security/threat-model.md` §2.1 |
| STRIDE table T-001..T-072: flow/boundary, STRIDE category, adversary, threat, mitigation with implementing task ID, residual L/M/H, test reference | §2.2 |
| Accepted-by-design list | §2.3 |

## Acceptance criterion: "Each threat has mitigation, residual risk and test reference"
Every row has all three. Test references are either a master-plan scenario (E01–E20), an existing test (`contracts_test.go`, govulncheck in `make ci`), or a named negative test flagged **(planned)** — those tests do not exist yet and must not be counted as evidence.

Mechanical coverage check executed on the table (shell loop over rows): every trust boundary TB-1..TB-17, every flow F1..F7 and every adversary ID appears in at least one row; 72 rows.

## Not yet verifiable
- All mitigations are unimplemented; residual ratings assume the named task meets its acceptance criterion.
- Rows depending on upstream semantics (T-007, T-021, T-053, T-011) must be re-rated after OSS-01/02/03 and VIEW-04.
- Planned negative tests need owners to add them to `docs/work/traceability.md` when written (that file was not edited here, per scope).

## Highest-severity items (for review focus)
T-001 direct KAS call, T-021 cross-tenant unwrap, T-020 cross-tenant IDOR, T-024 worker RCE pivot, T-048 restore resurrects revocation, T-050/T-052 update channel and signing key, T-043 operator content access, T-063 recovery bypass, T-010 destruction on denial, T-045 audit-down privileged change.
