# THREAT-01 evidence — assets and trust boundaries

- Date: 2026-11-29 · Author: Claude (SEC workstream agent) · Review: none yet
- State: **IMPLEMENTED (doc) · AI_AUTHORED · awaiting AI_REVIEW and HUMAN_REVIEW (SEC)**. No human approval has been given or is implied.

## Produced
| Artifact | Location |
|---|---|
| Deployment profiles (SaaS multi-tenant vs isolated on-prem) | `docs/security/threat-model.md` §1.1 |
| Trust classes K/C/S/M/I | §1.2 |
| Asset inventory A01–A23 (plaintext, ciphertext, DEK, KEK, KAS private keys, policy objects, metadata, OIDC tokens, refresh tokens, device keys, enrollment challenges, leases, audit logs, backups, search index, worker scratch, admin credentials, signing keys, plus service-account/connector/webhook secrets, invitation tokens, recovery custodian material, watermark mapping, telemetry) — each with owner role, SaaS location, on-prem location, retention/destruction rule, trust class | §1.3 |
| Trust boundaries TB-1..TB-17 with controls and implementing task | §1.4 |
| Mermaid data-flow diagrams F1 protect, F2 open (lease + KAS rewrap), F3 revoke, F4 Data Pool upload opaque vs trusted ingest, F5 guest room view, F6 admin policy change, F7 backup/restore; every crossing labelled TB-n | §1.5 |

## Acceptance criterion: "Every asset has owner, location, retention and trust classification"
Addressed by table §1.3: every row has all four columns filled for both profiles. Numeric retention values are deliberately not given — they depend on OPEN-006; each row states the bounding rule instead.

## Starting state
Only two trust boundaries exist in code (loopback-bound control API stub, closed audit schema); recorded unchanged in the "Trust boundaries present in code today" section. All other assets and flows describe the target architecture of the master plan, not running code.

## Not yet verifiable
- Upstream assumptions marked *(confirm OSS-01)* / *(confirm OSS-03)*: whether the OpenTDF SDK wraps the DEK to a KAS public key client-side, which manifest fields are plaintext, whether KAS keys can stay in KMS, Keycloak refresh-token reuse detection, Windows capture-exclusion behaviour.
- Mermaid diagrams were written by hand; rendering was not validated with a Mermaid renderer in this task (no renderer installed). Verification step: render in GitHub preview or mermaid-cli.
- No tests: THREAT-01 is a document task. Commands run: none beyond reading the repository.
- Retention numbers: OPEN-006.

## Residual risk / downstream
New register entries R-010..R-026. Downstream owners: DATA-01 (schema must carry tenant on every asset row), CRYPTO-01/03, AUDIT-02 (revocation journal used by F7), OPS-02.
