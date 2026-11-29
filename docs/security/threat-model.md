# Threat model

Status: THREAT-01..04 NOT_STARTED (prerequisite FOUND in progress). This file is the single threat model; THREAT tasks fill the sections below.

## Fixed product invariants (from master plan, non-negotiable)
- A denied open never mutates or destroys a file (THREAT-04, DESKTOP-04).
- Revocation stops *new* decryption authorization; already-acquired plaintext is not recallable.
- Copying ciphertext is not a breach by itself.
- IP/network is a supplementary condition, never identity.
- No universal screenshot-prevention, zero-knowledge-in-server-render, or certification claims.
- No cross-tenant pooling or training on customer data.
- No custom cryptographic primitives.

## Trust boundaries present in code today
| Boundary | Where | Control | Test |
|---|---|---|---|
| Network → control API | `services/control/cmd/control` | dev binds loopback only (startup refusal otherwise); fixed public error messages; server-generated correlation IDs; request size/time limits | `config_test.go`, `main_test.go`, `scripts/smoke.sh` |
| Service → audit sink | `packages/contracts/audit-event.schema.json` | closed schema, no secret/plaintext fields | `contracts_test.go` |

## Sections to be produced
1. Assets and data flows, SaaS and on-prem (THREAT-01)
2. STRIDE per flow incl. malicious tenant, guest, admin, endpoint compromise, supply chain, DoS (THREAT-02)
3. Assurance tiers: managed desktop / browser guest / encrypted export / server-rendered (THREAT-03)
4. Abuse and recovery: dual approval, break glass (THREAT-04)
