# enterprise-onprem (persistent file protection: OpenTDF KAS + BLACKBOX gateway + control plane)

**Status: BLOCKED.** Not supported. The only running form is the DEV vertical slice `make ent-up` / `make ent-demo`
(`infra/dev/opentdf`, TDF-GW evidence), which this workstream did not re-run (its port layout cannot fit the
assigned range). Blockers:
- OPEN-008: OpenTDF is not legally cleared for commercial distribution (docs/legal/).
- OPS-F1: rollback anchor not wired into `bbkasdecide` (`BBKD_ROLLBACK_ANCHOR=disabled-dev-only` required; dev-environment gating in PR #30).
- spof.md S5/S6: capability authority key is per process (no multi-instance JWKS); KAS HA not evaluated.
- Dev CA only; no PKI with overlapping CA bundles (certificate-rotation.md OPS-C1).
- KAS key rotation untested (key-rotation.md OPS-K3).

## Intended topology
Customer data center: OpenTDF platform/KAS (behind `bbkasgw`, never routed directly), `bbkasgw` (only client
endpoint), `bbkasdecide` (mTLS from gateway/admin only; public JWKS on the internal network), PostgreSQL (TLS
`hostssl` only), customer IdP, HSM/KMS for KAS keys (docs/security/kas-ha-kms-design.md), WORM storage for the anchor.

## Hardware / network (estimates, not load-tested)
Gateway + KAS: 2 vCPU / 4 GB each; control plane 2 vCPU / 2 GB; PostgreSQL 4 vCPU / 16 GB. Only the gateway port is
reachable by clients; KAS port must not be routed (it is published in dev only as a bypass probe).

## Config template
`infra/dev/opentdf/compose.yaml` + `opentdf.yaml` are the reference for every setting (`BBKD_*`, KAS keyring).
They are DEV values and must not be reused as-is.

## Install / upgrade / troubleshooting
Dev: `make ent-up && make ent-demo`; rotate certificates per certificate-rotation.md; upgrade = `make ent-down`,
pull, `make ent-up` (state kept). Production procedures: none (blocked).

## Acceptance criteria
1. OPEN-008 cleared by counsel. 2. Anchor wired into `bbkasdecide`; joint rollback detected in an e2e test.
3. Two `bbkasdecide` instances behind one issuer (shared JWKS) with a failover test. 4. KAS key rotation
(`legacy` key) e2e test: old TDFs decrypt, new TDFs use the new key. 5. HSM-backed KAS keys. 6. Human approvals.
