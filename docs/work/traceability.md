# Traceability: acceptance scenarios → tasks → tests → evidence

Tests column is filled only with tests that exist and run. "—" means not yet implemented.

| Scenario | Expected | Tasks | Tests | Evidence |
|---|---|---|---|---|
| E01 arbitrary bytes round-trip | exact hash | CRYPTO-02, OSS-01 | — | — |
| E02 ciphertext on unapproved device | denied, file unchanged | DEVICE-01/02, DESKTOP-04, POLICY-03 | — | — |
| E03 approved device, forbidden network | denied | DEVICE-03, POLICY-01 | — | — |
| E04 replay enrollment challenge | denied | DEVICE-01/02 | — | — |
| E05 revoke while viewer open | new leases denied; closes within bound | POLICY-04, DESKTOP-03 | — | — |
| E06 KAS down | no new decrypt | POLICY-03, QA-04 | — | — |
| E07 tampered manifest/ciphertext | integrity failure | CRYPTO-01, OSS-01 | — | — |
| E08 cross-tenant asset/job/audit/search | no leakage | DATA-02, POOL-03, AUDIT-03, QA-02 | partial (catalog + rooms only): `TestDataPoolE2E` (services/control/cmd/control) two-tenant subtests | [POOL-01](evidence/POOL-01.md) |
| E09 forwarded invitation | cannot redeem | ROOM-02 | `TestDataPoolE2E` (services/control/cmd/control): `ROOM-02 a forwarded link alone grants no access` | [ROOM-02](evidence/ROOM-02.md) |
| E10 malware fixture (scanned) | quarantine | INGEST-03 | — | — |
| E11 opaque upload | explicit unscanned | INGEST-01 | — | — |
| E12 worker crash at publish | no duplicate version | INGEST-04, STORAGE-03 | — | — |
| E13 restore after revocation | revocation holds | DATA-04, CRYPTO-04, OPS-02 | — | — |
| E14 tampered installer update | rejected | SUPPLY-02, DESKTOP-02 | — | — |
| E15 screenshot paths | matches OS matrix | VIEW-04 | — | — |
| E16 physical photo | attribution evaluated | WATER-01 | — | — |
| E17 lose sole device | audited recovery | DEVICE-04 | — | — |
| E18 private guest question | invisible to others | ROOM-04 | `TestDataPoolE2E` (services/control/cmd/control): `ROOM-04 guests cannot read other guests' private threads` | [ROOM-04](evidence/ROOM-04.md) |
| E19 duplicate billing event | applied once | ADMIN-03 | — | — |
| E20 isolated network install | works offline | INFRA-03 | — | — |

## Foundation invariants already under test

| Invariant | Test |
|---|---|
| Error codes in code == contract | `services/control/internal/apierr/apierr_test.go:TestTaxonomyMatchesContract` |
| Unknown error code fails closed, never cached | `apierr_test.go:TestUnknownCodeFailsClosed` |
| Every served response validates against OpenAPI | `services/control/cmd/control/main_test.go:TestResponsesMatchContract` |
| Unknown/wrong-method routes → generic NOT_FOUND | same |
| Client correlation IDs are not trusted | `main_test.go:TestClientCorrelationIDIgnored` |
| Dev cannot bind non-loopback; missing config refuses start | `config_test.go`, `scripts/smoke.sh` |
| Audit events reject secrets, plaintext fields, non-UTC, free-text reasons | `packages/contracts/contracts_test.go` + fixtures |
