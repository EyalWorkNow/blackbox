# FOUND-04 evidence — contracts and ADRs

- Author: Claude (ARCH/BE) · Review: pending AI review

## Delivered
| Artifact | Path |
|---|---|
| OpenAPI 3.0.3 skeleton (health, Error, ErrorCode, Cursor, IdempotencyKey, OIDC scheme) | `packages/contracts/openapi.yaml` |
| Error taxonomy (12 codes, fixed public messages, fail-closed unknown) | `services/control/internal/apierr/apierr.go` |
| Audit event schema (JSON Schema 2020-12, closed) | `packages/contracts/audit-event.schema.json` |
| ADR template + ADR-0001 | `docs/adr/` |
| Assumptions | ADR-0001 §Decision 5, `docs/decisions/open.md` |

## Tests (run inside `make ci`, which runs in CI)
- `TestTaxonomyMatchesContract` — Go codes == OpenAPI enum, each code has a public message.
- `TestResponsesMatchContract` — doc.Validate() + every real handler response validated with openapi3filter; unknown route, wrong method and path traversal produce standard NOT_FOUND body.
- `TestAuditEventSchema` — 1 valid fixture accepted; 8 invalid fixtures rejected (secret field, plaintext in target, non-UTC time, missing tenant, bad decision, client correlation id, free-text reason, non-UUID tenant).

## Mutation checks (prove the tests can fail) — executed 2026-11-29, then reverted
```
== mutation 1: undeclared field in health response
--- FAIL: TestResponsesMatchContract/GET_/v1/healthz
    main_test.go:70: response violates contract: response body doesn't match schema: property "version" is unsupported
== mutation 2: code removed from contract
--- FAIL: TestTaxonomyMatchesContract
    apierr_test.go:34: contract [... without INTERNAL] != code [... INTERNAL ...]
== restored → 4/4 packages ok
```

## Acceptance: contract validation runs in CI
Required check `go` runs `go test ./...`; see FOUND-03 evidence for CI run link.

## Event schema scope
Only the audit event exists. Domain events (outbox) are defined by DATA-03/INGEST-04 when their producers exist.
