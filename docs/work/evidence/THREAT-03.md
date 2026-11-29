# THREAT-03 evidence — assurance tiers

- Date: 2026-11-29 · Author: Claude (SEC workstream agent) · Review: none yet
- State: **IMPLEMENTED (doc) · AI_AUTHORED · awaiting AI_REVIEW and HUMAN_REVIEW (SEC)**. No human approval has been given or is implied.

## Produced
`docs/security/assurance-tiers.md`:
- Proposed contract enums `AssuranceTier` (managed_desktop, desktop_unattested, browser_guest, server_rendered, encrypted_export, unprotected_export), `ScanStatus`, `IngestMode`, plus companion field `server_plaintext`.
- Per tier: definition, guaranteed, explicitly NOT guaranteed, required controls (task IDs), downgrade triggers.
- Mechanism MR-1..MR-9 that makes misrepresentation a test failure: server-computed tier, required response fields, audit inclusion, single copy registry for UI, forbidden-claims lint, opaque-never-clean UI rule, deny-not-downgrade, matrix-driven capture claims, enum pin test.

Two tiers beyond the plan's four (`desktop_unattested`, `unprotected_export`) are proposed so the server never has to round a weaker state up; needs ARCH/SEC decision.

## Acceptance criterion: "UI and API cannot misrepresent tier"
**Not met yet** — this task defines the rule set. The criterion becomes testable once API-01 adds the enums to `packages/contracts/openapi.yaml` and the planned tests in §3 exist. `openapi.yaml` was intentionally not edited (out of this task's file scope; API-01 owns it).

## Not yet verifiable
- Which MDM/compliance signal can be verified server-side (DEVICE-01, OPEN-004).
- Capture-exclusion behaviour per Windows build (VIEW-04).
- Whether member web viewing is v1 scope.
