# Shared contracts — v1

Status: **authoritative for all workstreams** (ARCH, 2026-11-29). Both products (Enterprise, Data Pool) use exactly these definitions. A change that breaks any item below needs a new version of this file (v2) and an ADR; additive changes are allowed with a changelog entry. Security-relevant items still await human SEC approval (OPEN-003).

## 1. Identifiers
| Thing | Format | Authority |
|---|---|---|
| Tenant | UUID v4, lowercase canonical | `bb.tenants.id`. Never taken from headers, bodies, token claims or file metadata as authority |
| User | `bb.subjects.id` (UUID), resolved from OIDC `(iss, sub)` via `bb.resolve_subject()`. Email is never identity | IdP + `bb.subjects` |
| Membership | `bb.memberships.id`; one per (tenant, subject); role ∈ owner/admin/member/auditor/guest | DB |
| Device | `bb.devices.id` (UUID); key assurance tpm_attested / tpm_unattested / software | DB |
| File / asset | `bb.assets.id` + `bb.asset_versions.id` (UUIDs). A `.blackbox` file carries `asset_id` and `version_id` in manifest metadata (non-secret) | DB |
| Object key | random 64-hex, per tenant; never a path, never derived from content | DB |
| Correlation ID | 32 lowercase hex, server-generated | control API |

## 2. Identity and tokens
- **One IdP** for both products: Keycloak realm `blackbox` (dev stacks may run separate instances until integration, but must use this realm name and these client IDs).
- Clients: `bb-control` (resource server / API audience), `bb-portal` (public, Auth Code + PKCE), `bb-desktop` (public, Auth Code + PKCE, loopback redirect), OpenTDF service clients as the platform requires.
- Access tokens: JWT, validated for signature (JWKS), `iss`, `aud` ∋ `bb-control` (or the KAS audience for KAS calls), `exp`/`nbf`, `azp` where relevant. Short lifetime (dev: 5 min). Refresh tokens rotate.
- Tenant is derived **after** token validation from the subject's active membership. A subject with several memberships selects a tenant explicitly; the selection is validated against membership.
- Guests (investors) are normal IdP subjects with a `guest` membership created only by invitation redemption.

## 3. Tenant scope in the database
Only through `db.Scoper.InTenant` on a pool from `db.NewPool`, as the runtime role. Migration number ranges: **0001–0099 core/SEC, 0100–0199 Data Pool, 0200–0299 Enterprise.** Every tenant table follows the 0001 pattern (tenant_id, composite FKs, ENABLE+FORCE RLS, permissive + RESTRICTIVE policy on `(SELECT bb.current_tenant())`), grants added via `appPrivileges` (no DELETE).

## 4. Authorization
- Default deny. Missing, empty or unparseable policy ⇒ deny.
- Authoritative policy = server-side grants/policies in the DB (+ OpenTDF attributes for key release). Policy embedded in a file is a hint, never authority.
- OpenTDF attributes (namespace `blackbox.local` in dev): `https://blackbox.local/attr/tenant/value/<tenant-uuid>` (ALL_OF, mandatory on every container) and `https://blackbox.local/attr/classification/value/{public|internal|confidential|restricted}` (HIERARCHY). A container without the tenant attribute is invalid and must be rejected before any network call and refused by the key-release path.
- Key release only through the BLACKBOX enforcement path (ADR-0006); no direct KAS route.

## 5. Revocation semantics
- Revoking = `grants.revoked_at` set (or entitlement removed for key release); rows are never deleted.
- Effect: **no new** key release, view, download or page fetch after revocation. Already-extracted plaintext and keys held in a running process are **not** recalled; exposure window = lease/session bound (OPEN-006).
- API response for revoked/never-granted/foreign resources: `NOT_FOUND` (no enumeration). Desktop open of a held file: `ACCESS_DENIED`. Expired grant: `POLICY_EXPIRED`. Desktop open after the user's own grant was revoked: `ACCESS_REVOKED` (key-release path only; the control API keeps `NOT_FOUND`). Device revoked: `DEVICE_REVOKED`.

## 6. Errors
Control API: `packages/contracts/openapi.yaml` `ErrorCode` + `services/control/internal/apierr` only. Public messages are fixed per code.
Key release and desktop: `packages/contracts/kas-openapi.yaml` — `KeyReleaseReason` (bbkasdecide denials, incl. `ACCESS_REVOKED`, `POLICY_EXPIRED`, `DEVICE_NOT_ENROLLED`, `DEVICE_UNAPPROVED`, `DEVICE_REVOKED`, `DEVICE_LIMIT`, `AUTHZ_PENDING`) and `DesktopReasonCode` (bbhelper/viewer `reason_code`; adds the client-only `OFFLINE`, `SESSION_EXPIRED`, `INVALID_PATH`). `contracts.TestKeyReleaseContract` checks the producers and the viewer's denial copy against both enums.

## 7. Audit
- Schema: `packages/contracts/audit-event.schema.json` v1. Additive fields need a schema change + fixtures.
- Delivery: written to `bb.outbox` (kind `audit.event`) **in the same transaction** as the action. Temporary JSONL sinks in slices must be replaced by this before integration.
- Action names: `asset.protect`, `asset.open`, `asset.view`, `asset.download`, `asset.upload`, `key.release`, `grant.create`, `grant.revoke`, `room.create`, `room.publish`, `invitation.create`, `invitation.redeem`, `membership.create`, `device.enroll`, `device.approve`. Denials are audited with `decision: deny` and a `reason_code`.

## 8. Desktop helper contract
`bbhelper open --file <path>` → one JSON object on stdout: `{"decision":"allow","mime":"…","content_b64":"…","viewer":{"user":"…","device":"…"}}` or `{"decision":"deny","reason_code":"<DesktopReasonCode>","message":"<fixed text>"}`; exit 0 for both, exit 2 for errors (viewer treats as `DEPENDENCY_UNAVAILABLE`). Never writes plaintext to disk; never modifies the input file.

## 9. API versioning
All routes under `/v1`, one OpenAPI document. Breaking changes ⇒ `/v2` alongside; no silent changes. Every served response validates against the contract (tests).

## Changelog
- v1 (2026-11-29): initial.
- v1.1 (2026-11-30, DESKTOP-PRODUCT): `kas-openapi.yaml` (key-release endpoints incl. device enrollment), key-release/desktop reason codes; `bbhelper enroll`.
