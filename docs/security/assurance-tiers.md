# Assurance tiers (THREAT-03)

Status: IMPLEMENTED (doc) · AI_AUTHORED · awaiting AI_REVIEW and HUMAN_REVIEW (SEC). Proposal for the API contract; not yet in `packages/contracts/openapi.yaml` (owner: API-01, with ARCH review).

Acceptance criterion: **UI and API cannot misrepresent the tier.** This document defines the tiers, their guarantees and non-guarantees, and the mechanism that makes misrepresentation a failing test rather than a copy-editing mistake.

## 1. Proposed contract enum

```yaml
# proposed addition to components.schemas in packages/contracts/openapi.yaml (API-01)
AssuranceTier:
  type: string
  enum:
    - managed_desktop      # native viewer, enrolled managed Windows device, hardware-backed device key
    - desktop_unattested   # native viewer, device key not hardware-backed or device not MDM-managed
    - browser_guest        # unmanaged browser, server-rendered page images, guest identity
    - server_rendered      # provider/customer server decrypts for preview, ingest, index, or member web view
    - encrypted_export     # .blackbox ciphertext leaves the system; protection = KAS policy on next open
    - unprotected_export   # plaintext export; no further protection, only audit of the export act
ScanStatus:
  type: string
  enum: [not_scanned_opaque, pending, clean, quarantined, scanner_unavailable, unsupported_type]
IngestMode:
  type: string
  enum: [opaque, trusted]
```

`desktop_unattested` and `unprotected_export` are additions beyond the four tiers named in the plan. They exist so that the server always has an *honest* value: DEVICE-01 requires "attest or label assurance accurately", and POOL-02 "controlled export" can produce plaintext. Without them the system would be forced to round a weaker state up to a stronger label.

Ordering for policy comparison (higher = stronger endpoint control): `managed_desktop` (4) > `desktop_unattested` (3) > `browser_guest` (2) = `server_rendered` (2 for the viewer, but always `server_plaintext=true`) > `encrypted_export` (n/a: no viewing) > `unprotected_export` (0). Policy uses `min_view_tier` per classification and an explicit boolean `allow_server_plaintext`; the two are evaluated independently because "server sees plaintext" and "endpoint is managed" are different axes.

## 2. Tier definitions

### 2.1 `managed_desktop`
| Aspect | Content |
|---|---|
| Definition | `.blackbox` opened in the signed BLACKBOX desktop viewer on Windows (only supported OS until its matrix passes), device enrolled and approved, device key non-exportable (TPM) and device reported as managed (MDM compliance signal *(confirm OSS-03 / DEVICE-01 which signal is verifiable)*) |
| Guaranteed | Decryption authorization requires current grant + approved device proof + optional network condition, checked server side per lease (POLICY-02/03). DEK unwrapped only in native process memory, never persisted by default (DESKTOP-03). Revocation stops new leases; open viewers close on push or at lease expiry (POLICY-04). Denied open never mutates the file (DESKTOP-04). Screen capture exclusion applied where the OS API supports it, results limited to the published matrix (VIEW-04). Dynamic watermark (WATER-01). Plaintext never reaches the server when the file was protected on the desktop (F1). |
| NOT guaranteed | Universal screenshot/recording prevention; protection against physical cameras; protection against malware or admin on the endpoint; recall of plaintext already displayed; prevention of ciphertext copying; offline access beyond lease TTL is *not* available (fail closed). |
| Required controls | DEVICE-01/02 TPM key + approval, IAM-03 OS vault, VIEW-03 plaintext lifecycle, VIEW-04 matrix, WATER-01, WATER-04 MDM/EDR guidance, SUPPLY-02 signed installer/update. |
| Downgrade trigger | Any of: no TPM key, MDM signal absent/stale, viewer version below floor ⇒ server computes `desktop_unattested` or denies. |

### 2.2 `desktop_unattested`
| Aspect | Content |
|---|---|
| Definition | Same viewer, but device key is software-held or management state cannot be verified. |
| Guaranteed | Same server-side authorization, lease, revocation, denial and integrity behaviour as 2.1. |
| NOT guaranteed | Device binding (key can be copied with user-level malware); managed-endpoint controls (clipboard/print/USB policy). |
| Required controls | Admin must allow it per classification (`min_view_tier`); UI badge "Unmanaged device". |

### 2.3 `browser_guest`
| Aspect | Content |
|---|---|
| Definition | External guest in a data room using an unmanaged browser. Pages are rendered server side to images (F5). |
| Guaranteed | Identity-bound single-use invitation, MFA if configured, NDA acknowledgment (ROOM-02). Only published versions of allowed classifications (ROOM-01/03). Per-page authorization: a revoked guest cannot fetch new pages (ROOM-03). Burned-in watermark with session pseudonym. Original file and text layer not served unless policy enables download. Audit per page. |
| NOT guaranteed | Any screenshot/recording/print-screen protection; browser extensions or the guest's device reading displayed pages; deletion of pages already in browser cache/screen; zero knowledge — the server decrypts (`server_plaintext=true`). |
| Required controls | ROOM-02/03, render worker isolation (INGEST-02), `Cache-Control: no-store`, CSP, policy `allow_server_plaintext=true` and `min_view_tier ≤ browser_guest` for the classification. Plan rule: high-assurance classifications require managed desktop. |

### 2.4 `server_rendered`
| Aspect | Content |
|---|---|
| Definition | Any mode where BLACKBOX servers (SaaS provider or on-prem customer servers) hold plaintext: trusted ingest (scan, MIME, metadata/text extraction), content index, thumbnails/previews, member web viewer. |
| Guaranteed | Plaintext only inside isolated workers with ephemeral scratch (INGEST-02); encrypted at rest after processing; tenant-scoped worker credentials; access by operators only via audited support grant (ADMIN-04, OPS-04); results tagged with scanner version (INGEST-03). |
| NOT guaranteed | Confidentiality from the operator of the server (provider in SaaS, customer IT on-prem); zero knowledge; endpoint controls of the viewing browser. |
| Required controls | Tenant opt-in per workspace/classification (`allow_server_plaintext`), explicit disclosure before upload (INGEST-01), worker isolation, index authorization filtering (POOL-03). |

### 2.5 `encrypted_export`
| Aspect | Content |
|---|---|
| Definition | The `.blackbox` ciphertext copied out (download, email, USB, connector). |
| Guaranteed | Confidentiality and integrity of contents under the same KAS policy; any future open requires a lease (E02, E07); revocation applies to future opens. |
| NOT guaranteed | Prevention of copying; knowledge of where copies are; metadata in the manifest that is unencrypted *(confirm OSS-01 which manifest fields are plaintext, e.g. KAS URL, policy UUID)*; protection after an authorized recipient decrypts. |
| Required controls | CRYPTO-01 trusted KAS routing, export audited with destination when known. |

### 2.6 `unprotected_export`
| Aspect | Content |
|---|---|
| Definition | Plaintext leaves the system (controlled export, unsupported format export by explicit policy, VIEW-02). |
| Guaranteed | The export act is authorised by policy, step-up for configured classifications, audited with checksum manifest (POOL-04). |
| NOT guaranteed | Anything after export. Revocation has no effect on the exported copy. |
| Required controls | Disabled by default; policy flag per classification; UI confirmation that states protection ends. |

## 3. Mechanism: preventing misrepresentation

| # | Rule | Where enforced | Test (planned unless stated) |
|---|---|---|---|
| MR-1 | `assurance_tier` is computed by the server from verified state (device record, attestation, channel, ingest mode). No request field can set or raise it. | POLICY-02, DEVICE-01 | `neg/client_cannot_set_assurance_tier` |
| MR-2 | Every `ViewSession`, `Export`, `AssetVersion` response carries `assurance_tier` (and `server_plaintext: bool`); every `AssetVersion` carries `ingest_mode` and `scan_status`. Fields are `required` in OpenAPI. | API-01 | contract test extension of `TestResponsesMatchContract` |
| MR-3 | Audit events for `view.*`, `export.*`, `room.view` carry a new top-level optional field `assurance_tier` (enum above). The current schema is closed and `target` allows only `{type,id}`, so this is a contract change owned by AUDIT-01. | AUDIT-01 | `TestAuditEventSchema` fixture extension (planned) |
| MR-4 | UI renders tier badges and guarantee text from one shared mapping `tier → {label, guarantees[], non_guarantees[]}` generated from this document's tables; components may not hardcode security copy. | FE, DESK | snapshot test `ui/tier_copy_matches_registry` |
| MR-5 | Forbidden-claims lint over UI strings, docs, release notes: "screenshot-proof", "cannot be copied", "zero-knowledge" (outside a negation), "military-grade", "certified", "unbreakable", "self-destruct". CI fails on match. | FOUND-03 CI, UX | `lint/forbidden_security_claims` |
| MR-6 | `scan_status=not_scanned_opaque` UI copy must say "not scanned, contents unknown to BLACKBOX"; UI cannot show a "clean"/"safe" indicator unless `scan_status=clean`. | INGEST-01, POOL-02 | E11, `ui/opaque_never_shows_clean` |
| MR-7 | Session creation is refused (`ACCESS_DENIED`, internal reason `TIER_BELOW_POLICY`) when computed tier < `min_view_tier`. No silent downgrade with full UI. | POLICY-02 | `neg/tier_below_policy_denied` |
| MR-8 | Capability matrix published by VIEW-04 is keyed by (tier, OS build, viewer version); UI claims about capture blocking are read from that matrix, not from constants. | VIEW-04 | E15 |
| MR-9 | Adding/renaming an enum value requires an ADR and SEC review; contract test pins the enum list. | API-01 | `TestTaxonomyMatchesContract`-style pin test |

## 4. Open questions
- Which MDM/compliance signal is verifiable by the server without trusting the client (Intune compliance via Graph? device health attestation?) — DEVICE-01, OPEN-004 hardware.
- Whether member web viewing (non-guest, tenant users) is in scope for v1, or only desktop + guest. Default here: allowed only as `server_rendered` with tenant opt-in.
