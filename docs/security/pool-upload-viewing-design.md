# Data Pool: file upload and secure viewing (design only, not built)

- Status: **DESIGNED** (author: Claude, workstream D, 2026-11-29). Nothing in this document is implemented. There is deliberately no stub or fake viewer: the pool API serves metadata only, and every "download"/"view" grant action is unusable until the dependencies below exist.
- Directive §9 (Data Pool): "File upload and secure viewing." §15: no mocks to prove critical capabilities.

## Dependencies (blocking)
| Needed | Owner / track | State on 2026-11-29 |
|---|---|---|
| Object storage with per-tenant key prefix, versioning, delete-all-versions | STORAGE (DATA-04 provides `storage.S3`, `bb.purge_target`) | delete path only; no upload path |
| Malware/format scanning before publication (`scan_state`, `bb.publish_version`) | INGEST | schema exists (DATA-03), no scanner |
| Client-side encryption to a TDF container, policy bound to (tenant, asset, version) | TDF (PR #9, `ent/vertical-slice`) | demo; JSON grants; not wired to `bb.access_allowed` |
| Key release decided by `bb.access_allowed` (fail closed, reconciled) incl. ROOM grants | POLICY-02 / TDF | `access_allowed` handles asset grants only. **Room grants (guests) are not considered.** |
| Watermarked, non-exportable viewer (desktop helper or browser render service) | VIEW / DESKTOP (PR #6) | no decrypt path |

## Upload flow (target)
1. `POST /v1/assets/{id}/versions` (catalog user) → server creates a `bb.asset_versions` row (`scan_state = pending`) and returns a **pre-signed PUT URL** for `<tenant>/<object_key>`: single object, content-length bound, SHA-256 checksum required, expiry ≤ 10 min. The API never proxies plaintext bytes.
2. The client encrypts locally (TDF) before upload. The object store holds ciphertext only. The KAS policy names `(tenant, asset, version)`.
3. The scan worker (INGEST) runs on the ciphertext's manifest plus a client-side attested scan, or on plaintext inside an isolated scanner that holds a scan-only key release. This is still an open decision (CRYPTO). `bb.publish_version` publishes only `clean` versions, exactly once.
4. The outbox emits `asset.upload` audit events. Tombstone and purge reuse DATA-04 (`object.delete_requested`, `DeleteObject` deletes every stored version).

## Viewing flow (target)
1. The guest opens a room document → `POST /v1/rooms/{id}/documents/{asset}/view`. This requires an active room grant with `view`, the document in the latest **published** version, the asset `active`, a reconciled authorization state, and (policy) step-up freshness like redemption.
2. The server returns a short-lived view ticket (≤ 60 s, single use, bound to membership, device and version). The viewer redeems it at the KAS, and the KAS calls `bb.access_allowed` extended to room grants. A revoked guest gets nothing **for future key releases**. Keys or plaintext already delivered cannot be recalled (directive §9 OpenTDF).
3. The viewer renders with a per-viewer watermark (membership id, time) and no save/print/export. `restricted` classification is never rendered in a browser (desktop only).
4. Audit: `asset.view` allow and deny, with no content.

## Security requirements carried into those tracks
- No direct-KAS bypass: the KAS must refuse any request without a server-issued ticket.
- Revocation latency equals the ticket TTL plus the KAS decision. The pool guest-revocation API is already immediate for metadata.
- Tenant isolation of object keys (`<tenant>/` prefix, decided by the database via `bb.purge_target`-style lookups, never by the client).
- Classification-aware exposure (open requirement 6 of D-pool-rooms.md).
