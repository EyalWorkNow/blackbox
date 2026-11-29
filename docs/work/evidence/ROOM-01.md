# ROOM-01 evidence: room templates, draft and published versions

- Date: 2026-11-29 · Author: Claude (BE, workstream D)
- Evidence level: **INTEGRATION_TESTED** (real PostgreSQL 18.7 + real Keycloak 26.8.2, local). **AI_REVIEWED** (round 1, shared with POOL-01; findings and fixes listed there). Not HUMAN_REVIEWED, not VERIFIED.
- Acceptance: *Only explicitly published versions are visible to authorized guests.*

## Starting state
`bb.rooms` (state draft/published/closed) existed; no folders, no document selection, no versions, no API.

## Design
| Concern | Mechanism |
|---|---|
| Templates | `investor_standard` creates folders company, financial, legal, ip, product, team (`pool.room_folders`); `empty` creates none. `nda_required` must be an explicit boolean |
| Versions | `pool.room_versions` (seq, published_at/by), at most one draft per room (partial unique index); `pool.room_items` select assets into a version and folder (composite FK: folder must belong to the room) |
| Publication | `POST /v1/rooms/{id}/publish` sets published_at on the draft under a room row lock; the next edit creates a new draft copied from the latest published version |
| Immutability | `pool.guard_room_version` (published_at set once, identity frozen) and `pool.guard_room_item` (no INSERT/UPDATE/DELETE on items of a published version, `FOR SHARE` on the version row) for **every role**; column-level grants (app may UPDATE only `published_at, published_by` / `removed_at, room_folder_id`) |
| Guest visibility | `roomAccess`: non-admin needs an active room grant with `view`, room not closed, and at least one published version; documents are read from the **latest published** version only; `version=draft` is NOT_FOUND for non-admins; `draft_version` is omitted from guest responses |

## Tests (`TestDataPoolE2E`, commands as in POOL-01)
- `ROOM-01 template folders and draft state`: 6 folders, state draft, no published version; missing `nda_required` → 400; member cannot create rooms → 403.
- `ROOM-01 guests see only explicitly published versions`: redeemed guest gets 404 on the room and its documents and an empty room list while only a draft exists; after publish sees exactly {a1, a2}; admin adds a3 and removes a2 (new draft) → guest still sees {a1, a2} at seq 1; guest `version=draft` → 404; admin draft = {a1, a3}; second publish → guest sees {a1, a3}; publish without draft → 409; guest cannot use catalog (403) or publish/invite (403).
- `ROOM-01 published versions are immutable in the database`: the runtime role, inside a valid tenant scope, cannot change items of seq 1 (BB409) nor re-publish seq 1.
- `ROOM-01/02 two tenants`: globex admin gets 404 for acme room, documents, publish, add/remove document, invitation, and room creation in acme's workspace; acme admin cannot add a globex asset to an acme room (404).

Run against both IdPs: PASS (local issuer 1.865s full suite; Keycloak 6.119s).

## Mutation checks
```
== M3 ROOM-01 published-only filter dropped (latest version incl. draft): KILLED
    ROOM-01_template_folders_and_draft_state: room {... "state":"draft" ...} (published_version non-null)
    ROOM-01_guests_see_only_explicitly_published_versions: guest sees unpublished edit: {"items":[...]}
== M4 ROOM-01 guest room access no longer requires a published version: KILLED
    ROOM-01_guests_see_only_explicitly_published_versions: got 200 {"id":...,"state":"draft"...}
== M11 published room version immutability trigger removed: KILLED
    ROOM-01_published_versions_are_immutable_in_the_database: app edited a published version: <nil>
```

## Residual risk
No API to close a room or to revoke a guest's room grant. Draft edits by two admins at once are serialized by a room row lock (`ensureDraft`), not tested under concurrency.
