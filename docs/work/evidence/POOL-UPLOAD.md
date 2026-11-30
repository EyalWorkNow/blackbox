# POOL-UPLOAD evidence: protected (ciphertext) upload and download, server side

- Date: 2026-11-30. Author: Claude (workstream D). Branch `pool/protected-upload` (from `pool/web-ui`, PR #29). Client: PR #37 (`desk/protected-upload`).
- Evidence level: **INTEGRATION_TESTED** (real PostgreSQL 18.7, ledger, RustFS 1.0.6 S3, local OIDC issuer) and **ADVERSARIAL_TESTED** for the listed mutations. Not AI_REVIEWED by an independent reviewer, not HUMAN_REVIEWED. Personal-data pre-commit check: clean.

## Model (owner decisions)
- Upload only through the BLACKBOX Desktop (token `azp` allowlist, default `bb-desktop`): it encrypts on the client (TDF container profile `bbx-tdf3-v1`); the server never handles keys. The server CANNOT prove that the payload is encrypted: it checks structure and refuses payloads that look like plaintext (best effort); a malicious authorized client could still upload unencrypted bytes (its own data).
- An admin creates the document entry (asset) in the web app; the Desktop reserves a version, then PUTs the ciphertext.
- Checks are structure-only (ciphertext cannot be scanned): DATA-03 "opaque" ingestion; the asset's workspace must be in `opaque` mode, the asset `active`.
- Attribute scheme = TDF-GW's (`https://blackbox.local/attr/{tenant,asset,classification}/value/…`): `internal/tdfcheck` is a byte-identical copy of `services/bbhelper/internal/profile` (separate module); `TestSameSchemeAsBBHelper` fails on any drift.
- Investors open a specific document through an ASSET grant (`CreateGrantTx`, works with `AccessAllowedAs`); room grants stay browse/metadata only until POLICY-02.

## Routes (control API, tenant from membership, DPoP when required, VerifyActorTx)
| Route | Rule |
|---|---|
| `POST /v1/assets/{id}/uploads` `{size_bytes, sha256, format:"tdf3-zip"}` | owner/admin; asset active, workspace opaque (else CONFLICT); size ≤ `max_bytes` (default 80 MiB = the client's cap; `BLACKBOX_UPLOAD_MAX_BYTES`); reserves `bb.asset_versions` (next seq, random 64-hex object key, `opaque_unscanned`) + `pool.uploads` (uploader, 15 min expiry, migration 0104). 201 `{upload_id, version_seq, max_bytes, expires_at, upload_url:"/v1/uploads/{upload_id}"}`. Audited `asset.version_upload_start` |
| `PUT /v1/uploads/{id}` (body `application/vnd.blackbox+tdf`) | same membership, before expiry, recent MFA (401 + `insufficient_user_authentication`, `acr_values` when configured, DPoP scheme under DPoP); Content-Length and SHA-256 = reservation; profile check: one wrapped KAO with KAS in `BLACKBOX_TDF_KAS_URLS`, encrypted payload, policy tenant = this tenant, policy asset = this asset; stored at `{tenant}/{object_key}` (exactly `bb.purge_target`, so the DATA-04 storage step `Lifecycle.DeleteObject` deletes it); `bb.publish_version`. Single use. Audited `asset.version_upload` |
| `GET /v1/assets/{id}/versions` | catalog users who may see the asset |
| `GET /v1/assets/{id}/versions/{seq\|latest}/content` | owner/admin, or anyone passing `Lifecycle.AccessAllowedAsTx(view)` on THIS asset (new: the same decision inside the request transaction; ledger + anchor checked as in `AccessAllowedAs`). Streams the stored ciphertext after COMMIT (connection released). Audited `asset.download` (an audited read) |

Config: `BLACKBOX_OBJECT_STORE_ENDPOINT/_BUCKET/_REGION/_CREDENTIALS_FILE` (0600 file, `access_key_id=`/`secret_access_key=` lines, never env values), `BLACKBOX_UPLOAD_MAX_BYTES`, `BLACKBOX_TDF_KAS_URLS`. Dev Keycloak (`infra/dev/opentdf/provision-keycloak.sh`): `bb-desktop` tokens now also carry `aud: bb-control` (the datapool realm's `bb-desktop` already had it).

Web app: document page shows the protected file's versions (state, size, upload time) and "Download protected file"; grants can target investors (guests); a guest's room page offers "Download protected file" per document (works only with a document grant).

## Runs
```
make integration IT=bb-pui-it IT_PG_PORT=57501 IT_S3_PORT=57502 IT_BAO_PORT=57503 IT_ARGS='-timeout 60m -v -run "TestPoolProtectedUpload|TestDataPoolE2E"'
--- PASS: TestDataPoolE2E (5.77s)
--- PASS: TestPoolProtectedUpload (1.34s)
ok  	github.com/EyalWorkNow/blackbox/services/control/cmd/control	7.149s
```
`TestPoolProtectedUpload` covers: non-opaque workspace → 409; member 403, foreign 404, oversize 400; refused containers (other tenant / other asset in policy, KAS not allowed, payload not encrypted, not a zip); longer body than reserved; member / foreign / other same-tenant admin PUT; PUT without MFA → 401 challenge; good upload → 200, second PUT 409, stored object byte-identical under `t/{tenant}/…`; expired reservation 404; download: admin 200 (bytes equal), member without grant 404, foreign 404, member with grant 200, guest with only a room grant 404, guest with an asset grant 200, after revocation 404, tombstoned asset 404 and no new reservation (409). TestDataPoolE2E also uploads and downloads once (audit coverage of the new actions).

vitest 24/24 (the button-wiring test covers the new buttons).

## Mutations (`infra/dev/datapool/mutations_ui.py`, ONLY=P)
```
P1 policy tenant not checked: KILLED        P5 size/hash not checked: KILLED
P2 policy asset not checked: KILLED         P6 download: no access decision for non-admins: KILLED
P3 KAS allowlist ignored: KILLED            P7 workspace ingestion mode not checked: KILLED
P4 other admin's reservation: KILLED (after adding the same-tenant admin case; first SURVIVED)
P8 single use not enforced: SURVIVED — the database refuses a second publication anyway (bb.publish_version BB409): the handler check is defence in depth.
```

## Review of #38 (fixes)
| # | Finding | Fix | Test / mutation |
|---|---|---|---|
| 1 HIGH | purge targeted another key | stored key = `tenant_id/object_key` = `bb.purge_target` | `TestPoolUploadPurgeDeletesCiphertext` (upload → tombstone → purge → `DeleteObject` → no versions of that key); H6 |
| 2 MED | "encrypted" was only a JSON flag | zip must start at offset 0 (no polyglot), no zip comment, payload not a known plaintext format (PDF/ZIP/OOXML/PNG/JPEG/GIF/RTF/OLE/XML/HTML magic) and not ≥ 90 % printable text; `azp` must be in `BLACKBOX_UPLOAD_CLIENTS` (default bb-desktop) on reserve and PUT. Best effort, documented | polyglot / comment / plaintext-payload / portal-client cases; H1–H4 |
| 3 MED | onFail deleted on a lost COMMIT ack; concurrent PUTs | delete only if `pg_xact_status(xid)` is `aborted`/unknown xid; PUT claims the reservation (`reserved → uploading`, row lock) in its own short transaction, a second PUT is CONFLICT; unfinished claims are released | in-flight PUT → 409; H5. The lost-ack path has no automated test (cannot be provoked deterministically) |
| 5 LOW-MED | tx held during the body read; 30 s server timeouts | three phases: claim (short tx) → body spooled to `BLACKBOX_UPLOAD_TMP_DIR` with NO transaction → request tx; per-tenant concurrent uploads (default 4, 429); per-transfer read/write deadlines (15 min) via `http.ResponseController` | concurrency limit → 429 |
| 6 LOW | unbounded reservations; failed ones listed | ≤ 3 open reservations per admin and asset (CONFLICT); failed (reaped) reservations not listed | cap test; H7 |
| 7 LOW | download not verified | the object is hashed (spooled) and compared with the recorded SHA-256 before any byte is sent; `X-BB-SHA256` header | download byte-equality tests |

## Re-review of #38 @5f0e5f6 (fixes)
| # | Finding | Fix | Test |
|---|---|---|---|
| A | `http.ResponseController` deadlines were no-ops behind `ops.Count` | `statusWriter.Unwrap`; an upload whose read deadline cannot be extended is refused, a download whose write deadline cannot be extended is aborted | `TestDeadlineExtensionThroughOpsCount` (real `ops.Count`, server timeouts 300 ms, slow 750 ms body); fails without `Unwrap` |
| B | guests/auditors got 403 on `GET /v1/assets` | non-catalog roles (guest, auditor) list exactly the assets they can OPEN: asset grant with `view` that passes `Lifecycle.AccessAllowedAsTx(view)` (the download's decision); metadata-only and room grants are not listed; no filters/cursor (400); at most 200 candidates checked per call | guest catalog: none with a room grant, exactly the asset with a view grant, none after revocation |
| C | per-tenant limit racy | claim serialized per tenant (`pg_advisory_xact_lock`); one admin holds at most half of the slots | per-admin sub-cap → 429 |
| D | download spool unbounded | ≤ 16 concurrent downloads per process, ≤ 4 per tenant (429); stale `bb-upload-*`/`bb-download-*` swept at start; `BLACKBOX_UPLOAD_TMP_DIR` must exist, be a directory, mode 0700 (one directory per control process) | `TestPrepareTempDir`, `TestDownloadCap` |
| E | publish did not re-check the actor | phase 3 re-checks the current role (membership re-loaded + ledger), the desktop client and step-up freshness at publish time | `TestPoolUploadRecheckAtPublish`: admin removed mid-transfer → refused, nothing published or stored |
| F | claim-phase refusals not audited | `auditDenial` as for every route | deny event `asset.version_upload` for another admin's PUT |
| G | 401 before the body is read | step-up is also required at reservation (the PUT rarely meets it); a refused PUT answers with `Connection: close` deliberately (body not drained); the client sees the answer or a transport error and must re-reserve, not resend | header asserted |
| H | claims | wording "best effort, does not prove encryption"; manifest ≤ 96 KiB; purge status below | — |

Mutations: H1–H11 KILLED (H8 per-admin sub-cap, H9 step-up re-judged at publish, H10 guest catalog decision incl. a DBA-rewound revocation, H11 claim-phase denial audit).

Round 3 (@c9752fc): the transfer helper `pool.ExtendTransferDeadlines` sets the READ and WRITE deadline for the whole PUT/download (the server's 30 s WriteTimeout no longer kills a long upload's response); `TestDeadlineExtensionThroughOpsCount` runs it behind `ops.Count` over TLS with HTTP/1.1 and HTTP/2, body slower than both server timeouts (fails with only the read deadline: "bad record MAC"). Without `BLACKBOX_UPLOAD_TMP_DIR` each process spools into its own new 0700 directory (the shared OS temp dir is never swept). Member listings carry `can_open` (the download decision per item; metadata-only grants → false). Consequence: a non-admin listing now needs the revocation ledger and the rollback anchor for every item on the page (fail-closed: if either is unavailable the listing fails with DEPENDENCY_UNAVAILABLE, like the download). The private default spool dir is removed at shutdown. A rejected upload body (truncated, too long, timeout, hash mismatch) is audited (deny, INVALID_REQUEST). Mutations H12, H13.

**Ingestion mode through the API** (Codex P1 on #41: fresh workspaces are `scanned` and there was no API to change it): `PUT /v1/workspaces/{id}/ingestion-mode {mode}` — owner only, recent MFA, audited `workspace.ingestion_mode` (target type `workspace`). It runs `pool.set_ingestion_mode` (migration 0105, SECURITY DEFINER, tenant-bound by RLS, workspace row locked); the runtime role still cannot write the column (DATA-03 guard, asserted). Both directions: `opaque` = the server cannot scan content (structure checks only); back to `scanned` is refused while a ciphertext upload is in progress, and published ciphertext versions stay. `GET /v1/workspaces` returns `ingestion_mode`; the web console (Security → Encrypted uploads) lets owners switch with a confirmation. `TestPoolIngestionModeAPI`; The audit event carries `details` {ingestion_mode_from, ingestion_mode_to} (closed enum, new optional field of the AUDIT-01 schema); a no-op answers `result: unchanged` and records no event. Only claims younger than the transfer window (the upload limit's freshness) block the switch back; a crashed claim does not. Mutations I1 (non-owner), I2 (no step-up), I4 (switch back during an upload), I5 (stale claims block), I6 (no-op recorded) KILLED. Removing the function's explicit `tenant_id = bb.current_tenant()` predicate SURVIVES (equivalent mutant): FORCE RLS on bb.workspaces already confines the definer to the request's tenant (the foreign-workspace case answers 404 either way); the predicate stays as a second layer.

**Purge in a running deployment: NOT_IMPLEMENTED.** The stored key equals `bb.purge_target` and `Lifecycle.DeleteObject` deletes it (tested), but no storage worker in the running services calls `DeleteObject` yet: a purged asset's ciphertext stays in the bucket until that worker exists (tracked in `docs/work/status.md`).

## Desktop helper against the real server (PR #37 merged into this branch)
`TestPoolDesktopHelperAgainstControl` (control, integration) starts the control API over **TLS with DPoP required**, real PostgreSQL/ledger/RustFS and the suite's issuer, mints the user's DPoP-bound token (azp bb-desktop, cnf.jkt of a P-256 key) and runs the helper's own test `TestHelperAgainstControl` (`services/bbhelper/datapool_control_test.go`, build tag `poolhelper`): the helper's real `upload()` (GET asset, reserve, upload-URL pinning, PUT with DPoP) and `download()` code. Only the TDF encryption is replaced (no OpenTDF platform/KAS without Keycloak): the writer emits a structurally valid bbx-tdf3-v1 container with the real profile attributes, checked by the server like a real one. Decryption (`open` → KAS rewrap) is NOT exercised here.
```
datapool_control_test.go:117: helper upload -> version 1, download 2954 bytes, byte-identical
--- PASS: TestHelperAgainstControl (0.24s)
--- PASS: TestPoolDesktopHelperAgainstControl (2.68s)
```
Mismatches found: none in product code (#37 untouched); the test key needed `alg: ES256` like the helper's `dpop.NewKey`. Files of #37 touched: only the new test file `services/bbhelper/datapool_control_test.go`.

## Orphan cleanup
- A PUT that fails after the object was stored (publication refused, COMMIT failure) deletes it best effort (`effects.onFail`). Test: tombstone the asset between reserve and PUT → 409 and no object left.
- Reaper: at every new reservation of a tenant, its expired never-completed reservations (≤ 50 per call) get their object deleted and their version marked failed (`scan_state = 'quarantined'`, never publishable; shown as `rejected`). Test: orphan object of an expired reservation is gone and the version is `rejected`. No cross-tenant sweep (the runtime role sees one tenant at a time).
- Mutations: P9 (cleanup not registered) KILLED, P10 (reaper disabled) KILLED.
- `pool.errCode` now maps BB422 (not publishable) to CONFLICT.

## Not done / limitations
- The helper-driven test replaces encryption and does not run `open`'s decryption (needs the OpenTDF stack with Keycloak).
- Cleanup after a failed PUT is best effort (a crash between store and cleanup leaves the object until the tenant's next reservation reaps it, once the reservation expired). The lost-COMMIT-ack protection (pg_xact_status) has no deterministic test.
- Downloads spool the object to a temp file to verify its hash before sending (≤ cap per transfer).
- Reaped reservations stay as failed (quarantined) version rows (no DELETE for the runtime role); reaping is lazy (per tenant, at the next reservation).
- Room grants do not authorize download (POLICY-02). Key release, device approval and clearance are enforced at bbkasdecide/KAS, not here.
- The bbx-meta `version_id` is the client's own id (it encrypts before reserving) and is not bound to the server version; the key-release policy (tenant, asset) is.
