# POOL-UPLOAD evidence: protected (ciphertext) upload and download, server side

- Date: 2026-11-30. Author: Claude (workstream D). Branch `pool/protected-upload` (from `pool/web-ui`, PR #29). Client: PR #37 (`desk/protected-upload`).
- Evidence level: **INTEGRATION_TESTED** (real PostgreSQL 18.7, ledger, RustFS 1.0.6 S3, local OIDC issuer) and **ADVERSARIAL_TESTED** for the listed mutations. Not AI_REVIEWED by an independent reviewer, not HUMAN_REVIEWED. Personal-data pre-commit check: clean.

## Model (owner decisions)
- Upload only through the BLACKBOX Desktop: it encrypts on the client (TDF container profile `bbx-tdf3-v1`); the server never sees plaintext or keys.
- An admin creates the document entry (asset) in the web app; the Desktop reserves a version, then PUTs the ciphertext.
- Checks are structure-only (ciphertext cannot be scanned): DATA-03 "opaque" ingestion; the asset's workspace must be in `opaque` mode, the asset `active`.
- Attribute scheme = TDF-GW's (`https://blackbox.local/attr/{tenant,asset,classification}/value/…`): `internal/tdfcheck` is a byte-identical copy of `services/bbhelper/internal/profile` (separate module); `TestSameSchemeAsBBHelper` fails on any drift.
- Investors open a specific document through an ASSET grant (`CreateGrantTx`, works with `AccessAllowedAs`); room grants stay browse/metadata only until POLICY-02.

## Routes (control API, tenant from membership, DPoP when required, VerifyActorTx)
| Route | Rule |
|---|---|
| `POST /v1/assets/{id}/uploads` `{size_bytes, sha256, format:"tdf3-zip"}` | owner/admin; asset active, workspace opaque (else CONFLICT); size ≤ `max_bytes` (default 80 MiB = the client's cap; `BLACKBOX_UPLOAD_MAX_BYTES`); reserves `bb.asset_versions` (next seq, random 64-hex object key, `opaque_unscanned`) + `pool.uploads` (uploader, 15 min expiry, migration 0104). 201 `{upload_id, version_seq, max_bytes, expires_at, upload_url:"/v1/uploads/{upload_id}"}`. Audited `asset.version_upload_start` |
| `PUT /v1/uploads/{id}` (body `application/vnd.blackbox+tdf`) | same membership, before expiry, recent MFA (401 + `insufficient_user_authentication`, `acr_values` when configured, DPoP scheme under DPoP); Content-Length and SHA-256 = reservation; profile check: one wrapped KAO with KAS in `BLACKBOX_TDF_KAS_URLS`, encrypted payload, policy tenant = this tenant, policy asset = this asset; stored at `t/{tenant}/{object_key}.blackbox`; `bb.publish_version`. Single use. Audited `asset.version_upload` |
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

## Not done / limitations
- The bbhelper-driven test (real `bbhelper upload` + `open --tenant --asset`) needs PR #37's helper code, which is not on this branch; added once #37 lands (or on request by merging it here).
- The request transaction is held while the ciphertext is read (≤ cap); control's server ReadTimeout/WriteTimeout (30 s) bound transfer time. A failure after the object was stored leaves an orphan object (no version published); not garbage-collected yet.
- Reservations that are never completed stay as unpublished `opaque_unscanned` versions (no DELETE for the runtime role).
- Room grants do not authorize download (POLICY-02). Key release, device approval and clearance are enforced at bbkasdecide/KAS, not here.
- The bbx-meta `version_id` is the client's own id (it encrypts before reserving) and is not bound to the server version; the key-release policy (tenant, asset) is.
