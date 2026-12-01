# deploy/pilot: BLACKBOX hosted pilot (production mode, synthetic data only)

Status: IMPLEMENTED + INTEGRATION_TESTED **locally against stand-ins** (see "Local proof"). It has NOT run against
the real Supabase, Backblaze B2 or the pilot VM. It is not production-certified: no human security review, no HA,
no tenant export or offboarding. Synthetic data only. The owner's steps are in [RUNBOOK-he.md](RUNBOOK-he.md).

## What runs

| Container (`bbpilot-*`) | Image | Mode |
|---|---|---|
| `keycloak` | `Dockerfile.keycloak` (opentdf keycloak-standard 26.4, `start --optimized`, single node) | prod; DB `bb_keycloak` on Supabase main |
| `control` | `Dockerfile` target `control` (Data Pool API + web app) | `BLACKBOX_ENV=prod`, DPoP required, rollback anchor reader |
| `kasdecide` | target `kasdecide` (`bbkasdecide serve`) | `BBKD_ENV=prod`, device binding required, anchor reader |
| `reconciler` | target `kasdecide` (`bbkasdecide reconcile`) | prod; the only checkpoint writer (OpenBao transit signer) |
| `gateway` + `platform` | target `gateway` + OpenTDF platform v0.31.0 | KAS behind the gateway (shared network namespace). The platform's own port 8080 is reachable from the other containers of `bbpilot-net` (not from the host or Caddy); KAS accepts only capabilities signed by kasdecide |
| `openbao` | OpenBao 2.7.3, raft storage, TLS | transit key `bb-anchor` (ed25519, not exportable) |

Databases: two Supabase projects (main: `blackbox`, `bb_keycloak`, `bb_opentdf`; ledger: `bb_ledger`), session pooler,
`sslmode=verify-full` against the Supabase root CA. Supabase `postgres` is used only by `ship.sh db-init`.
Every runtime role is `NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION`, and `db-init` refuses to go on otherwise.
Schema owner `bb_owner` and ledger owner `bb_lgown` own their databases; `PUBLIC` has no database privileges.
Rollback anchor: B2 bucket with Object Lock, checkpoints in COMPLIANCE mode, retained 30 days (the production floor).

Isolation on the shared host: one compose project, one network (`bbpilot-net`, own subnet), one volume per service
for secrets (loaded by `ship.sh load`, files `0400` owned by that service's uid), read-only root filesystems,
`cap_drop: ALL`, `no-new-privileges`. Published ports bind `PILOT_BIND_IP` (default `127.0.0.1`) only:
web+API `19530`, Keycloak `19580` (TLS, internal CA), key gateway `19500` (TLS, internal CA).
The shared Caddy gets [caddy/blackbox.caddy](caddy/blackbox.caddy) (two site blocks); the Keycloak admin
console and admin API are not published (404).

## Files

| File | Purpose |
|---|---|
| `compose.yaml` | the stack (no secrets) |
| `docker/Dockerfile`, `docker/Dockerfile.keycloak` | images, every base pinned by digest, built on the host |
| `pilot.env.example` | non-secret configuration (`${PILOT_HOME}/pilot.env`) |
| `gen-secrets.sh` | internal CA (name-constrained to the service names) + TLS leaves, keys, passwords: `0600` files |
| `ship.sh` | push, build, bao-init, db-init, anchor-bootstrap, up/down/status, user, tenant, smoke |
| `smoke.sh` | readiness (DB, ledger, authz, anchor), OIDC discovery, web app, one API call, gateway, no dev settings |
| `opentdf.yaml` | platform config template (password filled in only in the platform's secret volume) |
| `local/proof.sh` | the local proof with stand-ins (never used on the host) |

`control tenant-create` (new operator command, `services/control/cmd/control/tenant.go`) creates one company
with its owner membership through the revocation ledger and closes both adoption windows.

## Protected documents (the Desktop flow)

- **Ciphertext store:** a SECOND private B2 bucket, without Object Lock, with its own key scoped to that bucket
  (`PILOT_OBJECT_*`, `secrets/objects.cred`). It uses control's existing S3 path (`BLACKBOX_OBJECT_STORE_*`).
  The Desktop encrypts on the client. Uploads are accepted only from `bb-desktop` tokens, only into workspaces in
  opaque ingestion mode, and only from owners/admins with recent MFA. `BLACKBOX_TDF_KAS_URLS` is the public gateway.
  Upload bodies spool in the `bbpilot-upload-spool` volume (0700).
- **OpenTDF policy:** `ship.sh provision <tenant-id> <asset-id>...` (bbent-admin, the `bb-ent-admin` service account,
  through the PUBLIC gateway URL that DPoP proofs are bound to). It is idempotent, and is needed once per new document
  before anyone can open it.
- **Desktop:** `${PILOT_HOME}/public/desktop-settings.json` (written by `ship.sh render`) holds the settings a user
  copies to `settings.json` (macOS: `~/Library/Application Support/dev.blackbox.viewer/`):
  - `control_url https://blackbox.tevel.space`, `gateway_url https://kas.blackbox.tevel.space`;
  - the realm's auth/token endpoints;
  - `client_id bb-desktop` (realm client: public, PKCE S256, DPoP-bound, redirect `http://127.0.0.1/*`, audiences
    `bb-gateway` and `bb-control`);
  - `ca_file`: an absolute path to a PEM bundle that pins the public names. With Let's Encrypt this is ISRG Root X1 +
    X2 from letsencrypt.org.

  The `BB_*` equivalents (helper/development) are `BB_CONTROL_API`, `BB_KAS_URL`/`BB_PLATFORM_URL`,
  `BB_AUTH_ENDPOINT`, `BB_TOKEN_ENDPOINT`, `BB_CLIENT_ID=bb-desktop`, `BB_CA_FILE`.
- **Device approval:** a user's first open enrols the device (pending). An owner/admin of the company approves it in
  the web console (Security → Devices). The console relays the approval to kasdecide with the admin's own DPoP proof,
  and an approver may not approve their own device.

## Secrets on the host (pilot trade-off, stated plainly)

- Each service reads its keys, passwords and DSN password files from its own secret volume. The container
  environment holds no secret: DSNs carry `passfile=/s/pgpass`; bbkasdecide keys come from `BBKD_*_FILE`, and inline
  keys are refused outside dev/test; Keycloak reads its DB and bootstrap passwords from `KC_CONFIG_FILE`. `ship.sh`
  passes secrets through stdin, `--env-file <(...)` or `/dev/fd`, never through a command line.
- The OpenBao **unseal key** (`secrets/bao-init.json`) and the anchor **signer token** live ON the host, so the host
  can unseal after a reboot and the reconciler can sign. **Whoever controls the host can sign checkpoints: in this
  pilot, anchor-signer security equals host security.** The root token is revoked after `bao-init`.
- The signer token is periodic (32 days). Run `ship.sh renew-signer` weekly (cron); `smoke` fails when it has fewer
  than 7 days left.
- Trusted proxy: control and Keycloak trust `X-Forwarded-*` only from the docker bridge gateway address of
  `bbpilot-net`. Every host process that connects to the loopback ports also arrives from that address. **Limit:** a
  process on the host can set the client address that control logs and rate-limits by. Host access is
  root-equivalent here (docker group).

## Not in the pilot (disabled, listed on purpose)

- **Agents, sandbox, secrets broker, workload-identity issuer (`bbidissuer`)**: not deployed. In production the issuer
  needs a separate OS user from the broker (`BLACKBOX_IDISSUER_ALLOW_SAME_UID` is refused outside dev/test). This needs
  its own design on the VM.
- **Supervisor console roles** (kill / audit DSNs, `sup.bind_tenant_role`): not configured. The console's kill and
  agent-audit views report "not configured".
- **Demo seed** (`demoseed`, `demoprovision`): dev-only by design (they refuse `BLACKBOX_ENV=prod`). Create synthetic
  data through the web app or API.
- **UI banner**: the web app has no label hook. The sign-in page shows the realm name "BLACKBOX Pilot - synthetic data
  only, not production-certified".

## Local proof (what ran green)

`local/proof.sh all` on an arm64 Mac (Docker), from an empty state:
- **Stand-ins:**
  - two PostgreSQL 17 servers, TLS only with verify-full certificates; their admin role is shaped like Supabase's
    `postgres` (not a superuser; CREATEROLE, CREATEDB, BYPASSRLS), with pgcrypto in schema `extensions`;
  - RustFS with Object Lock behind HTTPS (anchor bucket), plus a plain bucket for documents;
  - Caddy with this kit's site blocks.
- **Setup steps:** `ship.sh build`, `bao-init`, `db-init`, `anchor-bootstrap` (`head = empty`), `up`. Up provisions
  the realm itself.
- **Smoke:** all checks pass, including:
  - `/readyz` with database, ledger, authz and rollback anchor all ok;
  - Keycloak master realm and admin console not published;
  - signer token TTL above 7 days;
  - no dev or test setting in any container.
- **Round trip** (`services/control/e2e/pilot_roundtrip_test.go`, build tags `e2e pilot`), run from a container
  through the public names:

| Step | Result |
|---|---|
| A | owner and viewer first sign-in (TOTP enrolment + new password); owner token: `amr [pwd otp]`, DPoP-bound, azp `bb-desktop` |
| B | workspace set to opaque ingestion; dataset + confidential asset; view grant to the viewer (ledgered) |
| C | `bbent-admin provision` (bb-ent-admin service account, through the public gateway) |
| D | viewer `bbhelper enroll` (pending), then the owner approves the device in the web console (relay to kasdecide) |
| E | owner `bbhelper protect` (client-side TDF); reserve upload; PUT the ciphertext into the documents bucket |
| F | viewer downloads the version: byte-identical |
| G | viewer `bbhelper open` on the approved device: **decision allow, KAS key release, plaintext identical** |
| H | owner revokes the grant; the viewer's next open: **deny, ACCESS_REVOKED** |

Not emulated locally:
- the Supabase pooler (Supavisor: `<role>.<ref>` user names, databases other than `postgres`);
- Supabase's `supautils` restrictions;
- B2 application-key scoping (one stand-in key served as runtime, reader and bootstrap key);
- B2's support for `If-None-Match: *` and `x-amz-checksum-sha256` on PutObject (the checkpoint writer needs both);
- Let's Encrypt;
- the shared Caddy's real layout.

## Backups (pilot)

- `${PILOT_HOME}/secrets/` and `bao-init.json` (unseal key; its root token is revoked after setup): keep an encrypted
  copy off the host. Without the scope, ledger and state keys the databases are useless. Without OpenBao's data and
  unseal key, no new checkpoint can be signed.
- Supabase: the project's own backups (plan dependent), and optionally `pg_dump` of `blackbox` and `bb_ledger`.
- **Restoring a database or ledger older than the newest checkpoint fails closed, by design**: the anchor detects the
  rollback. Recovery is a human decision: start a new ledger prefix and run a new `anchor-bootstrap`.
