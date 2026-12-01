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
| `gateway` + `platform` | target `gateway` + OpenTDF platform v0.31.0 | KAS behind the gateway (shared network namespace) |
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

## Not in the pilot (disabled, listed on purpose)

- **Agents, sandbox, secrets broker, workload-identity issuer (`bbidissuer`)**: not deployed. In production the issuer
  needs a separate OS user from the broker (`BLACKBOX_IDISSUER_ALLOW_SAME_UID` is refused outside dev/test). This needs
  its own design on the VM.
- **Supervisor console roles** (kill / audit DSNs, `sup.bind_tenant_role`): not configured. The console's kill and
  agent-audit views report "not configured".
- **Protected uploads and key release** (`BLACKBOX_OBJECT_STORE_*`, `BLACKBOX_TDF_KAS_URLS`, OpenTDF policy
  provisioning): not configured. The gateway and KAS run, but no document can be encrypted or opened yet. This needs
  a second bucket and the policy step (`bbent-admin provision`).
- **Demo seed** (`demoseed`, `demoprovision`): dev-only by design (they refuse `BLACKBOX_ENV=prod`). Create synthetic
  data through the web app or API.
- **UI banner**: the web app has no label hook. The sign-in page shows the realm name "BLACKBOX Pilot - synthetic data
  only, not production-certified".

## Local proof (what ran green)

`local/proof.sh all` on an arm64 Mac (Docker), from an empty state:

- **Stand-ins**:
  - two PostgreSQL 17 servers, TLS only with verify-full certificates. Their admin role is shaped like Supabase's
    `postgres` (not a superuser; CREATEROLE, CREATEDB, BYPASSRLS), with pgcrypto in schema `extensions`;
  - RustFS with Object Lock behind HTTPS;
  - Caddy with this kit's site blocks.
- **Setup steps**: `ship.sh build`, `bao-init`, `db-init`, `anchor-bootstrap` (`head = empty`), `up`. Up provisions
  the realm itself.
- **Smoke**: all checks pass, including `/readyz` with `database`, `ledger`, `authz_ready` and `rollback_anchor`
  all ok, and no dev or test setting in any running container.
- **Authenticated check** (temporary test, not committed), run from a container on the network through Caddy:
  - first sign-in by the `ship.sh user` account: password form, then CONFIGURE_TOTP, then UPDATE_PASSWORD;
  - a DPoP-bound token (`cnf` present);
  - `GET /v1/workspaces` 200, `POST /v1/datasets` 201, `GET /v1/members` 200, `GET /v1/devices` 200 with `admin_htu`;
  - audit events recorded;
  - a replayed DPoP proof gets 401, and the token used as Bearer gets 401.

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
