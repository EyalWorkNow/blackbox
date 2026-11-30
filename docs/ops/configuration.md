# Configuration and `control config check`

All configuration of `control` is explicit environment variables. There are no implicit defaults
for security-relevant values; anything missing or unsafe refuses to start (exit 2).

## Validate before every start
```
control config check     # same environment the process will get; no network connections
```
The production-unsafe checks (`config.Safety`: secret-file modes, DSN TLS of every DSN, dev-only escape hatches)
are ALSO enforced at startup by every command (`control`, `migrate`, `ledger-init`, `reconcile`) — exit 2 with
`unsafe configuration`. They are strict unless `BLACKBOX_ENV=dev`: an unset environment is treated as production.
DSN TLS is decided by parsing (`services/internal/pgtls.VerifyFull`, shared with the secrets broker): TLS with
certificate and host-name verification on every candidate connection; repeated `sslmode`, `require`, `verify-ca`,
`prefer`/`allow` fallbacks, Unix sockets and look-alike values such as `application_name=sslmode=verify-full` are
refused (`TestVerifyFull`, `TestSafety`).
Prints `config OK: env=… listen=… ops_listen=… datapool=…` (exit 0) or one `config error:` line per
problem (exit 2). `deploy/dev-demo` runs it before starting the server (`infra/dev/datapool/up.sh`).

What it checks (unit tests: `TestConfigCheck`, `TestLoad`, `TestOpsListenAddr` in `services/control`):

| Check | dev | staging / prod |
|---|---|---|
| `BLACKBOX_ENV` ∈ dev, staging, prod | required | required |
| `BLACKBOX_LISTEN_ADDR` IP literal + port (no hostnames) | loopback only | any IP |
| `BLACKBOX_OPS_LISTEN_ADDR` (optional) as above, ≠ listen addr | loopback only | any specific IP; all-interfaces only with `BLACKBOX_OPS_LISTEN_ALLOW_ANY=yes` |
| `BLACKBOX_TRUSTED_PROXY_CIDRS` | any | no IPv4 prefix shorter than /8, no IPv6 shorter than /32 |
| Data pool: all of PG DSN, ledger DSN, scope key file, OIDC issuer/audience/allowed azp, step-up AMR/ACR + max age | required | required |
| OIDC issuer | http allowed | https only |
| `BLACKBOX_PG_DSN`, `BLACKBOX_LEDGER_DSN`, and (if set) `BLACKBOX_PG_OWNER_DSN`, `BLACKBOX_LEDGER_OWNER_DSN`, `BLACKBOX_LEDGER_READER_DSN`, `BLACKBOX_AUDIT_DSN`, `BLACKBOX_IDISSUER_PG_DSN` | any | verified TLS (parsed) |
| `BLACKBOX_SCOPE_KEY_FILE`, `BLACKBOX_LEDGER_KEY_FILE` (hex, ≥ 32 bytes), `BLACKBOX_IDISSUER_AGENT_KEY_FILE`, `_OPS_KEY_FILE`, `_TENANTS_FILE` (if set) | must exist | + mode must not be group/other readable (POSIX; Windows ACLs not inspected) |
| `BLACKBOX_ROLLBACK_ANCHOR=disabled-dev-only` | accepted | **refused** (the anchor is not wired into `control`) |
| Redemption MFA (`BLACKBOX_REDEEM_STEPUP_AMR` or `_ACR`) | required | required |

`control reconcile` enforces the anchor rule itself as well (`TestReconcileRefusesAnchorOptOutOutsideDev`):
the dev-only opt-out is refused unless `BLACKBOX_ENV=dev`. Consequence: **`control reconcile` cannot run
outside dev today**, so the data pool cannot be operated outside dev until the anchor is wired (open
finding OPS-F1).

## Configuration variables — full table (source of truth for docs/work/integration-registry.md §6)

Prefix note: bbidissuer uses `BLACKBOX_IDISSUER_*` (same `BLACKBOX_` prefix).

Legend: **R** required, **O** optional, **C** required when its feature is enabled. "Default" is used only for
optional values; required values never default. "prod" = `BLACKBOX_ENV` staging/prod (control) or the
equivalent production deployment. Prefixes: `BLACKBOX_` (control plane), `BBKD_` (bbkasdecide),
`BBKASGW_` (KAS gateway), `BB_` (desktop helper, sandbox). Do not add a fourth prefix.

### control (`services/control/cmd/control`; API, `migrate`, `ledger-init`, `reconcile`, `config check`)
| Variable | Used by | Req | Default | Constraint / production rule |
|---|---|---|---|---|
| `BLACKBOX_ENV` | API, reconcile, config check | R | — | `dev`, `staging`, `prod`; reconcile needs `dev` while the anchor is unwired |
| `BLACKBOX_LISTEN_ADDR` | API | R | — | IP literal:port; dev → loopback only |
| `BLACKBOX_OPS_LISTEN_ADDR` | API | O | off | serves only `GET /readyz` + `GET /metrics`; ≠ listen addr; not all-interfaces outside dev unless `BLACKBOX_OPS_LISTEN_ALLOW_ANY=yes` |
| `BLACKBOX_OPS_LISTEN_ALLOW_ANY` | API | O | unset | `yes` permits an all-interfaces ops listener outside dev |
| `BLACKBOX_DATAPOOL` | API | O | `disabled` | `enabled` turns on every C row below |
| `BLACKBOX_PG_DSN` | API | C | — | runtime role (bb_app), never the owner; prod `sslmode=verify-full` |
| `BLACKBOX_LEDGER_DSN` | API | C | — | ledger WRITER role; prod `verify-full` |
| `BLACKBOX_SCOPE_KEY_FILE` | API, migrate, reconcile | C / R | — | hex ≥ 32 bytes; prod: not group/other readable |
| `BLACKBOX_OIDC_ISSUER` | API | C | — | exact issuer URL; prod `https` |
| `BLACKBOX_OIDC_AUDIENCE` | API | C | — | resource-server client id (`bb-control`) |
| `BLACKBOX_OIDC_ALLOWED_AZP` | API | C | — | comma list, ≥ 1 client |
| `BLACKBOX_REDEEM_STEPUP_AMR` / `_ACR` | API | C (one of) | — | redemption requires MFA (`otp,hwk`) |
| `BLACKBOX_REDEEM_STEPUP_MAX_AGE` | API | C | — | duration in (0, 24h] |
| `BLACKBOX_TRUSTED_PROXY_CIDRS` | API | O | none (TCP peer is the client) | canonical CIDRs of reverse proxies only |
| `BLACKBOX_PG_OWNER_DSN` | migrate, reconcile | R | — | NOSUPERUSER NOBYPASSRLS owner (migrate refuses otherwise); prod `verify-full` |
| `BLACKBOX_APP_ROLE` | migrate | R | — | runtime role to grant |
| `BLACKBOX_LEDGER_KEY_FILE` | migrate, ledger-init, reconcile | R | — | receipt key, hex ≥ 32 bytes; prod mode 0600 |
| `BLACKBOX_LEDGER_OWNER_DSN` | ledger-init | R | — | ledger owner; prod `verify-full` |
| `BLACKBOX_LEDGER_WRITER_ROLE` | ledger-init | R | — | role allowed to append |
| `BLACKBOX_LEDGER_READER_DSN` | reconcile | R | — | ledger reader; prod `verify-full` |
| `BLACKBOX_LEDGER_ID` | reconcile | R | — | printed by `ledger-init` |
| `BLACKBOX_RECONCILE_EVERY` | reconcile | R | — | duration in [1s, 30m] |
| `BLACKBOX_ROLLBACK_ANCHOR` | reconcile, config check | R (reconcile) | — | only `disabled-dev-only`, only with `BLACKBOX_ENV=dev` (escape hatch refused in prod) |
| `BLACKBOX_AUDIT_DSN` | `bbauditverify` | R | — | read-only access to the audit tables; verified TLS outside dev (config.Safety, when set for control) |

### bbidissuer (`services/control/cmd/bbidissuer`; Secrets Broker workload-identity issuer, VAULT F1)
| Variable | Req | Constraint / production rule |
|---|---|---|
| `BLACKBOX_IDISSUER_SOCKET` | R | Unix socket path; directory owned by the issuer, no access for others |
| `BLACKBOX_IDISSUER_SOCKET_GROUP` | R | group shared with the broker; socket 0660 |
| `BLACKBOX_IDISSUER_BROKER_UID` | R | broker uid; never 0, never the issuer's uid |
| `BLACKBOX_IDISSUER_ALLOW_SAME_UID` | O | `dev-only` removes the OS boundary. bbidissuer itself is made dev/test-only fail-safe in PR #35 (OPS-C2). `control` (all commands, via `config.Safety`) refuses it whenever `BLACKBOX_ENV` ≠ `dev` |
| `BLACKBOX_IDISSUER_AGENT_KEY_FILE` | R | PKCS#8 PEM Ed25519, mode 0600 (config check: exists, not group/other readable outside dev) |
| `BLACKBOX_IDISSUER_OPS_KEY_FILE` | O | operator key for lease-admin; must differ from the agent key |
| `BLACKBOX_IDISSUER_PG_DSN` | R | supervisor DB role bound as `identity`; config check: `verify-full` outside dev |
| `BLACKBOX_IDISSUER_TENANTS_FILE` | R | JSON tenant → id + issuer key PEM; mode 0600 outside dev (config.Safety) |
| `BLACKBOX_IDISSUER_POLICY_VERSION` | R | current Supervisor policy version |
| `BLACKBOX_IDISSUER_ISSUER` | R | JWT `iss` (OpenBao `bound_issuer`) |

### bbkasdecide (`services/control/cmd/bbkasdecide`; enterprise slice control plane)
| Variable | Req | Constraint |
|---|---|---|
| `BBKD_LISTEN`, `BBKD_TLS_CERT`, `BBKD_TLS_KEY`, `BBKD_CA` | R | mTLS listener; only client certs issued by `BBKD_CA` (gateway/admin) |
| `BBKD_PUBLIC_LISTEN` | R | capability-issuer discovery/JWKS (TLS, no client cert) |
| `BBKD_APP_DSN`, `BBKD_LEDGER_DSN` (and `BBKD_OWNER_DSN`, `BBKD_SUPER_DSN`) | R | every `*_DSN` must pass `pgtls.VerifyFull` unless `BBKD_ENV` is exactly `dev`/`test` (enforced in `need()`) |
| `BBKD_SCOPE_KEY`, `BBKD_LEDGER_STATE_KEY` | R | hex keys (passed as values, not files — gap: prefer `*_FILE`) |
| `BBKD_IDP_ISSUER`, `BBKD_IDP_JWKS`, `BBKD_IDP_AUDIENCE`, `BBKD_IDP_CLIENTS` | R | user IdP; clients non-empty list |
| `BBKD_GATEWAY_URL`, `BBKD_CAP_ISSUER`, `BBKD_KAS_AUDIENCE` | R | no trailing `/`; capability TTL ≤ 5 min (code) |
| `BBKD_ROLLBACK_ANCHOR` | R | only `disabled-dev-only` (anchor unwired). Environment gating (`BBKD_ENV`, fail-safe) is added by PR #30 — not by this PR; on main today bbkasdecide accepts the opt-out without an environment check |
| `BBKD_OWNER_DSN`, `BBKD_LEDGER_KEY`, `BBKD_LEDGER_ID`, `BBKD_RECONCILE_EVERY` | R (`reconcile`) | seconds 1..1800 |
| `BBKD_SUPER_DSN`, `BBKD_OWNER_PASSWORD`, `BBKD_APP_PASSWORD`, `BBKD_LEDGER_OWNER_PASSWORD`, `BBKD_LEDGER_WRITER_PASSWORD` | R (`devbootstrap` only) | DEV bootstrap; superuser DSN must never exist in production |
No `config check` subcommand yet (OPS-G6); validation happens at startup.

### KAS gateway (`services/bbhelper/cmd/bbkasgw`) — all required
`BBKASGW_LISTEN`, `BBKASGW_PUBLIC_URL` (https://host[:port], no path), `BBKASGW_UPSTREAM` (https KAS), `BBKASGW_IDP_ISSUER`,
`BBKASGW_IDP_JWKS`, `BBKASGW_IDP_AUDIENCE`, `BBKASGW_KAS_AUDIENCE`, `BBKASGW_AUDIT_LOG`, `BBKASGW_CAP_ISSUER`, `BBKASGW_CAP_JWKS`,
`BBKASGW_TLS_CERT`, `BBKASGW_TLS_KEY`, `BBKASGW_CA`, `BBKASGW_CONTROL_URL` (https), `BBKASGW_CONTROL_CERT`, `BBKASGW_CONTROL_KEY`
(mTLS client identity towards bbkasdecide). URLs must be https.

### Desktop helper (`services/bbhelper`, launched by the desktop app)
| Variable | Req | Default / constraint |
|---|---|---|
| `BB_PLATFORM_URL`, `BB_TOKEN_ENDPOINT`, `BB_AUTH_ENDPOINT` | R | https only |
| `BB_CLIENT_ID`, `BB_CA_FILE`, `BB_AUDIT_LOG` | R | |
| `BB_KAS_URL` | O | defaults to `BB_PLATFORM_URL`; https |
| `BB_KAS_ALLOWLIST` | O | defaults to `[BB_KAS_URL]` |
| `BB_LOGIN_NONCE` | O | set by the desktop app for login-line binding |
| `BB_HELPER_DEBUG` | O | `1` enables debug output — must be unset in release builds |
| `BB_CONTROL_URL` | R (`bbent-admin`) | https |

### Sandbox (`services/sandbox`)
`BB_PROXY_SOCK` (set by the launcher inside the agent container; reserved, user policy cannot override),
`BB_SESSION` (relay token, passed by name only), `BBINIT_REPORT` (`1` = print the confinement report).

### Test-only (never read by product code paths)
`BLACKBOX_TEST_*`, `BB_*_PASSWORD`, `BB_TENANT_*`, `BB_ASSET_*`, `BB_GRANT_*`, `BB_*_SUB`, `BB_RL_*`, `BB_E2E_*`, `BB_KC_*`, `BB_DB_ADDR`,
`BB_OTHER_*`, `BB_ADMIN_CLIENT_*`, `BB_ADMIN_CERT/KEY`, `BB_GATEWAY_CLIENT_*`, `BB_DIRECT_KAS_URL`, `BB_CAP_ISSUER`, `BB_ENT_NAME`,
`BB_SANDBOX_PREBUILT`, `BB_LAUNCHER_AMBIENT_TOKEN` (test harnesses in `enttest/`, `*_test.go`).
Ops scripts (`infra/ops`, `deploy/`): `BB_PG_EXEC`, `BB_PG_USER`, `BB_MAIN_DB`, `BB_LEDGER_DB`, `BB_BACKUP_DIR`, `BB_TARGET_*`,
`BB_MAIN_OWNER`, `BB_LEDGER_OWNER`, `BB_I_UNDERSTAND_LEDGER_ROLLBACK`, `BB_POOL_*`, `BB_DEMO_WORK`, `DEMO_*`.

## Settings by process

| Process | Variables |
|---|---|
| `control` (API) | `BLACKBOX_ENV`, `BLACKBOX_LISTEN_ADDR`, `BLACKBOX_OPS_LISTEN_ADDR`, `BLACKBOX_DATAPOOL`, `BLACKBOX_PG_DSN` (bb_app), `BLACKBOX_LEDGER_DSN` (ledger writer), `BLACKBOX_SCOPE_KEY_FILE`, `BLACKBOX_OIDC_ISSUER`, `BLACKBOX_OIDC_AUDIENCE`, `BLACKBOX_OIDC_ALLOWED_AZP`, `BLACKBOX_REDEEM_STEPUP_AMR` / `_ACR`, `BLACKBOX_REDEEM_STEPUP_MAX_AGE`, `BLACKBOX_TRUSTED_PROXY_CIDRS` |
| `control migrate` | `BLACKBOX_PG_OWNER_DSN`, `BLACKBOX_APP_ROLE`, `BLACKBOX_SCOPE_KEY_FILE`, `BLACKBOX_LEDGER_KEY_FILE` |
| `control ledger-init` | `BLACKBOX_LEDGER_OWNER_DSN`, `BLACKBOX_LEDGER_KEY_FILE`, `BLACKBOX_LEDGER_WRITER_ROLE` |
| `control reconcile` | `BLACKBOX_ENV`, `BLACKBOX_PG_OWNER_DSN`, `BLACKBOX_SCOPE_KEY_FILE`, `BLACKBOX_LEDGER_READER_DSN`, `BLACKBOX_LEDGER_KEY_FILE`, `BLACKBOX_LEDGER_ID`, `BLACKBOX_RECONCILE_EVERY` (1s–30m), `BLACKBOX_ROLLBACK_ANCHOR` |
| `bbkasdecide` (enterprise slice) | `BBKD_*` (see `services/control/cmd/bbkasdecide/main.go` `serveConfig`); validated at startup, no separate `check` command yet (gap OPS-G6) |

Database roles: `bb_owner` (schema owner, NOSUPERUSER NOBYPASSRLS; `control migrate` refuses a superuser
or BYPASSRLS owner, `TestMigrateRefusesPrivilegedOwner`), `bb_app` (runtime), ledger owner / writer /
reader in a separate database. Provisioning SQL: `infra/dev/datapool/up.sh`.
