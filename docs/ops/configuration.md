# Configuration and `control config check`

All configuration of `control` is explicit environment variables. There are no implicit defaults
for security-relevant values; anything missing or unsafe refuses to start (exit 2).

## Validate before every start
```
control config check     # same environment the process will get; no network connections
```
Prints `config OK: env=… listen=… ops_listen=… datapool=…` (exit 0) or one `config error:` line per
problem (exit 2). `deploy/dev-demo` runs it before starting the server (`infra/dev/datapool/up.sh`).

What it checks (unit tests: `TestConfigCheck`, `TestLoad`, `TestOpsListenAddr` in `services/control`):

| Check | dev | staging / prod |
|---|---|---|
| `BLACKBOX_ENV` ∈ dev, staging, prod | required | required |
| `BLACKBOX_LISTEN_ADDR` IP literal + port (no hostnames) | loopback only | any IP |
| `BLACKBOX_OPS_LISTEN_ADDR` (optional) as above, ≠ listen addr | loopback only | any IP |
| Data pool: all of PG DSN, ledger DSN, scope key file, OIDC issuer/audience/allowed azp, step-up AMR/ACR + max age | required | required |
| OIDC issuer | http allowed | https only |
| `BLACKBOX_PG_DSN`, `BLACKBOX_LEDGER_DSN`, and (if set) `BLACKBOX_PG_OWNER_DSN`, `BLACKBOX_LEDGER_OWNER_DSN`, `BLACKBOX_LEDGER_READER_DSN` | any | `sslmode=verify-full` |
| `BLACKBOX_SCOPE_KEY_FILE`, `BLACKBOX_LEDGER_KEY_FILE` (if set): hex, ≥ 32 bytes | required | + mode must not be group/other readable (POSIX; Windows ACLs not inspected) |
| `BLACKBOX_ROLLBACK_ANCHOR=disabled-dev-only` | accepted | **refused** (the anchor is not wired into `control`) |
| Redemption MFA (`BLACKBOX_REDEEM_STEPUP_AMR` or `_ACR`) | required | required |

`control reconcile` enforces the anchor rule itself as well (`TestReconcileRefusesAnchorOptOutOutsideDev`):
the dev-only opt-out is refused unless `BLACKBOX_ENV=dev`. Consequence: **`control reconcile` cannot run
outside dev today**, so the data pool cannot be operated outside dev until the anchor is wired (open
finding OPS-F1).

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
