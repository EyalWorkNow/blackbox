# Fresh installation

Only the **dev-demo** package (`deploy/dev-demo`) is installable and tested. Everything else in `deploy/` is
DOCUMENTED-ONLY or BLOCKED.

## Prerequisites (complete list; verified by the clean-environment test)
Build and test host (Linux or macOS):
| Need | Version | Why |
|---|---|---|
| Go | exactly the `go` line of `go.mod` (1.27.4) | build, tests, `go tool staticcheck/govulncheck` |
| C compiler + libc headers (`gcc libc6-dev` on Debian) | any | `go test -race` (cgo) — `make test` uses `-race` |
| GNU make, git, curl, openssl, python3 | distro | Makefile, scripts (`scripts/smoke.sh` uses python3 and curl; `gen-secrets.sh` uses openssl) |
| PostgreSQL 18 client tools (`pg_dump`, `pg_restore`, `psql`, `pg_isready`) | 18.x | backup/restore scripts and restore tests. Debian bookworm ships 15: add the PGDG repository (`postgresql-common` → `apt.postgresql.org.sh`), then `postgresql-client-18`. With Docker, the server container provides them (`BB_PG_EXEC="docker exec -i <pg>"`) |
| `ca-certificates` | distro | module and toolchain downloads over TLS |
| Docker Engine with Compose v2 (or Colima) | tested 29.5 | dev stacks and integration containers |
| Internet access | — | Go modules (proxy.golang.org + sum.golang.org), images (Docker Hub, quay.io), Go toolchain download |
Desktop app only: Node per `.nvmrc`, Rust per `rust-toolchain.toml`, platform WebView deps (see `ci.yml`).
Enterprise slice only: everything in `infra/dev/opentdf/up.sh` (Docker, openssl).

Previously undocumented (identified while building the clean-environment test, which installs exactly the list
above into a bare `debian:bookworm`): `gcc`/`libc6-dev` (`make test` uses `-race`); `python3` and `curl`
(`scripts/smoke.sh`); PostgreSQL **18** client tools (bookworm ships 15, which cannot dump a PostgreSQL 18
server); `ca-certificates` (a bare image has none, so HTTPS downloads fail); `postgresql-common` to add the PGDG
repository. Also observed: on a heavily loaded host, module downloads can hit TLS handshake timeouts — the test
retries `go mod download`.
Details and raw output: `docs/work/evidence/OPS.md`.

## One command: complete development demonstration environment
`make demo-up` / `make demo-down` / `make demo-status` start the WHOLE system as one local stack (web app + control API,
desktop-app backend: key gateway, KAS, key-release authority, one identity provider, one database + ledger + rollback anchor):
see `infra/dev/full/README.md`. The Data Pool-only environment below is `make pool-demo-up`.
```
make pool-demo-up # Data Pool only: stack + ledger + reconciler + control in the background; waits for ops /readyz 200;
                  # seeds synthetic tenants acme-demo / globex-demo and test identities (Keycloak users)
make pool-demo-down # stops it and removes containers + volumes (DEMO_PURGE=1 also deletes generated dev secrets)
DEMO_WITH_ENT=1 make pool-demo-up   # also the enterprise slice (make ent-up) — not exercised by workstream E
```
Not in `make demo-up`: the Secrets Broker + `bbidissuer` (VAULT F1). There is no dev compose stack for
OpenBao + broker + issuer yet (only the test target `make secrets-broker-it`); the issuer additionally needs a
second OS user (broker uid ≠ issuer uid), which a single-user demo cannot provide without the dev escape hatch.
Gap OPS-D2.
```
```
Synthetic data only; passwords/TOTP secrets are random per install (`infra/dev/datapool/secrets/users.env`).

## dev-demo installation, step by step (tested)
```
git clone https://github.com/EyalWorkNow/blackbox && cd blackbox
make build && make smoke                     # binary refuses unsafe config, serves /v1/healthz
infra/dev/datapool/up.sh                     # stack + roles + ledger-init + migrate + reconciler + control
#   (side by side with another stack: BB_POOL_NAME=… BB_POOL_PORT_BASE=… → ports <base>10/20/30/31/40)
deploy/dev-demo/smoke.sh                     # acceptance run A1–A7 (brings the stack up and down itself)
```
What `up.sh` does, in order: generate dev secrets (`gen-secrets.sh`, git-ignored) → `docker compose up`
(PostgreSQL 18.7 + Keycloak 26.8.2, pinned by digest, loopback only) → Keycloak realm and synthetic users →
roles `bb_owner`, `bb_app`, `bb_ledger_owner/_writer/_reader` and databases `bb_pool`, `bb_ledger` →
`control ledger-init` → `control migrate` → `control reconcile` (background) → `control config check` →
`control` on `127.0.0.1:18230` (ops listener `127.0.0.1:18231`).

## Clean-environment test
```
infra/ops/clean-env-test.sh        # fresh debian:bookworm container, documented prerequisites only
```
It installs the prerequisites above into a pinned `debian:bookworm` container, copies the committed tree in
(`git archive HEAD`), downloads Go from go.dev with SHA-256 verification, then runs `make build`, `make smoke`,
`control config check` (OK + an unsafe-prod refusal), the control-plane unit tests, and the integration
subset against sibling PostgreSQL/RustFS containers. Limitation: the container has no Docker, so the
compose-based dev-demo itself is exercised on the host (`deploy/dev-demo/smoke.sh`), not inside it.
