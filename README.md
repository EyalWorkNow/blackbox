# BLACKBOX

Two products on one security core: **BLACKBOX Enterprise** (persistent `.blackbox` file protection with a managed viewer) and **BLACKBOX Startup Data Pool** (private per-company repository with investor data rooms).

**Status: foundation only. Nothing here is a working, supported or certified product.** See `docs/work/status.md` and `docs/release/gates.md`.

## Build

Requires Go 1.27.4 (pinned in `go.mod`). Rust and Node pins (`rust-toolchain.toml`, `.nvmrc`) apply once those packages exist.

```sh
make ci       # lint + race tests + govulncheck + real-binary smoke
make build    # bin/control
```

Run locally (loopback only; any other dev bind is refused):

```sh
BLACKBOX_ENV=dev BLACKBOX_LISTEN_ADDR=127.0.0.1:8080 ./bin/control
curl http://127.0.0.1:8080/v1/healthz
```

## Where things are

| Path | Contents |
|---|---|
| `docs/plan/` | Master engineering directive (authoritative baseline) |
| `docs/work/` | status, dependency graph, traceability, roles, evidence |
| `docs/adr/` | architecture decisions |
| `docs/security/` | threat model, risk register |
| `docs/decisions/open.md` | open decisions and blockers |
| `docs/oss/registry.md` | third-party components and qualification state |
| `docs/release/` | gates, readiness matrix, SBOM |
| `packages/contracts/` | OpenAPI + event schemas (validated in tests) |
| `services/control/` | control-plane API |
