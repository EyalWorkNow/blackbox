# FOUND-02 evidence — reproducible toolchain

- Date: 2026-11-29 · Host: Darwin arm64 · Author: Claude (OPS) · Review: pending AI review
- Decision record: ADR-0001

## Pins
| Tool | Pin | Where |
|---|---|---|
| Go | 1.27.4 | `go.mod` (`go` directive); CI uses `go-version-file: go.mod` |
| staticcheck | v0.8.2 | `go.mod` tool directive + go.sum |
| govulncheck | v1.10.0 | `go.mod` tool directive + go.sum |
| gitleaks | v8.30.1 | `.github/workflows/ci.yml` (`go run …@v8.30.1`, checksum DB verified) |
| Rust | 1.100.1 | `rust-toolchain.toml` (inert until DESKTOP-01) |
| Node | 24.5.0 | `.nvmrc` (inert until FE packages) |
| CI actions | SHA | `.github/workflows/ci.yml` |
| Container runtime (dev) | Colima 0.10.3 + Docker CLI 29.10.1 | local only; not started (OPEN-001, disk) |

Lockfiles: `go.sum` (Go). Cargo.lock / package-lock.json are created with the first Rust/Node package.

## Make targets
`build`, `lint` (gofmt + vet + staticcheck), `test` (race), `vuln`, `smoke` (real binary; negative config cases must exit 2), `ci` (all).
"Local startup" of dependencies (`compose up`) belongs to INFRA-01 and is blocked by OPEN-001.

## Run
```
$ make clean && make ci
go vet ./...
go tool staticcheck ./...
go test -count=1 -race ./...
ok  	github.com/EyalWorkNow/blackbox/packages/contracts	1.044s
ok  	github.com/EyalWorkNow/blackbox/services/control/cmd/control	1.046s
ok  	github.com/EyalWorkNow/blackbox/services/control/internal/apierr	1.044s
ok  	github.com/EyalWorkNow/blackbox/services/control/internal/config	1.017s
go tool govulncheck ./...
No vulnerabilities found.
go build -trimpath -o bin/control ./services/control/cmd/control
bash scripts/smoke.sh bin/control
smoke OK
exit=0
```

## Acceptance: clean checkout builds without undocumented manual edits
Local: passes above. Clean-clone on CI runners (ubuntu-24.04, windows-2025): see FOUND-03 evidence.

## Residual
- Local container stack unverified (OPEN-001).
- Windows: compile + unit/contract tests only; smoke script is bash/Linux.
