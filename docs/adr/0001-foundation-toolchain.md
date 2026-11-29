# ADR-0001: Foundation toolchain and repository layout

- Status: accepted (reversible; ARCH)
- Date: 2026-11-29
- Deciders: ARCH (Claude). No security-sensitive content.
- Tasks: FOUND-02, FOUND-04

## Context
Master plan proposes Go control plane, Rust/Tauri desktop, React/TS web. We need a reproducible build from a clean checkout on macOS ARM64 dev and Linux/Windows CI.

## Decision
1. One Go module at repo root (`github.com/EyalWorkNow/blackbox`), `go 1.27.4`. Split into modules only when a service needs an independent release cadence.
2. Dev tools pinned through the go.mod `tool` directive (staticcheck v0.8.2, govulncheck v1.10.0) — versions and checksums live in go.mod/go.sum, no separate installer.
3. Rust pinned by `rust-toolchain.toml` (1.100.1). Node pinned by `.nvmrc` (24.5.0). Both are inert until DESKTOP/FE packages begin; lockfiles arrive with the first package.
4. `make ci` = lint + race tests + govulncheck + real-binary smoke. CI runs the same targets.
5. Contract is OpenAPI **3.0.3**, validated by kin-openapi in Go tests. 3.1 was rejected for now because kin-openapi's 3.1 support is partial; revisit at API-01.
6. GitHub Actions pinned by commit SHA; versions older than 14 days preferred (setup-go v7.0.0 chosen over v7.1.0, released 2026-11-17).
7. Local containers via Colima (Apache-2.0) + Docker CLI, not Docker Desktop (commercial licence terms).

## Alternatives considered
- Bazel/Nx monorepo tooling: rejected, no measured need.
- Go workspace with per-service modules: deferred until a second Go service exists.

## Consequences
Single `go test ./...` gate. Changing the OpenAPI major requires replacing the validator.

## Verification
`docs/work/evidence/FOUND-02.md`, `FOUND-04.md`.
