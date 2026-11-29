# FOUND-01 evidence — repository inventory

- Date: 2026-11-29T12:53:49Z  · Host: Darwin arm64  · Author: Claude (BE/ARCH)  · Review: pending AI review

## Starting state (before this task)

Directory `~/Downloads/blackboxproject` contained exactly one file: `BLACKBOX_CLAUDE_ENGINEERING_MASTER_PLAN.md` (189535 bytes, sha256 883b56596d4371dae29c0a01839a750bd806b14ae3b26d7dbb9b2235069429f4). No git repo, no code, no tests, no licences, no build commands. Moved to `~/Projects/blackboxproject` (destination verified absent first); Desktop symlink created.

## Toolchain inventory (commands executed)

```
$ go version
go version go1.27.4 darwin/arm64
$ rustc --version
rustc 1.100.1 (20ddd0171 2026-11-25)
$ cargo --version
cargo 1.100.1 (3acc79c0c 2026-11-05)
$ node -v
v24.5.0
$ npm -v
11.5.1
$ git --version
git version 2.42.0
$ psql --version
psql (PostgreSQL) 14.17 (Homebrew)
$ colima version
colima version 0.10.3
$ docker --version
Docker version 29.10.1, build c48360f51c
```

## Current tree (untracked files staged for initial commit)

```
.github/CODEOWNERS
.github/dependabot.yml
.github/workflows/ci.yml
.gitignore
.nvmrc
docs/adr/0000-template.md
docs/adr/0001-foundation-toolchain.md
docs/decisions/open.md
docs/oss/registry.md
docs/plan/BLACKBOX_CLAUDE_ENGINEERING_MASTER_PLAN.md
docs/release/gates.md
docs/release/sbom-go-modules.txt
docs/security/risk-register.md
docs/security/threat-model.md
docs/work/dependency-graph.md
docs/work/evidence/FOUND-01.md
docs/work/roles.md
docs/work/status.md
docs/work/traceability.md
go.mod
go.sum
Makefile
packages/contracts/audit-event.schema.json
packages/contracts/contracts_test.go
packages/contracts/openapi.yaml
packages/contracts/testdata/audit/invalid/bad-decision.json
packages/contracts/testdata/audit/invalid/bad-uuid.json
packages/contracts/testdata/audit/invalid/client-correlation.json
packages/contracts/testdata/audit/invalid/free-text-reason.json
packages/contracts/testdata/audit/invalid/missing-tenant.json
packages/contracts/testdata/audit/invalid/non-utc-time.json
packages/contracts/testdata/audit/invalid/plaintext-in-target.json
packages/contracts/testdata/audit/invalid/secret-field.json
packages/contracts/testdata/audit/valid/open-deny.json
README.md
rust-toolchain.toml
scripts/smoke.sh
services/control/cmd/control/main_test.go
services/control/cmd/control/main.go
services/control/internal/apierr/apierr_test.go
services/control/internal/apierr/apierr.go
services/control/internal/config/config_test.go
services/control/internal/config/config.go
```

## Missing components (vs master plan repository proposal)

apps/desktop, apps/admin, apps/portal, services/worker, packages/sdk, infra/helm, infra/terraform, tests/{integration,e2e,security,performance} — not created; they are created by their owning packages with real code, not as empty placeholders.

## Licences

Project licence not chosen (commercial product — product-owner decision, OPEN-007). Third-party licences: docs/oss/registry.md.

## Acceptance: fresh checkout inventory matches actual files

Verified after push by cloning to a temp dir and diffing `git ls-files` (see FOUND-03 evidence, clean-clone section).
