# FOUND-03 evidence — CI and review

- Date: 2026-11-29 · Author: Claude (OPS) · Evidence level: **INTEGRATION_TESTED (real GitHub) · AI-operated**; independent human approval not possible (single human, OPEN-002)

## Repository
`github.com/EyalWorkNow/blackbox` — **public** (product-owner decision, 2026-11-29).

## Controls configured (via GitHub API)
| Control | State |
|---|---|
| Branch protection on `main` | required check `ci-ok` (strict/up-to-date), PR required, `enforce_admins=true`, linear history, no force push, no deletion, conversation resolution required |
| Required approving reviews | **0** — unresolved control: only one human account exists (OPEN-002) |
| Secret scanning + push protection | enabled |
| Dependabot alerts + security updates | enabled; version updates via `.github/dependabot.yml` |
| CODEOWNERS | present; single owner |
| CI jobs | `go (ubuntu-24.04)`, `go (windows-2025)`, `integration` (PostgreSQL 18.7 service container), `secrets` (gitleaks, full history), aggregate `ci-ok` |

## First CI run on main (commit f2e5a63), run 46266656534
```
success
secrets: success
go (windows-2025): success
go (ubuntu-24.04): success
integration: success
ci-ok: success
```

## Acceptance: a deliberately failing check blocks merge
PR #2 added `TestDeliberateFailure` (t.Fatal). Result from the GitHub API:
```
OPEN BLOCKED | go (ubuntu-24.04)=FAILURE, go (windows-2025)=FAILURE, integration=FAILURE, secrets=SUCCESS, ci-ok=FAILURE
```
The first `gh pr merge` attempt returned HTTP 504 from GitHub (inconclusive). Attempts to merge with `--admin` and to push directly to `main` were **not executed**: the local agent safety policy refused them as oversight-bypass actions. Evidence that admins cannot bypass therefore rests on the configured `enforce_admins=true`, not on an executed attempt. PR #2 closed unmerged, branch deleted.

## Clean-clone check (FOUND-01/02 acceptance)
CI runners check out a fresh clone and build/test on Linux and Windows without manual steps (run above).

## Open
- OPEN-002: second human reviewer.
- Executed admin-bypass negative test — needs the product owner to run it, or to accept the configuration as evidence.
- Dependabot PR #1 (setup-go 7.1.0) held until the version is ≥14 days old (ADR-0001 §6).
