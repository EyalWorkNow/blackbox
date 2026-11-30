# GitHub repository settings — owner instructions

Repository: `EyalWorkNow/blackbox` (public). **Nobody but a repository admin performs these steps; no agent changed any
setting.** Each step has a UI click-path and an equivalent `gh api` call (run as an admin, `gh auth status` first).
Values in `<angle brackets>` are decisions for the owner. Verify each step with the "check" command.

Prerequisite facts (from the repository today):
- Workflows: `ci.yml` jobs `go` (ubuntu-24.04, windows-2025), `integration`, `secrets`, `desktop-windows`, `desktop-linux`,
  `desktop-macos`, `supply-chain`, and the aggregator `ci-ok` (needs `go`, `integration`, `secrets`).
  `release-desktop.yml` (tags `desktop-v*`): build/sign/package jobs + `attest`; signing jobs use environment `desktop-release`.
- `.github/CODEOWNERS` names one human owner for everything, with security paths listed separately.

## 1. Branch protection for `main`

UI: Settings → Branches → Branch protection rules → Add rule (or Settings → Rules → Rulesets → New branch ruleset)
→ Branch name pattern `main`, then tick:
- Require a pull request before merging → Required approvals: `<1 or 2>`; Dismiss stale pull request approvals when new
  commits are pushed; Require review from Code Owners; Require approval of the most recent reviewable push.
- Require status checks to pass before merging → Require branches to be up to date → add **`ci-ok`** (only this
  context; it aggregates `go`, `integration`, `secrets`, whose matrix names vary).
- Require conversation resolution before merging.
- Require linear history.
- Do not allow bypassing the above settings (= enforce for administrators).
- Do not allow force pushes; do not allow deletions.

```bash
gh api -X PUT repos/EyalWorkNow/blackbox/branches/main/protection --input - <<'JSON'
{
  "required_status_checks": { "strict": true, "contexts": ["ci-ok"] },
  "enforce_admins": true,
  "required_pull_request_reviews": {
    "required_approving_review_count": 1,
    "dismiss_stale_reviews": true,
    "require_code_owner_reviews": true,
    "require_last_push_approval": true
  },
  "restrictions": null,
  "required_linear_history": true,
  "required_conversation_resolution": true,
  "allow_force_pushes": false,
  "allow_deletions": false
}
JSON
# check
gh api repos/EyalWorkNow/blackbox/branches/main/protection --jq '{checks:.required_status_checks.contexts, admins:.enforce_admins.enabled, reviews:.required_pull_request_reviews.required_approving_review_count, stale:.required_pull_request_reviews.dismiss_stale_reviews, linear:.required_linear_history.enabled, convo:.required_conversation_resolution.enabled}'
```
Note on a single human: GitHub never counts the PR author's own approval. With one human owner and
`required_approving_review_count ≥ 1`, PRs opened from the owner's own account cannot be merged without a second
reviewer account. Decide: add a second human reviewer (recommended for security paths), or keep the count at 1 and
open agent PRs from a separate bot/machine account so the owner's review is independent. Do not solve it by disabling
"enforce admins".

## 2. Required checks list (and when `supply-chain` joins it)
Required today: **`ci-ok`** only. Not required, on purpose: `desktop-*` (long, platform runners), `supply-chain`.

Criterion for making `supply-chain` required (owner decision; recommended):
- green on `main` for **10 consecutive runs**, including at least **7 scheduled nightly runs** (advisories change
  without code changes), and
- no active entry in `infra/ops/audit-exceptions.txt` that expires within the next 14 days.
Then either add `supply-chain` to `ci-ok`'s `needs` (one-line PR, reviewed) or add the context to the protection:
```bash
gh api -X POST repos/EyalWorkNow/blackbox/branches/main/protection/required_status_checks/contexts -f 'contexts[]=supply-chain'
```

## 3. Independent review requirements (CODEOWNERS)
Keep `Require review from Code Owners` on (step 1). When a second human (SEC) joins, edit `.github/CODEOWNERS` in a PR
so security paths need that person (`<sec-reviewer>` is a placeholder for a real GitHub login):
```
/services/control/          @EyalWorkNow <sec-reviewer>
/services/secretsbroker/    @EyalWorkNow <sec-reviewer>
/services/bbhelper/         @EyalWorkNow <sec-reviewer>
/services/internal/         @EyalWorkNow <sec-reviewer>
/crates/                    @EyalWorkNow <sec-reviewer>
/packages/contracts/        @EyalWorkNow <sec-reviewer>
/docs/security/             @EyalWorkNow <sec-reviewer>
/.github/                   @EyalWorkNow <sec-reviewer>
/infra/ops/audit-exceptions.txt  <sec-reviewer>
```
(Multiple owners on one line = any one of them; for "both" use a ruleset with 2 approvals.)

## 4. Tag ruleset for `desktop-v*`
UI: Settings → Rules → Rulesets → New ruleset → New tag ruleset → Name `desktop-release-tags`, Enforcement Active,
Target tags → Include by pattern `desktop-v*`, Bypass list: `<release managers>` only; Rules: Restrict creations,
Restrict updates, Restrict deletions, Block force pushes (and Require signed commits/tags if adopted).
```bash
gh api -X POST repos/EyalWorkNow/blackbox/rulesets --input - <<'JSON'
{
  "name": "desktop-release-tags",
  "target": "tag",
  "enforcement": "active",
  "conditions": { "ref_name": { "include": ["refs/tags/desktop-v*"], "exclude": [] } },
  "rules": [ {"type": "creation"}, {"type": "update"}, {"type": "deletion"}, {"type": "non_fast_forward"} ],
  "bypass_actors": [ { "actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always" } ]
}
JSON
# actor_id 5 = the built-in "admin" repository role. Bypass note: every repository admin can then create,
# move or delete desktop-v* tags without any review. Prefer a dedicated release-manager team as the only bypass
# actor (actor_type "Team", its id from `gh api orgs/<org>/teams/<slug> --jq .id`), keep admins out of it, and rely
# on the desktop-release environment reviewers (§5) as the second gate: a tag alone never reaches the signing secrets.
gh api repos/EyalWorkNow/blackbox/rulesets --jq '.[] | {id, name, target, enforcement}'
```

## 5. Release environment `desktop-release`
UI: Settings → Environments → New environment `desktop-release` →
- Required reviewers: `<release approver(s)>` (not the person who pushes the tag); tick **Prevent self-review**.
- Deployment branches and tags → **Selected branches and tags** → Add rule → Ref type **Tag**, pattern `desktop-v*`.
- Environment secrets (never repository secrets): see §6.
```bash
uid=$(gh api users/<release-approver-login> --jq .id)
gh api -X PUT repos/EyalWorkNow/blackbox/environments/desktop-release --input - <<JSON
{ "prevent_self_review": true,
  "reviewers": [ { "type": "User", "id": $uid } ],
  "deployment_branch_policy": { "protected_branches": false, "custom_branch_policies": true } }
JSON
gh api -X POST repos/EyalWorkNow/blackbox/environments/desktop-release/deployment-branch-policies -f name='desktop-v*' -f type=tag
gh api repos/EyalWorkNow/blackbox/environments/desktop-release --jq '{prevent_self_review: (.protection_rules[]|select(.type=="required_reviewers")|.prevent_self_review), policy: .deployment_branch_policy}'
```

## 6. Artifact signing secrets (environment `desktop-release` only)
Names as referenced by `.github/workflows/release-desktop.yml` (details: `docs/ops/code-signing.md`):
| Secret | Used for |
|---|---|
| `APPLE_SIGNING_IDENTITY`, `APPLE_TEAM_ID` (signer pin) | codesign identity, Team ID check |
| `APPLE_CERTIFICATE_P12_B64`, `APPLE_CERTIFICATE_PASSWORD` | Developer ID certificate |
| `APPLE_API_KEY_ID`, `APPLE_API_ISSUER`, `APPLE_API_KEY_P8_B64` | notarization (App Store Connect API key) |
| `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, `TRUSTED_SIGNING_ENDPOINT`, `TRUSTED_SIGNING_ACCOUNT`, `TRUSTED_SIGNING_PROFILE` | Windows Trusted Signing (or) |
| `WINDOWS_CERT_PFX_B64`, `WINDOWS_CERT_PASSWORD` | Windows PFX signing (alternative) |
| `BB_WINDOWS_SIGNER_SHA1` | signer pin verified on every signed file |
```bash
gh secret set APPLE_TEAM_ID --env desktop-release   # prompts for the value; never pass secrets as arguments
gh secret list --env desktop-release
```
Provenance needs no secret (`attest` job uses the workflow's OIDC token; public repository).

## 7. Secret scanning and push protection; Actions defaults
UI: Settings → Code security → Secret Protection: enable **Secret scanning** and **Push protection**; Dependabot alerts
and security updates on. Settings → Actions → General → Workflow permissions: **Read repository contents** (default
token read-only); untick "Allow GitHub Actions to create and approve pull requests".
```bash
gh api -X PATCH repos/EyalWorkNow/blackbox --input - <<'JSON'
{ "security_and_analysis": { "secret_scanning": {"status": "enabled"}, "secret_scanning_push_protection": {"status": "enabled"} } }
JSON
gh api -X PUT repos/EyalWorkNow/blackbox/vulnerability-alerts
gh api -X PUT repos/EyalWorkNow/blackbox/automated-security-fixes
gh api -X PUT repos/EyalWorkNow/blackbox/actions/permissions/workflow -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false
gh api repos/EyalWorkNow/blackbox --jq .security_and_analysis
```
Dependabot version updates stay subject to the 14-day maturation rule (ADR-0001 §6).

## Verification checklist
`ci-ok` required · admins enforced · ≥ 1 code-owner review, stale dismissed, last-push approval · linear history ·
conversation resolution · no force push/deletion on `main` · tag ruleset active for `desktop-v*` · `desktop-release`
has reviewers, prevent-self-review, tag policy `desktop-v*`, only environment secrets · secret scanning + push
protection on · default workflow token read-only.
