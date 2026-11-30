# Desktop code signing (macOS + Windows) — prepared, NOT active

Status: **IMPLEMENTED (gated, unused)**. No certificate, Apple Developer account, Azure subscription or
signing secret exists for this repository. Every build of the desktop app so far is **unsigned** and says so.
Nothing in this document was bought or activated.

## Where secrets may appear

- **Pull-request CI (`.github/workflows/ci.yml`) never receives signing secrets.** PR jobs run PR code
  (`npm ci` install scripts, `build.rs`, tests); handing them secrets would let any PR exfiltrate them. PR CI
  runs the signing scripts with no secrets only, to test the skip path, the macOS ad-hoc dry run and the
  Windows payload verifier.
- **Only `.github/workflows/release-desktop.yml`** references secrets (tag `desktop-v*`). It is split so
  that **no job holding secrets runs project build code, and no job running build code holds secrets**:

  | Job | Environment / secrets | Runs |
  |---|---|---|
  | `build-macos`, `build-windows` | none | tag checkout, `npm ci`, cargo, `tauri build` (unsigned); uploads `.app` / exes |
  | `sign-macos`, `sign-windows-exes` | `desktop-release` | signing scripts from a **default-branch** sparse checkout (`trusted/`), downloaded artifacts only; codesign/notarytool or signtool; verify with pinned signer |
  | `package-windows` | none | `tauri bundle --bundles msi` around the **signed** exes (no rebuild) |
  | `sign-windows-installer` | `desktop-release` | default-branch scripts; sign MSI; verify MSI + payloads (7-Zip extraction, SHA-256 match to the signed exes, pinned signer) |

  Signing jobs never run `npm`, `cargo`, the tag's scripts or anything from build output; files from
  artifacts are only read (codesign/signtool/7-Zip), never executed. Each job is a fresh runner, so build
  jobs cannot persist anything (`$GITHUB_ENV`, `$GITHUB_PATH`, edited scripts) into a signing job.
  PR CI enforces these invariants with `apps/desktop/scripts/check-release-workflow.rb` (desktop-linux).
  Residual risk: signing runs on GitHub-hosted runners with GitHub's actions (`checkout`,
  `download-artifact`), pinned by commit SHA.

### Release environment — a human must configure this (not done; not changeable by an agent)

1. Settings → Environments → `desktop-release`: **required reviewers** (at least one person who did not
   push the tag), *prevent self-review*, and *deployment branches and tags* = selected tags `desktop-v*`.
2. A tag ruleset protecting `desktop-v*` (only release managers may create; no updates or deletion).
3. Only then add the environment secrets listed below.

The workflow cannot enforce any of this. Until it is configured, a tag push would run the release jobs
without approval (and fail, because the secrets do not exist).

## Rule: a build is never reported as signed when it is not

- No secrets → `SIGNING SKIPPED: <reason> -> UNSIGNED`, `UNSIGNED: <reason>` in the status file, exit 0
  (PR CI). With `BB_RELEASE=1` (always set in the release workflow) every skip, ad-hoc signature and missing
  notarization is a hard failure (exit 1).
- Verification after signing is unconditional: `codesign --verify --deep --strict` + `spctl --assess`
  (macOS); `signtool verify /pa` on each installer **and on the executables inside each installer**
  (Windows, `scripts/verify-windows-payload.sh`). Any failure exits 1. `SIGNED`/`SIGNED+NOTARIZED` is
  written only after all checks pass, and the release workflow refuses to upload anything else.

What has been tested (no credentials), in PR CI: the skip paths (rc 0 without `BB_RELEASE`, rc 1 with
it); the macOS ad-hoc dry run (`APPLE_SIGNING_IDENTITY=-`); on Windows, the payload verifier against the
unsigned MSI and NSIS (must report `UNSIGNED installer:` and `UNSIGNED payload: blackbox-viewer.exe|bbhelper.exe`
found by hash, exit 1; with `BB_RELEASE=1` must report `SIGNER PIN NOT SET` and `NSIS NOT RELEASABLE`); the
split-pipeline repack (target dir emptied except two modified stand-in exes, `tauri bundle --bundles msi`, the
verifier must find exactly those stand-ins inside the new MSI); the workflow invariants checker.
Not tested: Developer ID signing, `notarytool`, `stapler`, any real Authenticode signature, the pinned-signer
match on a real certificate, and the release workflow itself (it has never run).

## macOS (Developer ID + notarization)

| Environment secret | Meaning |
|---|---|
| `APPLE_SIGNING_IDENTITY` | `Developer ID Application: <Org> (<TEAMID>)` |
| `APPLE_CERTIFICATE_P12_B64`, `APPLE_CERTIFICATE_PASSWORD` | Developer ID Application certificate + key (base64 .p12) |
| `APPLE_API_KEY_ID`, `APPLE_API_ISSUER`, `APPLE_API_KEY_P8_B64` | App Store Connect API key for `xcrun notarytool` |

`scripts/sign-macos.sh`: throwaway keychain → import cert → sign the `bbhelper` sidecar, then the bundle,
both with hardened runtime, secure timestamp and `src-tauri/macos/entitlements.plist` (deliberately empty) →
verify → zip → `notarytool submit --wait` → `stapler staple` → `spctl --assess`. Needs a **paid Apple
Developer Program** membership. A `.dmg` is not built yet.

## Windows (Authenticode)

Inner executables are signed **before** packaging, in a separate job: `sign-windows-exes` signs the
unsigned `blackbox-viewer.exe` and `bbhelper.exe` from `build-windows`; `package-windows` (no secrets) runs
`tauri bundle --bundles msi` with those signed files in place; `sign-windows-installer` runs
`sign-windows.sh release <status> <signed-exes-dir> <msi>`, which signs the MSI and then calls
`verify-windows-payload.sh installer`: the MSI must be validly signed by the pinned signer, it is extracted
with 7-Zip (including its embedded CAB; nothing in it is executed, no `msiexec`), every signed exe must be
found inside **byte-for-byte** (SHA-256), and each found copy must be validly signed by the pinned signer.
Only then is `SIGNED` written.

All Windows `tauri build`/`tauri bundle` calls use `--no-binary-patching`: otherwise Tauri rewrites the main
exe per bundle type (bundle-type marker for the updater, which this app does not use), which would break a
signature applied before packaging and make payloads differ from the signed exe.

**Signer pin:** `BB_WINDOWS_SIGNER_SHA1` (expected certificate thumbprint) and `APPLE_TEAM_ID` (expected
TeamIdentifier). Validity alone (`/pa`, any trusted publisher) is not accepted for a release: with
`BB_RELEASE=1` a missing pin fails closed.

**NSIS is not released.** Its uninstaller is produced by makensis inside the installer and would need
signing during packaging (secrets in a build job). `verify-windows-payload.sh` refuses NSIS under
`BB_RELEASE=1`; PR CI still builds and checks NSIS unsigned.

Back ends (first available wins):

1. **Azure Trusted Signing** (preferred): `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`,
   `TRUSTED_SIGNING_ENDPOINT`, `TRUSTED_SIGNING_ACCOUNT`, `TRUSTED_SIGNING_PROFILE`, plus
   `TRUSTED_SIGNING_DLIB` (path to `Azure.CodeSigning.Dlib.dll`). **No workflow step installs that client
   yet**; it must be added (pinned) together with the account. Without it this back end is unavailable and a
   release fails. Paid Azure subscription and organisation identity validation.
2. **PFX fallback** (OV certificate): `WINDOWS_CERT_PFX_B64`, `WINDOWS_CERT_PASSWORD`. The PFX is imported
   into the job's `CurrentUser\My` store with PowerShell `Import-PfxCertificate` (password read from the
   environment as a SecureString, never on a command line) and `signtool` signs by thumbprint. EV
   certificates now live on hardware tokens/HSMs and generally cannot be used this way.

RFC 3161 timestamps from `http://timestamp.acs.microsoft.com`, SHA-256 file and timestamp digests.

## What a human must decide/buy

- Configure the `desktop-release` environment and tag protection (above).
- Apple Developer Program (organisation) and custody of the Developer ID key.
- Azure Trusted Signing (and the pinned client install step) vs. an OV certificate.

## Updates (DESKTOP-PRODUCT) — NOT_IMPLEMENTED, deliberately

There is **no update mechanism** in the viewer: `tauri-plugin-updater` is not linked, `tauri.conf.json` has
no `plugins.updater` and no `bundle.createUpdaterArtifacts`, and `tests/capabilities.rs::no_unsigned_update_path`
fails if any of that appears. Users update by installing a new signed MSI / app bundle. Reason: an updater is
only safe with a signing key that does not exist yet; shipping one "disabled" would still put an update code
path and endpoint configuration into the binary.

When release signing exists, the plan is:

1. Generate a minisign key pair for Tauri's updater (`tauri signer generate`) offline; the private key goes
   into the `desktop-release` environment only (same isolation rules as above: never in PR CI, never in a
   job that runs build code).
2. Add `tauri-plugin-updater` (pinned, ≥ 14 days old), `plugins.updater.pubkey` = the public key (embedded at
   build time, verified before install; Tauri refuses an update whose `.sig` does not verify), endpoints over
   HTTPS only, and no `dangerousInsecureTransportProtocol`.
3. Update artifacts are signed in a `sign-*` job (updater signature) **in addition to** Authenticode /
   Developer ID; the installer inside the update must still pass the payload verifier.
4. Change `no_unsigned_update_path` into a test that requires a non-empty `pubkey`, HTTPS endpoints and no
   insecure-transport flag, and add a mutation (empty pubkey) to the evidence.

Never: unsigned updates, a pubkey fetched at runtime, or an update channel configurable by the user's
environment.
