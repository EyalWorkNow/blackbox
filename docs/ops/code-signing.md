# Desktop code signing (macOS + Windows) — prepared, NOT active

Status: **IMPLEMENTED (gated, unused)**. No certificate, Apple Developer account, Azure subscription or
signing secret exists for this repository. Every build of the desktop app so far is **unsigned** and says so.
Nothing in this document was bought or activated.

## Where secrets may appear

- **Pull-request CI (`.github/workflows/ci.yml`) never receives signing secrets.** PR jobs run PR code
  (`npm ci` install scripts, `build.rs`, tests); handing them secrets would let any PR exfiltrate them. PR CI
  runs the signing scripts with no secrets only, to test the skip path, the macOS ad-hoc dry run and the
  Windows payload verifier.
- **Only `.github/workflows/release-desktop.yml`** references secrets. It runs on a pushed tag `desktop-v*`
  and every job uses the GitHub environment **`desktop-release`**. Secrets must be stored as *environment*
  secrets of `desktop-release`, never as repository secrets. Secrets are put into the `env` of the signing
  steps only; checkout, `npm ci` and staging the helper run without them. On Windows, `tauri build`
  needs them because Tauri calls `signCommand` while bundling, so the tagged commit's build code runs with
  secrets in its environment. The tag must therefore point at reviewed code.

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

What has been tested (no credentials): the skip paths (rc 0 without `BB_RELEASE`, rc 1 with it); the macOS
ad-hoc dry run (`APPLE_SIGNING_IDENTITY=-`, real `codesign --options runtime --entitlements`, inside-out
order, `codesign --verify`) in PR CI; on the Windows runner, the payload verifier is run against the unsigned
MSI and NSIS installers and must report `UNSIGNED payload: blackbox-viewer.exe` and `... bbhelper.exe` for
each and exit 1. A verifier that passed unsigned payloads would fail that CI step.
Not tested: Developer ID signing, `notarytool`, `stapler`, any real Authenticode signature, the
`signCommand` path and the release workflow itself (it has never run).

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

Inner executables are signed **before** packaging: the release workflow writes a Tauri overlay config with
`bundle.windows.signCommand = bash scripts/sign-windows.sh file %1`, so Tauri signs `blackbox-viewer.exe`,
the `bbhelper.exe` sidecar and the NSIS uninstaller as it bundles. Then
`scripts/sign-windows.sh release <status> <installers>` signs the MSI and `-setup.exe`, verifies them and
runs the payload verifier on both installers (MSI via `msiexec /a` administrative extraction, NSIS via
7-Zip); only if all inner `blackbox-viewer.exe`/`bbhelper.exe` verify is `SIGNED` written.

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
