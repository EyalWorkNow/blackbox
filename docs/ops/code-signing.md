# Desktop code signing (macOS + Windows) — prepared, NOT active

Status: **IMPLEMENTED (gated, unused)**. No certificate, Apple Developer account, Azure subscription or
signing secret exists for this repository. Every CI build of the desktop app is **unsigned** and says so.
Nothing in this document was bought or activated.

## Rule: a build is never reported as signed when it is not

- `apps/desktop/scripts/sign-macos.sh` and `apps/desktop/scripts/sign-windows.sh` read their inputs only from
  environment variables populated from GitHub Actions secrets.
- No secrets → the script prints `SIGNING SKIPPED: <reason> -> artifact is UNSIGNED ...`, writes
  `UNSIGNED: <reason>` to the status file, and exits 0 so PR builds stay green.
- `BB_RELEASE=1` (to be set only by a future release workflow) turns every skip, every ad-hoc signature and a
  missing notarization into a **hard failure** (exit 1).
- After signing, the scripts always verify (`codesign --verify --deep --strict`, `spctl --assess`,
  `signtool verify /pa`); a verify failure fails the job regardless of `BB_RELEASE`.
- The status file content is echoed in the job log (`signing status: ...`). A release workflow must refuse to
  publish unless it reads `SIGNED+NOTARIZED:` (macOS) / `SIGNED:` (Windows).

Tested locally and in CI: the skip path (rc 0 without `BB_RELEASE`, rc 1 with `BB_RELEASE=1`) and the macOS
ad-hoc dry run (`APPLE_SIGNING_IDENTITY=-`), which exercises the real `codesign --options runtime
--entitlements` invocation, inside-out order (sidecar, then bundle) and `codesign --verify`. Not tested
(no credentials): Developer ID signing, `notarytool`, `stapler`, Authenticode with a real certificate or Azure
Trusted Signing.

## macOS (Developer ID + notarization)

| Secret | Meaning |
|---|---|
| `APPLE_SIGNING_IDENTITY` | `Developer ID Application: <Org> (<TEAMID>)` |
| `APPLE_CERTIFICATE_P12_B64`, `APPLE_CERTIFICATE_PASSWORD` | the Developer ID Application certificate + key (base64 .p12) |
| `APPLE_API_KEY_ID`, `APPLE_API_ISSUER`, `APPLE_API_KEY_P8_B64` | App Store Connect API key for `xcrun notarytool` (role: Developer) |

Flow (`sign-macos.sh`): throwaway keychain for the job → import cert → sign every executable in
`Contents/MacOS` except the main one (the `bbhelper` sidecar) → sign the bundle, both with hardened runtime,
secure timestamp and `src-tauri/macos/entitlements.plist` (deliberately empty: no JIT, no
`disable-library-validation`, no `get-task-allow`) → verify → `ditto` zip → `notarytool submit --wait` →
`stapler staple` → `spctl --assess`.

Requires a **paid Apple Developer Program membership** (organisation enrolment needs a D-U-N-S number). The
`.dmg` (not built yet) must be signed and notarized separately.

## Windows (Authenticode)

Two supported paths; the script picks the first one whose secrets exist:

1. **Azure Trusted Signing** (preferred: no exportable key, short-lived certs, timestamped):
   `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, `TRUSTED_SIGNING_ENDPOINT`,
   `TRUSTED_SIGNING_ACCOUNT`, `TRUSTED_SIGNING_PROFILE`, plus `TRUSTED_SIGNING_DLIB` pointing at the
   `Azure.CodeSigning.Dlib.dll` from the `Microsoft.Trusted.Signing.Client` package (install step to be added
   with the account). Paid Azure subscription; identity validation of the organisation.
2. **PFX** (OV/EV certificate from a CA): `WINDOWS_CERT_PFX_B64`, `WINDOWS_CERT_PASSWORD`. EV keys now ship on
   HSM tokens and usually cannot be used from a hosted runner; this path is mainly for OV/test certs.

Signed files: `blackbox-viewer.exe`, `bbhelper.exe`, the MSI and the NSIS `-setup.exe`. RFC 3161 timestamp
`http://timestamp.acs.microsoft.com`, SHA-256 file and timestamp digests, then `signtool verify /pa`.
Note: the MSI/NSIS embed the *unsigned* exe copies unless signing runs before bundling; the release workflow
must use Tauri's `bundle.windows.signCommand` (calls the same script per file) so inner binaries are signed
before they are packed. This is an open item, not done.

## What a human must decide/buy

- Apple Developer Program (organisation) and who holds the Developer ID private key.
- Azure Trusted Signing account vs. an OV certificate.
- A separate, protected `release` environment in GitHub with required reviewers holding these secrets
  (never available to pull_request workflows from forks).
