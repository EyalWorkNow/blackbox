#!/usr/bin/env bash
# Signs + notarizes the macOS .app (docs/ops/code-signing.md). Secrets reach it ONLY in the
# tag-triggered release workflow (release-desktop.yml, protected environment); PR CI has none.
# With none set it SKIPS loudly, writes signing-status=UNSIGNED and exits 0. With BB_RELEASE=1 an unsigned or unnotarized result is a hard failure:
# a release is never passed as signed when it is not.
#
#   APPLE_CERTIFICATE_P12_B64, APPLE_CERTIFICATE_PASSWORD  Developer ID Application cert
#   APPLE_SIGNING_IDENTITY  e.g. "Developer ID Application: <Org> (<TEAMID>)"; "-" = ad-hoc
#                           (local dry run of the codesign invocation only, never distributable)
#   APPLE_API_KEY_ID, APPLE_API_ISSUER, APPLE_API_KEY_P8_B64  App Store Connect API key (notarytool)
#   APPLE_TEAM_ID           expected TeamIdentifier of every signed binary (pin; required for a release)
#
# usage: sign-macos.sh <path/to/BLACKBOX Viewer.app> [status-file]
set -euo pipefail
app="${1:?usage: sign-macos.sh <app> [status-file]}"
status="${2:-signing-status.txt}"
here="$(cd "$(dirname "$0")/.." && pwd)"
ent="$here/src-tauri/macos/entitlements.plist"
fail_or_skip() {
  echo "SIGNING SKIPPED: $1 -> artifact is UNSIGNED (not notarized, Gatekeeper will block it)"
  echo "UNSIGNED: $1" >"$status"
  if [ "${BB_RELEASE:-0}" = 1 ]; then echo "release build refused: unsigned" >&2; exit 1; fi
  exit 0
}
id="${APPLE_SIGNING_IDENTITY:-}"
[ -n "$id" ] || fail_or_skip "APPLE_SIGNING_IDENTITY not set"
kc=""
if [ "$id" != "-" ]; then
  [ -n "${APPLE_CERTIFICATE_P12_B64:-}" ] && [ -n "${APPLE_CERTIFICATE_PASSWORD:-}" ] || fail_or_skip "certificate secrets not set"
  # Throwaway keychain for this job only.
  kc="$RUNNER_TEMP/bb-sign.keychain-db"; kp="$(openssl rand -hex 16)"
  security create-keychain -p "$kp" "$kc"; security set-keychain-settings -lut 900 "$kc"; security unlock-keychain -p "$kp" "$kc"
  printf '%s' "$APPLE_CERTIFICATE_P12_B64" | base64 -d >"$RUNNER_TEMP/cert.p12"
  security import "$RUNNER_TEMP/cert.p12" -k "$kc" -P "$APPLE_CERTIFICATE_PASSWORD" -T /usr/bin/codesign >/dev/null
  rm -f "$RUNNER_TEMP/cert.p12"
  security set-key-partition-list -S apple-tool:,apple: -s -k "$kp" "$kc" >/dev/null
  security list-keychains -d user -s "$kc" $(security list-keychains -d user | tr -d '"')
  trap 'security delete-keychain "$kc" 2>/dev/null || true' EXIT
fi
ts=(--timestamp); [ "$id" = "-" ] && ts=(--timestamp=none)
# Inside-out: the sidecar first, then the bundle. Hardened runtime on both.
for bin in "$app"/Contents/MacOS/*; do
  [ "$(basename "$bin")" = "$(defaults read "$app/Contents/Info" CFBundleExecutable)" ] && continue
  codesign --force --options runtime "${ts[@]}" --entitlements "$ent" --sign "$id" "$bin"
done
codesign --force --options runtime "${ts[@]}" --entitlements "$ent" --sign "$id" "$app"
codesign --verify --deep --strict --verbose=2 "$app"
if [ "$id" = "-" ]; then
  echo "ADHOC: codesign invocation verified; not distributable, not notarized" >"$status"
  [ "${BB_RELEASE:-0}" = 1 ] && { echo "release build refused: ad-hoc signature" >&2; exit 1; }
  cat "$status"; exit 0
fi
# Signer pin: the bundle and the sidecar must carry the expected Team ID.
team="${APPLE_TEAM_ID:-}"
if [ -z "$team" ]; then
  [ "${BB_RELEASE:-0}" = 1 ] && { echo "release build refused: APPLE_TEAM_ID (signer pin) not set" >&2; exit 1; }
else
  for b in "$app" "$app"/Contents/MacOS/*; do
    got="$(codesign -dv "$b" 2>&1 | sed -n 's/^TeamIdentifier=//p')"
    [ "$got" = "$team" ] || { echo "WRONG SIGNER: $(basename "$b") TeamIdentifier=$got, want $team" >&2; exit 1; }
  done
fi
[ -n "${APPLE_API_KEY_ID:-}" ] && [ -n "${APPLE_API_ISSUER:-}" ] && [ -n "${APPLE_API_KEY_P8_B64:-}" ] || fail_or_skip "notarization API key not set (signed but NOT notarized)"
key="$RUNNER_TEMP/AuthKey.p8"; printf '%s' "$APPLE_API_KEY_P8_B64" | base64 -d >"$key"
zip="$RUNNER_TEMP/notarize.zip"; ditto -c -k --keepParent "$app" "$zip"
xcrun notarytool submit "$zip" --key "$key" --key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER" --wait
rm -f "$key"
xcrun stapler staple "$app"
spctl --assess --type execute --verbose=4 "$app"
echo "SIGNED+NOTARIZED: $id" >"$status"; cat "$status"
