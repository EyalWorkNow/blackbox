#!/usr/bin/env bash
# Builds the BLACKBOX Viewer as a real macOS app for the LOCAL demo backend (no dev server):
# release `tauri build` for aarch64-apple-darwin → BLACKBOX Viewer.app + .dmg, with the real
# bbhelper sidecar, AD-HOC signed (codesign identity "-"). NOT Developer-ID signed and NOT
# notarized: Gatekeeper blocks the first launch (see docs/product/desktop-macos-dev-build.md).
#
# The app holds no backend address or secret: on first launch it shows a settings screen
# (control API, key gateway, sign-in endpoints, client id, CA certificate) and stores only
# that public configuration in ~/Library/Application Support/dev.blackbox.viewer/settings.json.
#
# Usage: apps/desktop/scripts/build-macos-dev.sh [OUT_DIR]
#   OUT_DIR (default: ./dist-macos) receives the .app, the .dmg and SHA256SUMS.
#   CARGO_TARGET_DIR / GOCACHE / GOMODCACHE are honoured (keep them on a large disk).
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd -P)"
out="${1:-$here/dist-macos}"
target=aarch64-apple-darwin
[ "$(uname -s)" = Darwin ] || { echo "macOS only" >&2; exit 2; }

echo "[build] staging the real bbhelper sidecar ($target)"
(cd "$here" && bash scripts/stage-helper.sh)

echo "[build] frontend (locked dependencies)"
(cd "$here" && npm ci --silent)

echo "[build] tauri release build: app + dmg, ad-hoc signed"
# APPLE_SIGNING_IDENTITY=- makes the bundler sign the app and its sidecar ad-hoc (with the
# hardened runtime and src-tauri/macos/entitlements.plist). No certificate exists.
(cd "$here" && APPLE_SIGNING_IDENTITY=- npx tauri build --target "$target" --bundles app,dmg)

tdir="${CARGO_TARGET_DIR:-$here/src-tauri/target}"
bundle="$tdir/$target/release/bundle"
app="$bundle/macos/BLACKBOX Viewer.app"
dmg="$(ls "$bundle"/dmg/*.dmg | head -1)"
[ -d "$app" ] && [ -f "$dmg" ] || { echo "bundle missing under $bundle" >&2; exit 1; }

echo "[build] checks"
codesign --verify --deep --strict "$app"
codesign -dv "$app" 2>&1 | grep -E "^(Signature|Identifier|Format|CodeDirectory)" || true
test -x "$app/Contents/MacOS/bbhelper"
/usr/libexec/PlistBuddy -c "Print :CFBundleDocumentTypes:0:CFBundleTypeExtensions:0" "$app/Contents/Info.plist" | grep -qx blackbox
echo "  .blackbox is registered (CFBundleDocumentTypes)"
if spctl --assess --type execute "$app" 2>/dev/null; then echo "  Gatekeeper: accepted"; else echo "  Gatekeeper: REJECTED (expected: ad-hoc, not notarized)"; fi

mkdir -p "$out"
rm -rf "$out/BLACKBOX Viewer.app"
ditto "$app" "$out/BLACKBOX Viewer.app"
cp -f "$dmg" "$out/"
(cd "$out" && shasum -a 256 "$(basename "$dmg")" "BLACKBOX Viewer.app/Contents/MacOS/blackbox-viewer" "BLACKBOX Viewer.app/Contents/MacOS/bbhelper" > SHA256SUMS)
echo "[build] done: $out"
ls -la "$out"
