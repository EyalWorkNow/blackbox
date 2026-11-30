#!/usr/bin/env bash
# DESKTOP-03 end-to-end forensic check on Windows (CI: desktop-windows job).
#
# Runs the REAL release viewer for one allowed session against the TEST DOUBLE
# helper (examples/fake_bbhelper.rs, whose plaintext carries a unique marker),
# closes it gracefully, then scans the app/WebView/temp/crash-dump locations
# for the marker (examples/forensic_scan.rs). Fails if the marker is found
# after exit, if the per-run WebView2 folder survives exit, or if the helper
# was never invoked or the WebView never fetched the document (either would
# make a clean scan meaningless).
#
# Prerequisites: `npx tauri build` and `cargo test` (debug examples) already ran.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
tdir="${CARGO_TARGET_DIR:-$here/src-tauri/target}"
exe="$tdir/release/blackbox-viewer.exe"
marker="BBPLAINTEXTMARKER-6c1f0e2a9d"
scan="$tdir/debug/examples/forensic_scan.exe"
test -f "$exe" && test -f "$scan" && test -f "$tdir/debug/examples/fake_bbhelper.exe"

# Swap the bundled always-deny placeholder for the test double (local run only;
# the installers built earlier keep the placeholder).
cp "$tdir/debug/examples/fake_bbhelper.exe" "$tdir/release/bbhelper.exe"

work="$(mktemp -d)"
container="$work/session.blackbox"
printf 'MODE:allow\n' > "$container"
head -c 4096 /dev/urandom >> "$container"
before="$(sha256sum "$container" | cut -d' ' -f1)"
export BBFAKE_RECEIPT="$work/receipt.txt"
# The viewer runs the helper only when configured (complete BB_* environment or vetted
# saved settings); unconfigured, it opens the settings screen and never invokes it. Give
# it a complete development environment (the test double ignores the values).
printf 'not a CA\n' > "$work/ca.pem"
export BB_PLATFORM_URL=https://platform.invalid BB_KAS_URL=https://platform.invalid \
  BB_AUTH_ENDPOINT=https://idp.invalid/auth BB_TOKEN_ENDPOINT=https://idp.invalid/token \
  BB_CLIENT_ID=bb-desktop BB_CA_FILE="$(cygpath -w "$work/ca.pem")"

echo "== launching viewer for one allowed session"
# stderr carries fixed-vocabulary event lines only (lib.rs `event`).
"$exe" "$(cygpath -w "$container")" 2> "$work/viewer.log" &
pid=$!
sleep 25
echo "== processes during session"
tasklist //FI "IMAGENAME eq blackbox-viewer.exe" || true
tasklist //FI "IMAGENAME eq msedgewebview2.exe" || true
echo "== scan DURING session (informational: the per-run WebView2 folder is expected to exist)"
"$scan" --marker "$marker" --list-session || echo "(marker present during session: see list above)"

echo "== graceful close (WM_CLOSE, no /F)"
taskkill //IM blackbox-viewer.exe || true
# Exit includes up to 15 s of wipe retries while WebView2 releases files.
for _ in $(seq 1 40); do
  kill -0 "$pid" 2>/dev/null || break
  sleep 1
done
if kill -0 "$pid" 2>/dev/null; then
  echo "viewer did not exit after WM_CLOSE; forcing (wipe-on-exit will NOT have run)"
  taskkill //F //IM blackbox-viewer.exe || true
  exit 1
fi
sleep 3 # WebView2 child processes release their files

echo "== viewer events (stderr)"
cat "$work/viewer.log"
echo "== helper receipt"
cat "$BBFAKE_RECEIPT"
grep -q "invoked MODE:allow" "$BBFAKE_RECEIPT"
# The real WebView loaded the bundled page, passed the isolation frame and the
# native ACL, and fetched the plaintext over IPC exactly once.
grep -q "bbviewer: open allow" "$work/viewer.log"
grep -q "bbviewer: get_state" "$work/viewer.log"
test "$(grep -c "bbviewer: take_document served" "$work/viewer.log")" = 1
grep -q "bbviewer: session wipe ok" "$work/viewer.log"
after="$(sha256sum "$container" | cut -d' ' -f1)"
echo "container sha256 before=$before after=$after"
test "$before" = "$after"

echo "== scan AFTER exit (must be CLEAN)"
"$scan" --marker "$marker" --after-exit
rm -rf "$work"
