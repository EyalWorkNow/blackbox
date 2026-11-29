#!/usr/bin/env bash
# Stages the bbhelper sidecar where Tauri's externalBin expects it:
#   src-tauri/binaries/bbhelper-<target-triple>[.exe]
# BBHELPER_SRC=/path/to/bbhelper[.exe]  stage a real helper build instead of
# the always-deny placeholder (apps/desktop/bbhelper-stub).
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
triple="$(rustc -vV | sed -n 's/^host: //p')"
ext=""
case "$triple" in *windows*) ext=".exe" ;; esac
dest="$here/src-tauri/binaries/bbhelper-$triple$ext"
mkdir -p "$here/src-tauri/binaries"
if [ -n "${BBHELPER_SRC:-}" ]; then
  src="$BBHELPER_SRC"
else
  cargo build --release --locked --manifest-path "$here/bbhelper-stub/Cargo.toml"
  tdir="${CARGO_TARGET_DIR:-$here/bbhelper-stub/target}"
  src="$tdir/release/bbhelper$ext"
fi
cp "$src" "$dest"
echo "staged $(basename "$dest") from ${BBHELPER_SRC:+real helper}${BBHELPER_SRC:-placeholder (always deny)}"
