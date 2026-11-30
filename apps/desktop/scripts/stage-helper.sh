#!/usr/bin/env bash
# Stages the bbhelper sidecar where Tauri's externalBin expects it:
#   src-tauri/binaries/bbhelper-<target-triple>[.exe]
# Default: builds the REAL helper (services/bbhelper, Go, OpenTDF SDK) for the host.
# BBHELPER_SRC=/path/to/bbhelper[.exe]  stage an existing build instead.
# On macOS the helper is built with cgo disabled; it does not use the keystore itself
# (the viewer owns the session cache, see src-tauri/src/session.rs).
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
root="$(cd "$here/../.." && pwd)"
triple="$(rustc -vV | sed -n 's/^host: //p')"
ext=""
case "$triple" in *windows*) ext=".exe" ;; esac
dest="$here/src-tauri/binaries/bbhelper-$triple$ext"
mkdir -p "$here/src-tauri/binaries"
if [ -n "${BBHELPER_SRC:-}" ]; then
  cp "$BBHELPER_SRC" "$dest"
  echo "staged $(basename "$dest") from BBHELPER_SRC"
else
  (cd "$root/services/bbhelper" && CGO_ENABLED=0 go build -trimpath -ldflags=-buildid= -o "$dest" .)
  echo "staged $(basename "$dest") (real bbhelper, $(go version | cut -d' ' -f3))"
fi
