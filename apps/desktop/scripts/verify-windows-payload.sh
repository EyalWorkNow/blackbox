#!/usr/bin/env bash
# Extracts each Windows installer and checks the executables it would install
# (blackbox-viewer.exe and bbhelper.exe) with `signtool verify /pa`.
# MSI: administrative install (msiexec /a, no elevation, nothing registered).
# NSIS: 7-Zip extraction. Exit 0 only if every installer contains both payloads and all
# of them verify; otherwise prints one line per problem and exits 1.
# usage: verify-windows-payload.sh <installer.msi|setup.exe>...
set -uo pipefail
signtool="${SIGNTOOL:-$(ls -1 "/c/Program Files (x86)/Windows Kits/10/bin/"*/x64/signtool.exe 2>/dev/null | sort -V | tail -1 || true)}"
sevenzip="${SEVENZIP:-/c/Program Files/7-Zip/7z.exe}"
want=(blackbox-viewer.exe bbhelper.exe)
bad=0
for inst in "$@"; do
  out="$(mktemp -d)"
  case "$inst" in
    *.msi) msiexec //a "$(cygpath -w "$inst")" //qn TARGETDIR="$(cygpath -w "$out")" >/dev/null 2>&1; sleep 2 ;;
    *.exe) "$sevenzip" x -y -o"$(cygpath -w "$out")" "$(cygpath -w "$inst")" >/dev/null ;;
    *) echo "unknown installer type: $inst"; bad=1; continue ;;
  esac
  for w in "${want[@]}"; do
    mapfile -t hits < <(find "$out" -type f -iname "$w")
    if [ "${#hits[@]}" = 0 ]; then
      echo "PAYLOAD NOT FOUND: $w in $(basename "$inst")"; bad=1; continue
    fi
    for h in "${hits[@]}"; do
      if "$signtool" verify /pa "$(cygpath -w "$h")" >/dev/null 2>&1; then
        echo "signed payload: $w in $(basename "$inst")"
      else
        echo "UNSIGNED payload: $w in $(basename "$inst")"; bad=1
      fi
    done
  done
  rm -rf "$out"
done
exit "$bad"
