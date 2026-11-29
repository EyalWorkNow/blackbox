#!/usr/bin/env bash
# Authenticode-signs the Windows artifacts (docs/ops/code-signing.md). Two gated paths:
#   A) Azure Trusted Signing: AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET,
#      TRUSTED_SIGNING_ENDPOINT, TRUSTED_SIGNING_ACCOUNT, TRUSTED_SIGNING_PROFILE
#      (signtool + Microsoft.Trusted.Signing.Client dlib, installed by the workflow step)
#   B) PFX certificate: WINDOWS_CERT_PFX_B64, WINDOWS_CERT_PASSWORD (signtool /f)
# With neither set it SKIPS loudly, writes signing-status=UNSIGNED, exits 0; with
# BB_RELEASE=1 an unsigned result is a hard failure. Every signed file is then verified
# with `signtool verify /pa`; a verify failure always fails the job.
# usage: sign-windows.sh <status-file> <file>...
set -euo pipefail
status="${1:?usage: sign-windows.sh <status-file> <file>...}"; shift
[ "$#" -gt 0 ] || { echo "no files to sign" >&2; exit 2; }
skip() {
  echo "SIGNING SKIPPED: $1 -> artifacts are UNSIGNED (SmartScreen will warn)"
  echo "UNSIGNED: $1" >"$status"
  if [ "${BB_RELEASE:-0}" = 1 ]; then echo "release build refused: unsigned" >&2; exit 1; fi
  exit 0
}
signtool="${SIGNTOOL:-$(ls -1 "/c/Program Files (x86)/Windows Kits/10/bin/"*/x64/signtool.exe 2>/dev/null | sort -V | tail -1)}"
ts=(/tr http://timestamp.acs.microsoft.com /td sha256 /fd sha256)
if [ -n "${AZURE_CLIENT_SECRET:-}" ] && [ -n "${TRUSTED_SIGNING_ACCOUNT:-}" ]; then
  [ -n "${TRUSTED_SIGNING_DLIB:-}" ] || skip "Trusted Signing client dlib not installed"
  meta="$RUNNER_TEMP/ts-metadata.json"
  printf '{"Endpoint":"%s","CodeSigningAccountName":"%s","CertificateProfileName":"%s"}' \
    "$TRUSTED_SIGNING_ENDPOINT" "$TRUSTED_SIGNING_ACCOUNT" "$TRUSTED_SIGNING_PROFILE" >"$meta"
  "$signtool" sign /v "${ts[@]}" /dlib "$TRUSTED_SIGNING_DLIB" /dmdf "$(cygpath -w "$meta")" "$@"
  how="Azure Trusted Signing ($TRUSTED_SIGNING_ACCOUNT/$TRUSTED_SIGNING_PROFILE)"
elif [ -n "${WINDOWS_CERT_PFX_B64:-}" ] && [ -n "${WINDOWS_CERT_PASSWORD:-}" ]; then
  pfx="$RUNNER_TEMP/cert.pfx"; printf '%s' "$WINDOWS_CERT_PFX_B64" | base64 -d >"$pfx"
  trap 'rm -f "$pfx"' EXIT
  "$signtool" sign /v "${ts[@]}" /f "$(cygpath -w "$pfx")" /p "$WINDOWS_CERT_PASSWORD" "$@"
  how="PFX certificate"
else
  skip "no signing secrets (Trusted Signing or PFX) configured"
fi
for f in "$@"; do "$signtool" verify /pa /v "$f"; done
echo "SIGNED: $how" >"$status"; cat "$status"
