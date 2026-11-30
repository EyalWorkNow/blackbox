#!/usr/bin/env bash
# Authenticode signing for the Windows build (docs/ops/code-signing.md). Secrets reach this
# script ONLY in the signing jobs of the tag-triggered release workflow
# (.github/workflows/release-desktop.yml, protected environment). Those jobs run this script
# from the DEFAULT BRANCH checkout and never run project build code (no npm, no cargo).
# Pull-request CI never has secrets and exercises the skip path only.
#
#   sign-windows.sh file <exe>...
#       Sign standalone executables (the unsigned app + bbhelper built by the no-secrets
#       build job), then verify them against the pinned signer. No secrets: SKIPPED, exit 0
#       (exit 1 with BB_RELEASE=1).
#   sign-windows.sh release <status-file> <payload-dir> <installer>...
#       Sign the installers, then verify (scripts/verify-windows-payload.sh installer):
#       installer signature + pinned signer, and every *.exe of <payload-dir> present inside
#       byte-for-byte and signed by the pinned signer. SIGNED is written only if all passed;
#       any verify failure exits 1.
#
# Signing back ends (first whose inputs exist wins):
#   A) Azure Trusted Signing: AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET,
#      TRUSTED_SIGNING_ENDPOINT, TRUSTED_SIGNING_ACCOUNT, TRUSTED_SIGNING_PROFILE and
#      TRUSTED_SIGNING_DLIB = path to Azure.CodeSigning.Dlib.dll. NOTE: no workflow step
#      installs that client yet (to be added with the account); without it this back end
#      is unavailable.
#   B) PFX (OV certificate; fallback): WINDOWS_CERT_PFX_B64, WINDOWS_CERT_PASSWORD. The PFX
#      is imported into the job's CurrentUser\My store via PowerShell (password passed as a
#      SecureString from the environment, never on a command line) and used by thumbprint.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
mode="${1:?usage: sign-windows.sh file <path> | release <status-file> <installer>...}"; shift
signtool="${SIGNTOOL:-$(ls -1 "/c/Program Files (x86)/Windows Kits/10/bin/"*/x64/signtool.exe 2>/dev/null | sort -V | tail -1 || true)}"
ts=(/tr http://timestamp.acs.microsoft.com /td sha256 /fd sha256)

backend() {
  if [ -n "${AZURE_CLIENT_SECRET:-}" ] && [ -n "${TRUSTED_SIGNING_ACCOUNT:-}" ] && [ -n "${TRUSTED_SIGNING_DLIB:-}" ]; then
    echo trusted
  elif [ -n "${WINDOWS_CERT_PFX_B64:-}" ] && [ -n "${WINDOWS_CERT_PASSWORD:-}" ]; then
    echo pfx
  else
    echo none
  fi
}

pfx_thumbprint() { # imports once per job, prints the thumbprint
  local cache="${RUNNER_TEMP:-/tmp}/bb-pfx-thumb"
  if [ ! -s "$cache" ]; then
    local pfx="${RUNNER_TEMP:-/tmp}/bb-cert.pfx"
    printf '%s' "$WINDOWS_CERT_PFX_B64" | base64 -d >"$pfx"
    powershell -NoProfile -NonInteractive -Command \
      "\$p = ConvertTo-SecureString -String \$env:WINDOWS_CERT_PASSWORD -AsPlainText -Force; (Import-PfxCertificate -FilePath '$(cygpath -w "$pfx")' -CertStoreLocation Cert:\\CurrentUser\\My -Password \$p).Thumbprint" \
      | tr -d '\r\n ' >"$cache"
    rm -f "$pfx"
  fi
  cat "$cache"
}

sign_files() {
  case "$(backend)" in
    trusted)
      local meta="${RUNNER_TEMP:-/tmp}/ts-metadata.json"
      printf '{"Endpoint":"%s","CodeSigningAccountName":"%s","CertificateProfileName":"%s"}' \
        "$TRUSTED_SIGNING_ENDPOINT" "$TRUSTED_SIGNING_ACCOUNT" "$TRUSTED_SIGNING_PROFILE" >"$meta"
      "$signtool" sign /v "${ts[@]}" /dlib "$TRUSTED_SIGNING_DLIB" /dmdf "$(cygpath -w "$meta")" "$@" ;;
    pfx)
      "$signtool" sign /v "${ts[@]}" /s My /sha1 "$(pfx_thumbprint)" "$@" ;;
    *) return 3 ;;
  esac
}

skip() {
  echo "SIGNING SKIPPED: $1 -> UNSIGNED (SmartScreen will warn)"
  [ -n "${status:-}" ] && echo "UNSIGNED: $1" >"$status"
  if [ "${BB_RELEASE:-0}" = 1 ]; then echo "release build refused: unsigned" >&2; exit 1; fi
  exit 0
}

case "$mode" in
  file)
    [ "$#" -gt 0 ] || { echo "no files given" >&2; exit 2; }
    [ "$(backend)" != none ] || skip "no signing secrets (files: $*)"
    sign_files "$@"
    bash "$here/verify-windows-payload.sh" file "$@" ;;
  release)
    status="${1:?status file}"; payloads="${2:?payload dir}"; shift 2
    [ "$#" -gt 0 ] || { echo "no installers given" >&2; exit 2; }
    [ "$(backend)" != none ] || skip "no signing secrets (Trusted Signing with dlib, or PFX) configured"
    sign_files "$@"
    # Never report SIGNED unless the installers AND the payloads inside verify.
    bash "$here/verify-windows-payload.sh" installer "$payloads" "$@"
    echo "SIGNED: $(backend); installers and inner payloads verified (signer ${BB_WINDOWS_SIGNER_SHA1:-unpinned})" >"$status"; cat "$status" ;;
  *) echo "unknown mode $mode" >&2; exit 2 ;;
esac
