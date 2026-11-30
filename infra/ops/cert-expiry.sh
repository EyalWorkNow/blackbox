#!/usr/bin/env bash
# Certificate expiry check (docs/ops/certificate-rotation.md).
#   cert-expiry.sh <days> <cert.pem>...   exit 1 if any certificate expires within <days> (or is unreadable)
set -uo pipefail
days=${1:?usage: cert-expiry.sh <days> <cert.pem>...}; shift
rc=0
for c in "$@"; do
  end=$(openssl x509 -noout -enddate -in "$c" 2>/dev/null | cut -d= -f2) || { echo "UNREADABLE $c"; rc=1; continue; }
  [ -n "$end" ] || { echo "UNREADABLE $c"; rc=1; continue; }
  if openssl x509 -noout -checkend $((days * 86400)) -in "$c" >/dev/null; then
    echo "OK       $c (notAfter $end)"
  else
    echo "EXPIRING $c (notAfter $end, within $days days)"; rc=1
  fi
done
exit $rc
