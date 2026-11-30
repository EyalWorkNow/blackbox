#!/usr/bin/env bash
# DEV ONLY. The CA a person may be asked to TRUST (keychain / desktop app) for `make demo-up`.
# It is NAME-CONSTRAINED (critical nameConstraints): it can only vouch for localhost, 127.0.0.1 and ::1,
# so trusting it cannot be abused to intercept any other site. Its key stays 0600 in <dir>.
# The stack's internal CA (infra/dev/opentdf/up.sh, names like "keycloak", "control") is never exposed.
#   public-ca.sh <dir>               create <dir>/ca.pem + ca-key.pem (once)
#   public-ca.sh <dir> leaf <name>   create <dir>/<name>.pem + <name>-key.pem for localhost/127.0.0.1/::1
set -euo pipefail
dir=$1; mkdir -p "$dir"; chmod 700 "$dir"; umask 077
if [ ! -f "$dir/ca.pem" ]; then
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/ca-key.pem" 2>/dev/null
  openssl req -x509 -new -key "$dir/ca-key.pem" -sha256 -days 30 -subj "/CN=BLACKBOX local demo CA (localhost only)" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "nameConstraints=critical,permitted;DNS:localhost,permitted;IP:127.0.0.1/255.255.255.255,permitted;IP:::1/ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" \
    -out "$dir/ca.pem" 2>/dev/null
  chmod 600 "$dir/ca-key.pem"; chmod 644 "$dir/ca.pem"
fi
if [ "${2:-}" = leaf ]; then
  n=$3
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/$n-key.pem" 2>/dev/null
  openssl req -new -key "$dir/$n-key.pem" -subj "/CN=localhost" -out "$dir/$n.csr" 2>/dev/null
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1\n' >"$dir/$n.ext"
  openssl x509 -req -in "$dir/$n.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca-key.pem" -CAcreateserial -days 30 -sha256 -extfile "$dir/$n.ext" -out "$dir/$n.pem" 2>/dev/null
  rm -f "$dir/$n.csr" "$dir/$n.ext"; chmod 600 "$dir/$n-key.pem"
fi
