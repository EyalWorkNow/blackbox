#!/usr/bin/env bash
# DEV ONLY. The CA a person may be asked to TRUST (keychain / desktop app) for `make demo-up`. It can vouch for TLS
# servers on this machine and nothing else:
#   - nameConstraints (critical): DNS localhost, IP 127.0.0.1/32 and ::1/128; e-mail only under ".invalid" (none exist);
#   - extendedKeyUsage serverAuth on the CA itself: no code signing, no S/MIME, no client certificates;
#   - its private key is DELETED as soon as the one TLS leaf is issued, so nothing else can ever be signed with it.
#     Renewal (when < 7 days remain) re-creates CA + leaf together: a NEW CA, which must be trusted again.
# The stack's internal CA (infra/dev/opentdf/up.sh, names like "keycloak", "control") is never exposed.
#   public-ca.sh <dir>     ensure <dir>/ca.pem, leaf.pem, leaf-key.pem; prints "renewed" when it created a new CA
#   PUBLIC_CA_KEEP_KEY=1   tests only: keep <dir>/ca-key.pem
set -euo pipefail
dir=$1; mkdir -p "$dir"; chmod 700 "$dir"; umask 077
valid() { [ -f "$dir/$1" ] && openssl x509 -checkend $((7 * 86400)) -noout -in "$dir/$1" >/dev/null; }
if valid ca.pem && valid leaf.pem && [ -f "$dir/leaf-key.pem" ]; then exit 0; fi
trap 'rm -f "$dir/leaf.csr" "$dir/leaf.ext" "$dir/ca.srl"; [ "${PUBLIC_CA_KEEP_KEY:-0}" = 1 ] || rm -f "$dir/ca-key.pem"' EXIT
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/ca-key.pem" 2>/dev/null
openssl req -x509 -new -key "$dir/ca-key.pem" -sha256 -days 30 -subj "/CN=BLACKBOX local demo CA (localhost only)" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "extendedKeyUsage=serverAuth" \
  -addext "nameConstraints=critical,permitted;DNS:localhost,permitted;IP:127.0.0.1/255.255.255.255,permitted;IP:::1/ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,permitted;email:.invalid" \
  -out "$dir/ca.pem" 2>/dev/null
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/leaf-key.pem" 2>/dev/null
openssl req -new -key "$dir/leaf-key.pem" -subj "/CN=localhost" -out "$dir/leaf.csr" 2>/dev/null
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1\n' >"$dir/leaf.ext"
openssl x509 -req -in "$dir/leaf.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca-key.pem" -CAcreateserial -days 29 -sha256 \
  -extfile "$dir/leaf.ext" -out "$dir/leaf.pem" 2>/dev/null
chmod 644 "$dir/ca.pem" "$dir/leaf.pem"
echo renewed
