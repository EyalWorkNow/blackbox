#!/usr/bin/env bash
# BLACKBOX pilot: generate this host's secrets into ${PILOT_HOME}/secrets (0700 dir, 0600 files). Idempotent:
# an existing file is never overwritten (delete it to rotate). Run as the pilot's own user (blackbox).
#   PILOT_HOME=/opt/blackbox deploy/pilot/gen-secrets.sh
# Generated: internal CA + TLS leaves (service names only, never a public name), the scope/ledger/state keys,
# one password per database role, Keycloak admin and client secrets, the KAS RSA key.
# NOT generated (the owner provides them, RUNBOOK-he.md): supabase-ca.pem, main-admin.pw, ledger-admin.pw and, after db-init,
# worm-runtime.cred, worm-reader.cred, worm-bootstrap.cred (temporary).
set -euo pipefail
H=${PILOT_HOME:?set PILOT_HOME}; S="$H/secrets"
umask 077; mkdir -p "$S/tls" "$S/pw" "$S/kas"; chmod 700 "$H" "$S" "$S/tls" "$S/pw" "$S/kas"
new() { [ -s "$1" ] && return 1; return 0; } # true when the file must be created
hex() { openssl rand -hex "$1"; }
for k in scope ledger ledger-state; do new "$S/$k.key" && hex 32 >"$S/$k.key"; done
for r in bb_owner bb_app bb_lgown bb_lgw bb_keycloak bb_opentdf kc-admin kc-control kc-ent-admin; do new "$S/pw/$r" && hex 20 >"$S/pw/$r"; done
if new "$S/kas/kas-r1-private.pem"; then
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$S/kas/kas-r1-private.pem" 2>/dev/null
  openssl rsa -in "$S/kas/kas-r1-private.pem" -pubout -out "$S/kas/kas-r1-public.pem" 2>/dev/null
fi
# Internal CA: names of THIS compose network only (never trusted by a browser). 825 days; leaves 397 days.
T="$S/tls"
if new "$T/ca.pem"; then
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$T/ca-key.pem" 2>/dev/null
  openssl req -x509 -new -key "$T/ca-key.pem" -sha256 -days 825 -subj "/CN=BLACKBOX pilot internal CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "nameConstraints=critical,permitted;DNS:keycloak,permitted;DNS:kasdecide,permitted;DNS:gateway,permitted;DNS:openbao,permitted;DNS:localhost,permitted;DNS:bb-ent-gateway,permitted;DNS:bb-ent-admin,permitted;IP:127.0.0.1/255.255.255.255" \
    -out "$T/ca.pem" 2>/dev/null
fi
leaf() { # name CN SAN EKU
  new "$T/$1.pem" || return 0
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$T/$1-key.pem" 2>/dev/null
  openssl req -new -key "$T/$1-key.pem" -subj "/CN=$2" -out "$T/$1.csr" 2>/dev/null
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\nsubjectAltName=%s\n' "$4" "$3" >"$T/$1.ext"
  openssl x509 -req -in "$T/$1.csr" -CA "$T/ca.pem" -CAkey "$T/ca-key.pem" -CAcreateserial -days 397 -sha256 -extfile "$T/$1.ext" -out "$T/$1.pem" 2>/dev/null
  rm -f "$T/$1.csr" "$T/$1.ext" "$T/ca.srl"
}
leaf keycloak keycloak "DNS:keycloak,DNS:localhost,IP:127.0.0.1" serverAuth
leaf kasdecide kasdecide "DNS:kasdecide" serverAuth
leaf gateway gateway "DNS:gateway,DNS:localhost,IP:127.0.0.1" serverAuth
leaf kas localhost "DNS:localhost,IP:127.0.0.1" serverAuth
leaf openbao openbao "DNS:openbao,DNS:localhost,IP:127.0.0.1" serverAuth
leaf gateway-client bb-ent-gateway "DNS:bb-ent-gateway" clientAuth
leaf admin-client bb-ent-admin "DNS:bb-ent-admin" clientAuth
chmod 600 "$S"/*.key "$S"/pw/* "$S"/kas/* "$T"/*
echo "secrets ready in $S"
for f in supabase-ca.pem main-admin.pw ledger-admin.pw worm-runtime.cred worm-reader.cred; do
  [ -s "$S/$f" ] || echo "  still missing (owner provides, RUNBOOK-he.md; B2 keys after db-init): $S/$f"
done
