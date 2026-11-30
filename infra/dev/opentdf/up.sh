#!/usr/bin/env bash
# make ent-up: generate dev-only secrets, a dev CA + leaf certificates and the KAS key (never
# committed; under $STATE, gitignored), build the gateway and control-plane binaries, start the
# pinned stack on 127.0.0.1:${BB_ENT_PORT_BASE}00-${BB_ENT_PORT_BASE}99 (default 181xx) with TLS on every hop, bootstrap the control-plane
# database (DATA-04 schema + revocation ledger), provision Keycloak and OpenTDF policy, and write
# $STATE/env for tests and manual use. DEV ONLY.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd -P)
ROOT=$(cd "$HERE/../../.." && pwd)
STATE=${BB_ENT_STATE:-$HERE/.state}
mkdir -p "$STATE"/{kas,bin,audit,tls,img}
umask 077
step() { printf '[ent-up] %s\n' "$*"; }
# shellcheck source=ports.sh
source "$HERE/ports.sh"

# 1. dev-only secrets (random per clean run)
if [ ! -f "$STATE/secrets.env" ]; then
  r() { openssl rand -hex 16; }
  k() { openssl rand -hex 32; }
  cat >"$STATE/secrets.env" <<S
BB_ENT_DB_PASSWORD=$(r)
BB_ENT_KC_ADMIN_PASSWORD=$(r)
BB_CONTROL_SECRET=$(r)
BB_ENT_ADMIN_SECRET=$(r)
BB_ALICE_PASSWORD=$(r)
BB_BOB_PASSWORD=$(r)
BB_CAROL_PASSWORD=$(r)
BB_OWNER_DB_PASSWORD=$(r)
BB_APP_DB_PASSWORD=$(r)
BB_LEDGER_OWNER_PASSWORD=$(r)
BB_LEDGER_WRITER_PASSWORD=$(r)
BB_SCOPE_KEY=$(k)
BB_LEDGER_KEY=$(k)
BB_LEDGER_STATE_KEY=$(k)
S
fi
set -a; source "$STATE/secrets.env"; set +a

# 2. dev CA and leaf certificates (EC P-256, 30 days). The CA key never leaves $STATE.
T="$STATE/tls"
if [ ! -f "$T/ca.pem" ]; then
  step "generating dev CA and certificates"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$T/ca-key.pem" 2>/dev/null
  openssl req -x509 -new -key "$T/ca-key.pem" -sha256 -days 30 -subj "/CN=BLACKBOX ent dev CA (runtime, untrusted elsewhere)" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$T/ca.pem" 2>/dev/null
  leaf() { # name CN SAN EKU
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$T/$1-key.pem" 2>/dev/null
    openssl req -new -key "$T/$1-key.pem" -subj "/CN=$2" -out "$T/$1.csr" 2>/dev/null
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\nsubjectAltName=%s\n' "$4" "$3" >"$T/$1.ext"
    openssl x509 -req -in "$T/$1.csr" -CA "$T/ca.pem" -CAkey "$T/ca-key.pem" -CAcreateserial -days 30 -sha256 -extfile "$T/$1.ext" -out "$T/$1.pem" 2>/dev/null
    rm -f "$T/$1.csr" "$T/$1.ext"
  }
  leaf gateway localhost "DNS:localhost,DNS:gateway,IP:127.0.0.1" serverAuth
  leaf kas localhost "DNS:localhost,IP:127.0.0.1" serverAuth
  leaf keycloak localhost "DNS:localhost,DNS:keycloak" serverAuth
  leaf control control "DNS:control,DNS:localhost" serverAuth
  leaf db db "DNS:db,DNS:localhost" serverAuth # deliberately no IP SAN: verify-full via 127.0.0.1 must fail
  leaf gateway-client bb-ent-gateway "DNS:bb-ent-gateway" clientAuth
  leaf admin-client bb-ent-admin "DNS:bb-ent-admin" clientAuth
fi

# 3. dev-only KAS key (RSA-2048; OpenTDF rsa:2048 KAO wrapping, see docs/security/kas-key-wrapping-evaluation.md)
if [ ! -f "$STATE/kas/kas-r1-private.pem" ]; then
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$STATE/kas/kas-r1-private.pem" 2>/dev/null
  openssl rsa -in "$STATE/kas/kas-r1-private.pem" -pubout -out "$STATE/kas/kas-r1-public.pem" 2>/dev/null
fi

# 4. binaries (static, linux, VM architecture)
ARCH=$(docker info --format '{{.Architecture}}')
case "$ARCH" in aarch64|arm64) GOARCH=arm64;; x86_64|amd64) GOARCH=amd64;; *) echo "unsupported docker arch $ARCH" >&2; exit 1;; esac
(cd "$ROOT/services/bbhelper" && CGO_ENABLED=0 GOOS=linux GOARCH=$GOARCH go build -trimpath -o "$STATE/bin/bbkasgw" ./cmd/bbkasgw)
(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=$GOARCH go build -trimpath -o "$STATE/bin/bbkasdecide" ./services/control/cmd/bbkasdecide)
(cd "$ROOT" && go build -trimpath -o "$STATE/bin/bbkasdecide-host" ./services/control/cmd/bbkasdecide)
chmod 0755 "$STATE"/bin/*

# 5. local images. The Docker VM cannot bind-mount this (external-disk) path, so config, keys,
# certificates and binaries are copied into local-only images instead of mounted. Never pushed.
PLATFORM_BASE=registry.opentdf.io/platform:v0.31.0@sha256:02e5356aecad0dba6d76a243ea9f76d5fb671837b252cb5e4d3e1c6cc4e9f0d7
DISTROLESS=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
PG_BASE=postgres:15-alpine@sha256:71280c83ff4f237f613c69f706729310e1ab65f70f6c06824bc53ba6b7480875
KC_BASE=ghcr.io/opentdf/keycloak-standard:26.4.0@sha256:5f3fb534cde6bf006d79f5912473e5d2c828c707cdfc52e16972803aca9d43dd
img() { # name dir
  step "building local image $1"
  docker build -q -t "$1" "$2" >/dev/null
  rm -rf "$2"
}
ctx() { rm -rf "$STATE/img/$1"; mkdir -p "$STATE/img/$1/tls"; chmod 0755 "$STATE/img/$1" "$STATE/img/$1/tls"; echo "$STATE/img/$1"; }
put() { # ctxdir names...
  local d=$1; shift
  for n in "$@"; do cp "$T/$n.pem" "$d/tls/"; [ -f "$T/$n-key.pem" ] && [ "$n" != ca ] && cp "$T/$n-key.pem" "$d/tls/"; done
  chmod 0444 "$d"/tls/*
}
# db
D=$(ctx db); put "$D" ca db
printf 'local all all trust\nhostssl all all all scram-sha-256\nhostnossl all all all reject\n' >"$D/pg_hba.conf"; chmod 0444 "$D/pg_hba.conf"
printf 'FROM %s\nCOPY --chown=postgres:postgres pg_hba.conf /bb/pg_hba.conf\nCOPY --chown=postgres:postgres tls /bb/tls\nRUN chmod 0600 /bb/tls/db-key.pem\n' "$PG_BASE" >"$D/Dockerfile"
img "$BB_ENT_NAME-db:dev" "$D"
# keycloak
D=$(ctx keycloak); put "$D" ca keycloak
printf 'FROM %s\nCOPY --chown=1000:0 tls /opt/bb/tls\n' "$KC_BASE" >"$D/Dockerfile"
img "$BB_ENT_NAME-keycloak:dev" "$D"
# platform
D=$(ctx platform); put "$D" ca kas; mkdir -p "$D/keys"; cp "$STATE"/kas/kas-r1-*.pem "$D/keys/"
sed -e "s/__BB_ENT_DB_PASSWORD__/$BB_ENT_DB_PASSWORD/" -e "s|__BB_GW_URL__|https://localhost:$BB_ENT_GW_PORT|" \
  -e "s|__BB_CAP_ISSUER__|https://control:$BB_ENT_CAP_PORT|" "$HERE/opentdf.yaml" >"$D/opentdf.yaml"
chmod 0755 "$D/keys"; chmod 0444 "$D"/keys/* "$D/opentdf.yaml"
printf 'FROM %s\nCOPY tls /app/tls\nCOPY keys /app/keys\nCOPY opentdf.yaml /app/opentdf.yaml\n' "$PLATFORM_BASE" >"$D/Dockerfile"
img "$BB_ENT_NAME-platform:dev" "$D"
# gateway
D=$(ctx gateway); put "$D" ca gateway gateway-client; mkdir -p "$D/state"; cp "$STATE/bin/bbkasgw" "$D/"
printf 'FROM %s\nCOPY --chown=65532:65532 state /state\nCOPY tls /bb/tls\nCOPY --chmod=0555 bbkasgw /bb/bbkasgw\nENTRYPOINT ["/bb/bbkasgw"]\n' "$DISTROLESS" >"$D/Dockerfile"
img "$BB_ENT_NAME-gateway:dev" "$D"
# control + reconciler
D=$(ctx control); put "$D" ca control; cp "$STATE/bin/bbkasdecide" "$D/"
printf 'FROM %s\nCOPY tls /bb/tls\nCOPY --chmod=0555 bbkasdecide /bb/bbkasdecide\nENTRYPOINT ["/bb/bbkasdecide"]\n' "$DISTROLESS" >"$D/Dockerfile"
img "$BB_ENT_NAME-control:dev" "$D"

export BB_ENT_STATE="$STATE"
DC=(docker compose -f "$HERE/compose.yaml" -p "$BB_ENT_NAME")
CURL=(curl --cacert "$T/ca.pem" -fsS --proto =https)

# 6. database + Keycloak, then realm provisioning
"${DC[@]}" up -d db keycloak
step "waiting for keycloak (https)..."
for _ in $(seq "${BB_ENT_WAIT_ITER:-120}"); do "${CURL[@]}" -o /dev/null https://localhost:$BB_ENT_KC_PORT/auth/realms/master 2>/dev/null && break; sleep 2; done
"${CURL[@]}" -o /dev/null https://localhost:$BB_ENT_KC_PORT/auth/realms/master
KC_URL=https://localhost:$BB_ENT_KC_PORT/auth KC_ADMIN_USER=bb-dev-admin KC_ADMIN_PASSWORD=$BB_ENT_KC_ADMIN_PASSWORD KC_CA="$T/ca.pem" \
  SECRETS_FILE="$STATE/secrets.env" SUBS_FILE="$STATE/subs.env" "$HERE/provision-keycloak.sh"
set -a; source "$STATE/subs.env"; set +a

# 7. control-plane database: roles, DATA-04 migrations, revocation ledger, keys, demo rows
export BB_TENANT_A=a1a1a1a1-0000-4000-8000-00000000000a BB_TENANT_B=b2b2b2b2-0000-4000-8000-00000000000b
step "bootstrapping control-plane database (TLS verify-full)"
BBKD_SUPER_DSN="postgres://postgres:$BB_ENT_DB_PASSWORD@localhost:$BB_ENT_DB_PORT/postgres?sslmode=verify-full&sslrootcert=${T// /%20}/ca.pem" \
BBKD_OWNER_PASSWORD=$BB_OWNER_DB_PASSWORD BBKD_APP_PASSWORD=$BB_APP_DB_PASSWORD \
BBKD_LEDGER_OWNER_PASSWORD=$BB_LEDGER_OWNER_PASSWORD BBKD_LEDGER_WRITER_PASSWORD=$BB_LEDGER_WRITER_PASSWORD \
BBKD_SCOPE_KEY=$BB_SCOPE_KEY BBKD_LEDGER_KEY=$BB_LEDGER_KEY BBKD_LEDGER_STATE_KEY=$BB_LEDGER_STATE_KEY BBKD_IDP_ISSUER=https://localhost:$BB_ENT_KC_PORT/auth/realms/blackbox \
  "$STATE/bin/bbkasdecide-host" bootstrap >"$STATE/control.env"
set -a; source "$STATE/control.env"; set +a

# 8. control plane, reconciler, gateway, then platform (the platform discovers its issuer, the gateway, at start)
"${DC[@]}" up -d --force-recreate control reconciler
"${DC[@]}" up -d --force-recreate gateway
"${DC[@]}" up -d --force-recreate platform
step "waiting for platform via gateway (https)..."
for _ in $(seq "${BB_ENT_WAIT_ITER:-120}"); do "${CURL[@]}" -o /dev/null https://localhost:$BB_ENT_GW_PORT/healthz 2>/dev/null && break; sleep 2; done
"${CURL[@]}" https://localhost:$BB_ENT_GW_PORT/healthz; echo

# 9. environment for bbhelper, bbent-admin and tests
cat >"$STATE/env" <<E
export BB_ENT_STATE='$STATE'
export BB_ENT_NAME='$BB_ENT_NAME'
export BB_KC_ADDR=localhost:$BB_ENT_KC_PORT
export BB_CAP_ISSUER=https://control:$BB_ENT_CAP_PORT
export BB_CA_FILE='$T/ca.pem'
export BB_PLATFORM_URL=https://localhost:$BB_ENT_GW_PORT
export BB_KAS_URL=https://localhost:$BB_ENT_GW_PORT
export BB_KAS_ALLOWLIST=https://localhost:$BB_ENT_GW_PORT
export BB_DIRECT_KAS_URL=https://localhost:$BB_ENT_KAS_PORT
export BB_CONTROL_URL=https://localhost:$BB_ENT_CTL_PORT
export BB_DB_ADDR=localhost:$BB_ENT_DB_PORT
export BB_KC_URL=https://localhost:$BB_ENT_KC_PORT/auth
export BB_TOKEN_ENDPOINT=https://localhost:$BB_ENT_KC_PORT/auth/realms/blackbox/protocol/openid-connect/token
export BB_AUTH_ENDPOINT=https://localhost:$BB_ENT_KC_PORT/auth/realms/blackbox/protocol/openid-connect/auth
export BB_OTHER_TOKEN_ENDPOINT=https://localhost:$BB_ENT_KC_PORT/auth/realms/bb-other/protocol/openid-connect/token
export BB_OTHER_AUTH_ENDPOINT=https://localhost:$BB_ENT_KC_PORT/auth/realms/bb-other/protocol/openid-connect/auth
export BB_CLIENT_ID=bb-dev-cli
export BB_ADMIN_CLIENT_ID=bb-ent-admin
export BB_ADMIN_CERT='$T/admin-client.pem'
export BB_ADMIN_KEY='$T/admin-client-key.pem'
export BB_GATEWAY_CLIENT_CERT='$T/gateway-client.pem'
export BB_GATEWAY_CLIENT_KEY='$T/gateway-client-key.pem'
export BB_TENANT_A=$BB_TENANT_A
export BB_TENANT_B=$BB_TENANT_B
set -a; source '$STATE/secrets.env'; source '$STATE/subs.env'; source '$STATE/control.env'; set +a
export BB_ADMIN_CLIENT_SECRET=\$BB_ENT_ADMIN_SECRET
E
source "$STATE/env"

# The control plane can start after the platform on a loaded host; provisioning needs it (admin token).
for _ in $(seq "${BB_ENT_WAIT_ITER:-120}"); do
  "${CURL[@]}" -o /dev/null --cert "$T/admin-client.pem" --key "$T/admin-client-key.pem" "https://localhost:$BB_ENT_CTL_PORT/v1/healthz" 2>/dev/null && break; sleep 2
done

# 10. OpenTDF policy (namespace, tenant/asset/classification attributes, claim-based subject mappings)
(cd "$ROOT/services/bbhelper" && go build -trimpath -o "$STATE/bin/bbent-admin" ./cmd/bbent-admin)
export BB_AUDIT_LOG="$STATE/audit/admin-audit.jsonl"
# Retried only when the admin token itself could not be obtained (nothing provisioned yet): on a
# loaded host Keycloak or the control plane can miss bbent-admin's 20 s timeout.
for attempt in 1 2 3 4 5; do
  if out=$("$STATE/bin/bbent-admin" provision --tenants "$BB_TENANT_A,$BB_TENANT_B" --assets "$BB_ASSET_A,$BB_ASSET_B" 2>&1); then echo "$out"; break; fi
  echo "$out" >&2
  case "$out" in *"identity provider unavailable"*|*"control plane unavailable"*) [ "$attempt" -lt 5 ] && { step "provision retry $attempt"; sleep 10; continue; };; esac
  exit 1
done
step "enterprise stack up (TLS everywhere). source $STATE/env"
