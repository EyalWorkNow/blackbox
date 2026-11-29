#!/usr/bin/env bash
# make ent-up: generate dev-only secrets and the KAS key (never committed), build the gateway,
# start the pinned stack on 127.0.0.1:18100-18199, provision Keycloak, OpenTDF policy and the
# BLACKBOX grant store, and write $STATE/env for tests and manual use. DEV ONLY.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd -P)
ROOT=$(cd "$HERE/../../.." && pwd)
STATE=${BB_ENT_STATE:-$HERE/.state}
mkdir -p "$STATE"/{kas,bin,audit,img/platform,img/gateway}
umask 077
step() { printf '[ent-up] %s\n' "$*"; }

# 1. dev-only secrets
if [ ! -f "$STATE/secrets.env" ]; then
  r() { openssl rand -hex 16; }
  cat >"$STATE/secrets.env" <<S
BB_ENT_DB_PASSWORD=$(r)
BB_ENT_KC_ADMIN_PASSWORD=$(r)
BB_CONTROL_SECRET=$(r)
BB_ENT_ADMIN_SECRET=$(r)
BB_ALICE_PASSWORD=$(r)
BB_BOB_PASSWORD=$(r)
BB_CAROL_PASSWORD=$(r)
S
fi
set -a; source "$STATE/secrets.env"; set +a

# 2. dev-only KAS key (RSA-2048; OpenTDF rsa:2048 KAO wrapping)
if [ ! -f "$STATE/kas/kas-r1-private.pem" ]; then
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$STATE/kas/kas-r1-private.pem" 2>/dev/null
  openssl rsa -in "$STATE/kas/kas-r1-private.pem" -pubout -out "$STATE/kas/kas-r1-public.pem" 2>/dev/null
fi

# 3. gateway binary (static, linux, VM architecture)
ARCH=$(docker info --format '{{.Architecture}}')
case "$ARCH" in aarch64|arm64) GOARCH=arm64;; x86_64|amd64) GOARCH=amd64;; *) echo "unsupported docker arch $ARCH" >&2; exit 1;; esac
(cd "$ROOT/services/bbhelper" && CGO_ENABLED=0 GOOS=linux GOARCH=$GOARCH go build -trimpath -o "$STATE/bin/bbkasgw" ./cmd/bbkasgw)
chmod 0755 "$STATE/bin/bbkasgw"

# 3b. local images. The Docker VM cannot bind-mount this (external-disk) path, so config, key
# and the gateway binary are copied into local-only images instead of mounted.
PLATFORM_BASE=registry.opentdf.io/platform:v0.31.0@sha256:02e5356aecad0dba6d76a243ea9f76d5fb671837b252cb5e4d3e1c6cc4e9f0d7
GATEWAY_BASE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
rm -rf "$STATE/img/platform/app"; mkdir -p "$STATE/img/platform/app/keys"
cp "$STATE"/kas/kas-r1-*.pem "$STATE/img/platform/app/keys/"; sed "s/__BB_ENT_DB_PASSWORD__/$BB_ENT_DB_PASSWORD/" "$HERE/opentdf.yaml" >"$STATE/img/platform/app/opentdf.yaml"
chmod 0755 "$STATE/img/platform/app" "$STATE/img/platform/app/keys"; chmod 0444 "$STATE"/img/platform/app/keys/* "$STATE/img/platform/app/opentdf.yaml"
printf 'FROM %s\nCOPY app /app\n' "$PLATFORM_BASE" >"$STATE/img/platform/Dockerfile"
step "building platform image (pinned upstream + config)"
docker build -q -t bb-ent-platform:dev "$STATE/img/platform" >/dev/null
rm -rf "$STATE/img/platform/app"
mkdir -p "$STATE/img/gateway/state"; cp "$STATE/bin/bbkasgw" "$STATE/img/gateway/"
printf 'FROM %s\nCOPY --chown=65532:65532 state /state\nCOPY --chmod=0555 bbkasgw /bb/bbkasgw\nENTRYPOINT ["/bb/bbkasgw"]\n' "$GATEWAY_BASE" >"$STATE/img/gateway/Dockerfile"
step "building gateway image"
docker build -q -t bb-ent-gateway:dev "$STATE/img/gateway" >/dev/null

export BB_ENT_STATE="$STATE"
DC=(docker compose -f "$HERE/compose.yaml" -p bb-ent)

# 4. database + Keycloak, then realm provisioning
"${DC[@]}" up -d db keycloak
step "waiting for keycloak..."
for _ in $(seq 120); do curl -fs -o /dev/null http://localhost:18180/auth/realms/master && break; sleep 2; done
curl -fsS -o /dev/null http://localhost:18180/auth/realms/master
KC_URL=http://localhost:18180/auth KC_ADMIN_USER=bb-dev-admin KC_ADMIN_PASSWORD=$BB_ENT_KC_ADMIN_PASSWORD \
  SECRETS_FILE="$STATE/secrets.env" SUBS_FILE="$STATE/subs.env" "$HERE/provision-keycloak.sh"

# 5. gateway, then platform (the platform discovers its issuer, the gateway, at start)
"${DC[@]}" up -d --force-recreate gateway
"${DC[@]}" up -d --force-recreate platform
step "waiting for platform via gateway..."
for _ in $(seq 120); do curl -fs -o /dev/null http://localhost:18100/healthz && break; sleep 2; done
curl -fsS http://localhost:18100/healthz; echo

# 6. environment for bbhelper, bbent-admin and tests
cat >"$STATE/env" <<E
export BB_ENT_STATE='$STATE'
export BB_PLATFORM_URL=http://localhost:18100
export BB_KAS_URL=http://localhost:18100
export BB_KAS_ALLOWLIST=http://localhost:18100
export BB_DIRECT_KAS_URL=http://localhost:18101
export BB_TOKEN_ENDPOINT=http://localhost:18180/auth/realms/blackbox/protocol/openid-connect/token
export BB_OTHER_TOKEN_ENDPOINT=http://localhost:18180/auth/realms/bb-other/protocol/openid-connect/token
export BB_KC_URL=http://localhost:18180/auth
export BB_CLIENT_ID=bb-dev-cli
export BB_ADMIN_CLIENT_ID=bb-ent-admin
export BB_TENANT_A=a1a1a1a1-0000-4000-8000-00000000000a
export BB_TENANT_B=b2b2b2b2-0000-4000-8000-00000000000b
set -a; source '$STATE/secrets.env'; source '$STATE/subs.env'; set +a
export BB_ADMIN_CLIENT_SECRET=\$BB_ENT_ADMIN_SECRET
E
source "$STATE/env"

# 7. OpenTDF policy (namespace, attributes, claim-based subject mappings) and BLACKBOX grants
(cd "$ROOT/services/bbhelper" && go build -trimpath -o "$STATE/bin/bbent-admin" ./cmd/bbent-admin)
export BB_AUDIT_LOG="$STATE/audit/admin-audit.jsonl"
"$STATE/bin/bbent-admin" provision --tenants "$BB_TENANT_A,$BB_TENANT_B"
"$STATE/bin/bbent-admin" grant --subject "$BB_ALICE_SUB" --tenant "$BB_TENANT_A"
"$STATE/bin/bbent-admin" grant --subject "$BB_CAROL_SUB" --tenant "$BB_TENANT_B"
step "enterprise stack up. source $STATE/env"
