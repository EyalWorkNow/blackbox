#!/usr/bin/env bash
# BLACKBOX pilot operator script (PRODUCTION mode, synthetic data only). Runs ON the host as the pilot's user.
#   PILOT_HOME=/opt/blackbox deploy/pilot/ship.sh <command>
# One-time order (RUNBOOK-he.md): build, bao-init, db-init, anchor-bootstrap, up, kc-realm, smoke, tenant.
#   push <ssh-target>    (laptop) git archive HEAD -> <ssh-target>:${PILOT_HOME}/src (no .git, no local files)
#   build                images for this host's architecture, tagged with the source's commit
#   render | load        write ${PILOT_HOME}/run/*.env and load one secret volume per service
#   bao-init | unseal    OpenBao: init (1 key share), transit key bb-anchor, signer policy + token | unseal after restart
#   db-init              roles + databases on both Supabase projects (admin identity), migrations, ledger
#   anchor-bootstrap     FIRST rollback-anchor checkpoint over a ledger head a human inspects (one time)
#   up | down | status   start / stop (volumes kept) / show
#   kc-realm             Keycloak realm "blackbox": clients, mappers, amr, MFA, brute-force protection
#   user <email>         sign-in for <email> (temporary password, TOTP enrolled at first sign-in)
#   tenant <slug> <email> a company (tenant) whose OWNER is that user (ledgered membership)
#   member <tenant-id> <email> <role>   add that user to a company (admin|member), through the ledger
#   provision <tenant-id> <asset-id>... OpenTDF policy for those documents (namespace, attributes, subject
#                        mappings); idempotent; needed once per new document before it can be opened
#   smoke                readiness, OIDC discovery, one API call, anchor status
#   renew-signer         renew the OpenBao signer token (periodic, 32 days): run weekly from cron
#   bao-restart          reload OpenBao's configuration (restart + unseal); PILOT_BAO_GENERATE_ROOT=1 opens the
#                        root-generation window for rotate-signer, a plain bao-restart closes it
#   generate-root        (recovery window open) root token from the unseal key into PILOT_ROOT_TOKEN_FILE (0600)
#   rotate-signer        NEW signer token when the old one expired or was lost: needs a root token made with
#                        `bao operator generate-root`, in a 0600 file named by PILOT_ROOT_TOKEN_FILE (revoked here)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd -P)
H=${PILOT_HOME:?set PILOT_HOME (e.g. /opt/blackbox)}
S="$H/secrets" R="$H/run"
[ -f "$H/pilot.env" ] || { echo "missing $H/pilot.env (copy deploy/pilot/pilot.env.example)" >&2; exit 1; }
GR_ENV=${PILOT_BAO_GENERATE_ROOT:-}; unset PILOT_BAO_GENERATE_ROOT
set -a; . "$H/pilot.env"; set +a
[ -z "${PILOT_BAO_GENERATE_ROOT:-}" ] || { echo "[pilot] ERROR: PILOT_BAO_GENERATE_ROOT must never be in pilot.env" >&2; exit 1; }
# The OpenBao root-generation window opens ONLY for an explicit `PILOT_BAO_GENERATE_ROOT=1 ship.sh bao-restart`.
BAO_WINDOW=0
if [ -n "$GR_ENV" ]; then
  [ "$GR_ENV" = 1 ] && [ "${1:-}" = bao-restart ] || { echo "[pilot] ERROR: PILOT_BAO_GENERATE_ROOT=1 is accepted only with bao-restart" >&2; exit 1; }
  BAO_WINDOW=1
fi
P=$PILOT_PROJECT
export PILOT_HOME="$H" PILOT_TAG; PILOT_TAG=$(cat "$R/tag" 2>/dev/null || echo local)
DC=(docker compose -f "$HERE/compose.yaml")
ALPINE=alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
PSQL=postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73
CURL=curlimages/curl:8.11.1@sha256:c1fe1679c34d9784c1b0d1e5f62ac0a79fca01fb6377cdd33e90473c6f9f9a69
ISSUER="https://$PILOT_HOST/auth/realms/blackbox"
say() { printf '[pilot] %s\n' "$*"; }
die() { printf '[pilot] ERROR: %s\n' "$*" >&2; exit 1; }
[ -z "${PILOT_EXTRA_CA_FILE:-}" ] || [ "${PILOT_PROOF_ONLY:-0}" = 1 ] ||
  die "PILOT_EXTRA_CA_FILE is for the local proof only (it would add a trust anchor to production services)"
sec() { [ -s "$S/$1" ] || die "missing secret $S/$1 (gen-secrets.sh or RUNBOOK-he.md)"; tr -d '\n' <"$S/$1"; }
pw() { sec "pw/$1"; }
lid() { [ -s "$R/ledger.id" ] || die "no ledger id yet (run db-init)"; cat "$R/ledger.id"; }
anchor_pub() { [ -s "$R/anchor.pub" ] || die "no anchor public key yet (run bao-init)"; cat "$R/anchor.pub"; }
# Where the shared Caddy's requests come from: the docker bridge gateway of this network (published ports are
# reached through it). LIMIT: every process on the host connecting to the loopback ports comes from the same
# address, so X-Forwarded-For is trusted from any host process (host access = root-equivalent in the pilot).
proxy_addr() { if [ -n "${PILOT_PROXY_ADDR:-}" ]; then echo "$PILOT_PROXY_ADDR"; else gw_ip; fi; }
gw_ip() { python3 -I -c 'import ipaddress,sys; print(next(ipaddress.ip_network(sys.argv[1]).hosts()))' "$PILOT_SUBNET"; }
# DSN for a runtime role on a Supabase project: pooler user <role><suffix>, verify-full against the Supabase root CA.
# The password is NOT in the DSN (container env is visible to `docker inspect`): it is in /s/pgpass (pgx passfile).
dbhost() { if [ "$1" = main ]; then echo "$PILOT_MAIN_DB_HOST $PILOT_MAIN_DB_PORT $PILOT_MAIN_DB_USER_SUFFIX"
  else echo "$PILOT_LEDGER_DB_HOST $PILOT_LEDGER_DB_PORT $PILOT_LEDGER_DB_USER_SUFFIX"; fi; }
dsn() { # main|ledger role - db   (the password is never passed: it is in /s/pgpass)
  local host port sfx; read -r host port sfx <<<"$(dbhost "$1")"
  printf 'postgres://%s%s@%s:%s/%s?sslmode=verify-full&sslrootcert=/s/supabase-ca.pem&passfile=/s/pgpass' "$2" "$sfx" "$host" "$port" "$4"
}
pgpass() { # file  (main|ledger role db)...  one line per role, 0600
  local f=$1; shift; : >"$f"; chmod 600 "$f"
  while [ $# -ge 3 ]; do
    local host port sfx; read -r host port sfx <<<"$(dbhost "$1")"
    printf '%s:%s:%s:%s:%s\n' "$host" "$port" "$3" "$2$sfx" "$(pw "$2")" >>"$f"; shift 3
  done
}
net() { docker network inspect "$P-net" >/dev/null 2>&1 || docker network create --driver bridge --subnet "$PILOT_SUBNET" "$P-net" >/dev/null; }
need_owner_files() {
  for f in supabase-ca.pem main-admin.pw ledger-admin.pw; do sec "$f" >/dev/null; done
}

cmd_push() {
  local target=${1:?usage: ship.sh push <ssh-target>}
  git -C "$HERE" rev-parse --short=12 HEAD >/dev/null
  local sha; sha=$(git -C "$HERE" rev-parse --short=12 HEAD)
  git -C "$HERE" archive --format=tar HEAD | ssh "$target" "set -e; rm -rf '$H/src.new'; mkdir -p '$H/src.new'; tar -x -C '$H/src.new'; echo $sha >'$H/src.new/.commit'; rm -rf '$H/src'; mv '$H/src.new' '$H/src'"
  say "pushed $sha to $target:$H/src"
}

cmd_build() {
  local root; root=$(cd "$HERE/../.." && pwd -P)
  local tag ctx
  if git -C "$root" rev-parse HEAD >/dev/null 2>&1; then
    tag=$(git -C "$root" rev-parse --short=12 HEAD)
    [ -z "$(git -C "$root" status --porcelain)" ] || say "WARNING: uncommitted changes are NOT in the image (git archive HEAD)"
    ctx=$(mktemp -d "$H/build.XXXXXX"); git -C "$root" archive --format=tar HEAD | tar -x -C "$ctx"
  else
    tag=$(cat "$root/.commit" 2>/dev/null || echo src); ctx=$root
  fi
  say "building images $P-{control,kasdecide,gateway,keycloak}:$tag for $(docker info --format '{{.Architecture}}')"
  for t in control kasdecide gateway tools; do docker build -q --target "$t" -t "$P-$t:$tag" -f "$ctx/deploy/pilot/docker/Dockerfile" "$ctx" >/dev/null; done
  docker build -q -t "$P-keycloak:$tag" -f "$ctx/deploy/pilot/docker/Dockerfile.keycloak" "$ctx/deploy/pilot/docker" >/dev/null
  [ "$ctx" = "$root" ] || rm -rf "$ctx"
  mkdir -p "$R"; echo "$tag" >"$R/tag"; say "built $tag"
}

# ---------------------------------------------------------------- render + load
w() { mkdir -p "$(dirname "$1")"; cat >"$1"; chmod 600 "$1"; }
vol() { # service files... (from $S, same relative name)
  local d="$R/vol/$1"; shift; rm -rf "$d"; mkdir -p "$d"
  for f in "$@"; do
    case $f in worm-*|objects.cred) [ -s "$S/$f" ] || continue ;; esac # B2 keys: created by the owner (anchor keys after db-init)
    cp "$S/$f" "$d/$(basename "$f")"
  done
}
bundle() { # public roots (+ the internal CA for OpenBao, + the local-proof CA) for SSL_CERT_FILE
  local sys
  for sys in /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem; do [ -s "$sys" ] && break; done
  { cat "$sys"; cat "$S/tls/ca.pem"; [ -z "${PILOT_EXTRA_CA_FILE:-}" ] || cat "$PILOT_EXTRA_CA_FILE"; } >"$1"
}
anchor_env() { # prefix role creds
  cat <<E
${1}ENV=prod
${1}ROLLBACK_ANCHOR=worm
${1}LEDGER_ID=$(lid)
${1}ANCHOR_WORM_ENDPOINT=$PILOT_WORM_ENDPOINT
${1}ANCHOR_WORM_REGION=$PILOT_WORM_REGION
${1}ANCHOR_WORM_BUCKET=$PILOT_WORM_BUCKET
${1}ANCHOR_WORM_PREFIX=$PILOT_WORM_BASE/$(lid)/
${1}ANCHOR_WORM_CREDENTIALS_FILE=/s/$3
${1}ANCHOR_PUBLIC_KEY=$(anchor_pub)
${1}ANCHOR_MAX_AGE=5m
${1}ANCHOR_REFRESH=15s
${1}ANCHOR_TIMEOUT=30s
E
  [ "$2" = writer ] && cat <<E
${1}ANCHOR_SIGNER=openbao-transit
${1}ANCHOR_SIGNER_KEY_REF=bb-anchor
${1}ANCHOR_BAO_ADDR=https://openbao:8200
${1}ANCHOR_BAO_TOKEN_FILE=/s/bao-signer.token
${1}ANCHOR_INTERVAL=60s
${1}ANCHOR_WATCH=2s
${1}ANCHOR_WRITE_TIMEOUT=2m
${1}ANCHOR_RETAIN=720h
E
  return 0
}
cmd_render() {
  need_owner_files
  mkdir -p "$R"; chmod 700 "$R"
  local L; L=$(lid)
  # openbao
  vol openbao tls/openbao.pem tls/openbao-key.pem tls/ca.pem
  cat >"$R/vol/openbao/openbao.hcl" <<E
ui = false
max_lease_ttl = "8760h"
storage "raft" {
  path = "/openbao/data"
  node_id = "bbpilot-1"
}
cluster_addr = "https://openbao:8201"
listener "tcp" {
  address = "0.0.0.0:8200"
  tls_cert_file = "/s/openbao.pem"
  tls_key_file = "/s/openbao-key.pem"
  tls_min_version = "tls12"
  # root generation: closed, except in a recovery window (PILOT_BAO_GENERATE_ROOT=1 ship.sh bao-restart)
  disable_unauthed_generate_root_endpoints = $([ "$BAO_WINDOW" = 1 ] && echo false || echo true)
}
api_addr = "https://openbao:8200"
E
  # keycloak (prod mode; DB on the main Supabase project, own role + database)
  vol keycloak tls/keycloak.pem tls/keycloak-key.pem supabase-ca.pem
  (umask 077; printf 'db-password=%s\nbootstrap-admin-password=%s\n' "$(pw bb_keycloak)" "$(pw kc-admin)" >"$R/vol/keycloak/keycloak.conf")
  w "$R/keycloak.env" <<E
KC_HOSTNAME=https://$PILOT_HOST/auth
KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true
KC_PROXY_HEADERS=xforwarded
KC_PROXY_TRUSTED_ADDRESSES=$(proxy_addr)
KC_HTTPS_PORT=8443
KC_HTTPS_CERTIFICATE_FILE=/s/keycloak.pem
KC_HTTPS_CERTIFICATE_KEY_FILE=/s/keycloak-key.pem
KC_HTTP_ENABLED=false
KC_CACHE=local
KC_DB_URL=jdbc:postgresql://$PILOT_MAIN_DB_HOST:$PILOT_MAIN_DB_PORT/bb_keycloak?sslmode=verify-full&sslrootcert=/s/supabase-ca.pem
KC_DB_USERNAME=bb_keycloak$PILOT_MAIN_DB_USER_SUFFIX
KC_BOOTSTRAP_ADMIN_USERNAME=bb-pilot-admin
KC_CONFIG_FILE=/s/keycloak.conf
JAVA_OPTS_APPEND=-Xms128m -Xmx600m
E
  # kasdecide: key release + device admin; anchor READER
  vol kasdecide tls/kasdecide.pem tls/kasdecide-key.pem tls/ca.pem supabase-ca.pem worm-reader.cred scope.key ledger-state.key
  bundle "$R/vol/kasdecide/ca-bundle.pem"; pgpass "$R/vol/kasdecide/pgpass" main bb_app blackbox ledger bb_lgw bb_ledger
  { cat <<E
BBKD_LISTEN=0.0.0.0:8443
BBKD_PUBLIC_LISTEN=0.0.0.0:8444
BBKD_TLS_CERT=/s/kasdecide.pem
BBKD_TLS_KEY=/s/kasdecide-key.pem
BBKD_CA=/s/ca.pem
SSL_CERT_FILE=/s/ca-bundle.pem
BBKD_APP_DSN=$(dsn main bb_app - blackbox)
BBKD_LEDGER_DSN=$(dsn ledger bb_lgw - bb_ledger)
BBKD_LEDGER_STATE_KEY_FILE=/s/ledger-state.key
BBKD_SCOPE_KEY_FILE=/s/scope.key
BBKD_IDP_ISSUER=$ISSUER
BBKD_IDP_JWKS=https://keycloak:8443/auth/realms/blackbox/protocol/openid-connect/certs
BBKD_IDP_AUDIENCE=bb-gateway
BBKD_IDP_CLIENTS=bb-desktop
BBKD_ADMIN_IDP_CLIENTS=bb-portal
BBKD_ADMIN_IDP_AUDIENCE=bb-control
BBKD_GATEWAY_URL=https://$PILOT_KAS_HOST
BBKD_CAP_ISSUER=https://kasdecide:8444
BBKD_KAS_AUDIENCE=bb-kas
BBKD_DEVICE_BINDING=required
E
    anchor_env BBKD_ reader worm-reader.cred; } | w "$R/kasdecide.env"
  # reconciler: owner pool; the ONLY checkpoint writer (B2 runtime key + OpenBao signer token)
  vol reconciler supabase-ca.pem worm-runtime.cred scope.key ledger.key
  pgpass "$R/vol/reconciler/pgpass" main bb_owner blackbox ledger bb_lgw bb_ledger
  [ -s "$S/bao-signer.token" ] && cp "$S/bao-signer.token" "$R/vol/reconciler/"
  bundle "$R/vol/reconciler/ca-bundle.pem"
  { cat <<E
SSL_CERT_FILE=/s/ca-bundle.pem
BBKD_OWNER_DSN=$(dsn main bb_owner - blackbox)
BBKD_LEDGER_DSN=$(dsn ledger bb_lgw - bb_ledger)
BBKD_LEDGER_KEY_FILE=/s/ledger.key
BBKD_SCOPE_KEY_FILE=/s/scope.key
BBKD_RECONCILE_EVERY=5
E
    anchor_env BBKD_ writer worm-runtime.cred; } | w "$R/reconciler.env"
  # control: Data Pool API + web app; anchor READER; device relay to kasdecide (admin mTLS identity)
  vol control supabase-ca.pem scope.key ledger-state.key worm-reader.cred objects.cred tls/ca.pem tls/admin-client.pem tls/admin-client-key.pem
  bundle "$R/vol/control/ca-bundle.pem"; pgpass "$R/vol/control/pgpass" main bb_app blackbox ledger bb_lgw bb_ledger
  { cat <<E
BLACKBOX_ENV=prod
SSL_CERT_FILE=/s/ca-bundle.pem
BLACKBOX_LISTEN_ADDR=0.0.0.0:8080
BLACKBOX_OPS_LISTEN_ADDR=127.0.0.1:8081
BLACKBOX_DATAPOOL=enabled
BLACKBOX_PG_DSN=$(dsn main bb_app - blackbox)
BLACKBOX_LEDGER_DSN=$(dsn ledger bb_lgw - bb_ledger)
BLACKBOX_SCOPE_KEY_FILE=/s/scope.key
BLACKBOX_LEDGER_STATE_KEY_FILE=/s/ledger-state.key
BLACKBOX_OIDC_ISSUER=$ISSUER
BLACKBOX_OIDC_AUDIENCE=bb-control
BLACKBOX_OIDC_ALLOWED_AZP=bb-portal,bb-desktop
BLACKBOX_DPOP=required
BLACKBOX_PUBLIC_URL=https://$PILOT_HOST
BLACKBOX_TRUSTED_PROXY_CIDRS=$(proxy_addr)/32
BLACKBOX_REDEEM_STEPUP_AMR=otp
BLACKBOX_REDEEM_STEPUP_MAX_AGE=15m
BLACKBOX_WEB_DIR=/bb/web
BLACKBOX_WEB_OIDC_CLIENT_ID=bb-portal
BLACKBOX_DEVICE_ADMIN_URL=https://kasdecide:8443
BLACKBOX_DEVICE_ADMIN_HTU_BASE=https://$PILOT_KAS_HOST
BLACKBOX_DEVICE_ADMIN_CA_FILE=/s/ca.pem
BLACKBOX_DEVICE_ADMIN_CERT_FILE=/s/admin-client.pem
BLACKBOX_DEVICE_ADMIN_KEY_FILE=/s/admin-client-key.pem
BLACKBOX_OBJECT_STORE_ENDPOINT=$PILOT_OBJECT_ENDPOINT
BLACKBOX_OBJECT_STORE_REGION=$PILOT_OBJECT_REGION
BLACKBOX_OBJECT_STORE_BUCKET=$PILOT_OBJECT_BUCKET
BLACKBOX_OBJECT_STORE_CREDENTIALS_FILE=/s/objects.cred
BLACKBOX_TDF_KAS_URLS=https://$PILOT_KAS_HOST
BLACKBOX_UPLOAD_CLIENTS=bb-desktop
BLACKBOX_UPLOAD_TMP_DIR=/spool
E
    anchor_env BLACKBOX_ reader worm-reader.cred; } | w "$R/control.env"
  # gateway + platform (same network namespace)
  vol gateway tls/gateway.pem tls/gateway-key.pem tls/gateway-client.pem tls/gateway-client-key.pem tls/ca.pem
  w "$R/gateway.env" <<E
BBKASGW_LISTEN=0.0.0.0:8443
BBKASGW_PUBLIC_URL=https://$PILOT_KAS_HOST
BBKASGW_UPSTREAM=https://127.0.0.1:8080
BBKASGW_TLS_CERT=/s/gateway.pem
BBKASGW_TLS_KEY=/s/gateway-key.pem
BBKASGW_CA=/s/ca.pem
BBKASGW_CONTROL_URL=https://kasdecide:8443
BBKASGW_CONTROL_CERT=/s/gateway-client.pem
BBKASGW_CONTROL_KEY=/s/gateway-client-key.pem
BBKASGW_IDP_ISSUER=$ISSUER
BBKASGW_IDP_JWKS=https://keycloak:8443/auth/realms/blackbox/protocol/openid-connect/certs
BBKASGW_IDP_AUDIENCE=bb-gateway
BBKASGW_KAS_AUDIENCE=bb-kas
BBKASGW_CAP_ISSUER=https://kasdecide:8444
BBKASGW_CAP_JWKS=https://kasdecide:8444/v1/kas/jwks
BBKASGW_AUDIT_LOG=/state/gateway-audit.jsonl
E
  vol platform tls/kas.pem tls/kas-key.pem tls/ca.pem supabase-ca.pem kas/kas-r1-private.pem kas/kas-r1-public.pem
  # the password is read by awk from a file descriptor (never an argument)
  sed -e "s|__DB_HOST__|$PILOT_MAIN_DB_HOST|" -e "s|__DB_PORT__|$PILOT_MAIN_DB_PORT|" -e "s|__DB_USER__|bb_opentdf$PILOT_MAIN_DB_USER_SUFFIX|" \
      -e "s|__KAS_URL__|https://$PILOT_KAS_HOST|" "$HERE/opentdf.yaml" |
    awk 'NR == FNR { pw = $0; next } { sub(/__DB_PASSWORD__/, pw); print }' <(pw bb_opentdf; echo) - >"$R/vol/platform/opentdf.yaml"
  w "$R/platform.env" <<E
SSL_CERT_FILE=/s/ca.pem
PGSSLROOTCERT=/s/supabase-ca.pem
E
  # one-off administration (migrations, ledger, anchor bootstrap, tenants): never a running service
  # the tools container (OpenTDF policy) gets the public trust bundle only; its client secret comes via --env-file
  mkdir -p "$R/vol/tools"; bundle "$R/vol/tools/ca-bundle.pem"
  vol admin supabase-ca.pem scope.key ledger.key ledger-state.key worm-runtime.cred
  [ -s "$S/worm-bootstrap.cred" ] && cp "$S/worm-bootstrap.cred" "$R/vol/admin/"
  [ -s "$S/bao-signer.token" ] && cp "$S/bao-signer.token" "$R/vol/admin/"
  bundle "$R/vol/admin/ca-bundle.pem"
  pgpass "$R/vol/admin/pgpass" main bb_owner blackbox ledger bb_lgown bb_ledger ledger bb_lgw bb_ledger
  w "$R/admin.env" <<E
BLACKBOX_ENV=prod
SSL_CERT_FILE=/s/ca-bundle.pem
BLACKBOX_PG_OWNER_DSN=$(dsn main bb_owner - blackbox)
BLACKBOX_APP_ROLE=bb_app
BLACKBOX_LEDGER_OWNER_DSN=$(dsn ledger bb_lgown - bb_ledger)
BLACKBOX_LEDGER_DSN=$(dsn ledger bb_lgw - bb_ledger)
BLACKBOX_LEDGER_WRITER_ROLE=bb_lgw
BLACKBOX_SCOPE_KEY_FILE=/s/scope.key
BLACKBOX_LEDGER_KEY_FILE=/s/ledger.key
BLACKBOX_LEDGER_STATE_KEY_FILE=/s/ledger-state.key
BLACKBOX_MEMBER_ISSUER=$ISSUER
E
  chmod -R go-rwx "$R"
  mkdir -p "$H/public"; chmod 755 "$H/public"; cp "$S/tls/ca.pem" "$H/public/internal-ca.pem"; chmod 644 "$H/public/internal-ca.pem"
  # what a Desktop user needs (ca_file: the CA bundle that pins the public names; with Let's Encrypt, ISRG Root X1 + X2)
  jq -n --arg h "$PILOT_HOST" --arg k "$PILOT_KAS_HOST" --arg i "$ISSUER" '{control_url:("https://"+$h), gateway_url:("https://"+$k),
    auth_endpoint:($i+"/protocol/openid-connect/auth"), token_endpoint:($i+"/protocol/openid-connect/token"), client_id:"bb-desktop",
    ca_file:"/ABSOLUTE/PATH/TO/letsencrypt-roots.pem"}' >"$H/public/desktop-settings.json"; chmod 644 "$H/public/desktop-settings.json"
  say "rendered $R (ledger ${L})"
}
# Each volume: replaced completely, owned by the service's uid, files 0400.
load_one() { # service uid
  docker volume create "$P-sec-$1" >/dev/null
  tar -C "$R/vol/$1" -cf - . | docker run --rm -i --network none -v "$P-sec-$1:/s" "$ALPINE" \
    sh -c "find /s -mindepth 1 -delete && tar -x -C /s && chown -R $2:$2 /s && chmod 0500 /s && find /s -type f -exec chmod 0400 {} +"
}
state_vol() { # name uid: a writable state volume owned by the service's uid
  docker volume create "$P-$1" >/dev/null
  docker run --rm --network none -v "$P-$1:/d" "$ALPINE" sh -c "chown $2:$2 /d && chmod 0700 /d"
}
cmd_load() {
  state_vol gw-state 65532; state_vol upload-spool 65532; state_vol admin-audit 65532
  load_one openbao 100; load_one keycloak 1000; load_one kasdecide 65532; load_one reconciler 65532
  load_one control 65532; load_one gateway 65532; load_one platform 65532; load_one admin 65532; load_one tools 65532
  say "secret volumes loaded"
}

# ---------------------------------------------------------------- OpenBao
bao() { BAO_TOKEN="${BAO_TOKEN:-}" docker exec -i -e BAO_TOKEN "$P-openbao" bao "$@"; }
openbao_only() { # volume for OpenBao alone (it is needed before the ledger exists)
  mkdir -p "$R/vol"; chmod 700 "$R"
  local L=x; [ -s "$R/ledger.id" ] || { echo 00000000-0000-4000-8000-000000000000 >"$R/ledger.id"; L=tmp; }
  [ -s "$R/anchor.pub" ] || { echo pending >"$R/anchor.pub"; L="$L+pub"; }
  cmd_render >/dev/null; load_one openbao 100
  docker volume create "$P-openbao-data" >/dev/null
  docker run --rm --network none -v "$P-openbao-data:/d" "$ALPINE" sh -c 'chown 100:1000 /d && chmod 0700 /d'
  case $L in *tmp*) rm -f "$R/ledger.id";; esac; case $L in *pub*) rm -f "$R/anchor.pub";; esac
}
cmd_unseal() {
  local k; k=$(jq -r '.unseal_keys_b64[0]' "$S/bao-init.json")
  bao status >/dev/null 2>&1 && { say "OpenBao unsealed"; return 0; }
  printf '%s' "$k" | bao write -format=json sys/unseal key=- >/dev/null || true
  for _ in $(seq 20); do bao status >/dev/null 2>&1 && { say "OpenBao unsealed"; return 0; }; sleep 1; done
  bao status >&2 || true; die "OpenBao still sealed"
}
cmd_bao_init() {
  need_owner_files
  net; openbao_only
  "${DC[@]}" up -d openbao
  local rc; for _ in $(seq 30); do rc=0; bao status >/dev/null 2>&1 || rc=$?; [ $rc = 0 ] || [ $rc = 2 ] && break; sleep 1; done
  if [ ! -s "$S/bao-init.json" ]; then
    bao operator init -key-shares=1 -key-threshold=1 -format=json >"$S/bao-init.json"; chmod 600 "$S/bao-init.json"
    say "OpenBao initialised: $S/bao-init.json holds the unseal key (it STAYS on this host for unseal at boot; keep an encrypted backup copy elsewhere)."
  fi
  cmd_unseal
  export BAO_TOKEN; BAO_TOKEN=$(jq -r .root_token "$S/bao-init.json")
  [ "$BAO_TOKEN" != null ] || die "the root token was revoked after setup; regenerate one (bao operator generate-root) to change OpenBao"
  bao secrets list -format=json | jq -e '."transit/"' >/dev/null || bao secrets enable transit >/dev/null
  bao read transit/keys/bb-anchor >/dev/null 2>&1 || bao write -f transit/keys/bb-anchor type=ed25519 exportable=false >/dev/null
  printf 'path "transit/sign/bb-anchor" { capabilities = ["update"] }\npath "auth/token/renew-self" { capabilities = ["update"] }\npath "auth/token/lookup-self" { capabilities = ["read"] }\n' |
    bao policy write bb-anchor-signer - >/dev/null
  if [ ! -s "$S/bao-signer.token" ]; then
    bao token create -orphan -no-default-policy -policy=bb-anchor-signer -period=768h -format=json | jq -r .auth.client_token >"$S/bao-signer.token"
    chmod 600 "$S/bao-signer.token"
  fi
  local raw; raw=$(bao read -format=json transit/keys/bb-anchor | jq -r '.data.keys["1"].public_key')
  { printf '302a300506032b6570032100' | xxd -r -p; printf '%s' "$raw" | base64 -d; } | base64 | tr -d '\n' >"$R/anchor.pub"
  say "transit key bb-anchor (ed25519, not exportable); signer token can ONLY sign with it (periodic 32 days: ship.sh renew-signer weekly)"
  say "anchor public key pinned in $R/anchor.pub"
  bao token revoke -self >/dev/null || die "revoking the root token FAILED: revoke it by hand (bao token revoke) before going on"
  bao token lookup >/dev/null 2>&1 && die "the root token still answers after revoke -self: revoke it by hand"
  BAO_TOKEN=
  jq '.root_token = null' "$S/bao-init.json" >"$S/bao-init.json.tmp" || die "could not rewrite $S/bao-init.json"
  mv "$S/bao-init.json.tmp" "$S/bao-init.json" || die "could not replace $S/bao-init.json"
  chmod 600 "$S/bao-init.json"; say "root token revoked (and verified: it no longer answers)"
}

# ---------------------------------------------------------------- databases
psql_on() { # main|ledger  (SQL on stdin; psql variables as extra args)
  local host port sfx admin pwf
  if [ "$1" = main ]; then host=$PILOT_MAIN_DB_HOST port=$PILOT_MAIN_DB_PORT sfx=$PILOT_MAIN_DB_USER_SUFFIX admin=$PILOT_MAIN_DB_ADMIN pwf=main-admin.pw
  else host=$PILOT_LEDGER_DB_HOST port=$PILOT_LEDGER_DB_PORT sfx=$PILOT_LEDGER_DB_USER_SUFFIX admin=$PILOT_LEDGER_DB_ADMIN pwf=ledger-admin.pw; fi
  shift
  docker run --rm -i --network "$P-net" --env-file <(printf 'PGPASSWORD=%s\n' "$(sec "$pwf")") -e CA_PEM="$(cat "$S/supabase-ca.pem")" "$PSQL" sh -c \
    'printf "%s\n" "$CA_PEM" >/tmp/ca.pem; exec psql -X -qAt -v ON_ERROR_STOP=1 "$@" -f -' sh \
    "host=$host port=$port dbname=postgres user=$admin$sfx sslmode=verify-full sslrootcert=/tmp/ca.pem" "$@"
}
# Roles are created by the admin identity, which then becomes a MEMBER of each (PostgreSQL 16+ needs it for
# CREATE DATABASE ... OWNER). Runtime roles: NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE, own password.
ROLE_SQL='SELECT format($f$CREATE ROLE %I LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION$f$, :'"'"'r'"'"') WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = :'"'"'r'"'"') \gexec
ALTER ROLE :"r" WITH LOGIN PASSWORD :'"'"'p'"'"';
SELECT (format($f$REFUSED: role %s is SUPERUSER, BYPASSRLS, CREATEDB, CREATEROLE or REPLICATION$f$, rolname))::int FROM pg_roles
 WHERE rolname = :'"'"'r'"'"' AND (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication);
SELECT current_setting($s$server_version_num$s$)::int >= 160000 AS pg16 \gset
\if :pg16
GRANT :"r" TO CURRENT_USER WITH INHERIT FALSE, SET TRUE;
\else
GRANT :"r" TO CURRENT_USER;
\endif
'
DB_SQL='SELECT format($f$CREATE DATABASE %I OWNER %I$f$, :'"'"'d'"'"', :'"'"'r'"'"') WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = :'"'"'d'"'"') \gexec
SET ROLE :"r";
SELECT format($f$REVOKE ALL ON DATABASE %I FROM PUBLIC$f$, :'"'"'d'"'"') \gexec
RESET ROLE;
'
role_db() { # main|ledger role [db]
  { printf "\\set p '%s'\n" "$(pw "$2")"; printf '%s' "$ROLE_SQL"; } | psql_on "$1" -v r="$2" # password on stdin, never argv
  [ -z "${3:-}" ] || printf '%s' "$DB_SQL" | psql_on "$1" -v r="$2" -v d="$3"
}
admin_run() { # docker-run args... image command  (one-off container with the admin volume)
  docker run --rm --network "$P-net" --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    -v "$P-sec-admin:/s:ro" --env-file "$R/admin.env" "$@"
}
cmd_db_init() {
  need_owner_files
  net
  say "main project: roles bb_owner, bb_app, bb_keycloak, bb_opentdf; databases blackbox, bb_keycloak, bb_opentdf"
  role_db main bb_owner blackbox; role_db main bb_app; role_db main bb_keycloak bb_keycloak; role_db main bb_opentdf bb_opentdf
  printf 'SET ROLE bb_owner;\nGRANT CONNECT ON DATABASE blackbox TO bb_app;\n' | psql_on main
  say "ledger project: roles bb_lgown, bb_lgw; database bb_ledger"
  role_db ledger bb_lgown bb_ledger; role_db ledger bb_lgw
  printf 'SET ROLE bb_lgown;\nGRANT CONNECT ON DATABASE bb_ledger TO bb_lgw;\n' | psql_on ledger
  # admin volume without ledger id/anchor yet
  local tmp=0; [ -s "$R/ledger.id" ] || { echo 00000000-0000-4000-8000-000000000000 >"$R/ledger.id"; tmp=1; }
  local tp=0; [ -s "$R/anchor.pub" ] || { echo pending >"$R/anchor.pub"; tp=1; }
  cmd_render >/dev/null; load_one admin 65532
  [ $tmp = 1 ] && rm -f "$R/ledger.id"; [ $tp = 1 ] && rm -f "$R/anchor.pub"
  say "ledger schema + keys (control ledger-init as bb_lgown)"
  admin_run "$P-control:$PILOT_TAG" ledger-init 2>&1 | tee "$R/ledger-init.log" | tail -2
  local id; id=$(grep -o '"ledger_id":"[0-9a-f-]*"' "$R/ledger-init.log" | tail -1 | cut -d'"' -f4)
  [ -n "$id" ] || die "ledger-init did not report a ledger id ($R/ledger-init.log)"
  echo "$id" >"$R/ledger.id"
  say "main schema migrations (control migrate as bb_owner, NOSUPERUSER NOBYPASSRLS)"
  admin_run "$P-control:$PILOT_TAG" migrate 2>&1 | tail -2
  say "ledger id $id"
}

# ---------------------------------------------------------------- anchor bootstrap (one-time human action)
cmd_anchor_bootstrap() {
  sec worm-bootstrap.cred >/dev/null; sec bao-signer.token >/dev/null; sec worm-runtime.cred >/dev/null; sec worm-reader.cred >/dev/null
  cmd_render >/dev/null; load_one admin 65532
  local head
  head=$(printf 'SELECT coalesce((SELECT encode(hash, $$hex$$) FROM entries ORDER BY seq DESC LIMIT 1), $$empty$$);\n' |
    psql_on_ledger_lgw)
  say "ledger $(lid): head = $head (entries: $(printf 'SELECT count(*) FROM entries;\n' | psql_on_ledger_lgw))"
  printf '[pilot] type the head to approve the FIRST checkpoint over it: '; local typed; read -r typed
  [ "$typed" = "$head" ] || die "not approved"
  docker run --rm --network "$P-net" --read-only --cap-drop ALL --security-opt no-new-privileges:true -v "$P-sec-admin:/s:ro" \
    --env-file <(anchor_env BBKD_ writer worm-bootstrap.cred; printf 'SSL_CERT_FILE=/s/ca-bundle.pem\nBBKD_LEDGER_DSN=%s\nBBKD_LEDGER_KEY_FILE=%s\nBBKD_ANCHOR_BOOTSTRAP_HEAD=%s\n' \
      "$(dsn ledger bb_lgw - bb_ledger)" /s/ledger.key "$head") \
    "$P-kasdecide:$PILOT_TAG" anchor-bootstrap
  say "first checkpoint written. Delete the bootstrap B2 key now (RUNBOOK-he.md) and remove $S/worm-bootstrap.cred"
}
psql_on_ledger_lgw() { # read-only queries on the ledger as the writer role (no admin password needed)
  docker run --rm -i --network "$P-net" --env-file <(printf 'PGPASSWORD=%s\n' "$(pw bb_lgw)") -e CA_PEM="$(cat "$S/supabase-ca.pem")" "$PSQL" sh -c \
    'printf "%s\n" "$CA_PEM" >/tmp/ca.pem; exec psql -X -qAt -v ON_ERROR_STOP=1 "$1" -f -' sh \
    "host=$PILOT_LEDGER_DB_HOST port=$PILOT_LEDGER_DB_PORT dbname=bb_ledger user=bb_lgw$PILOT_LEDGER_DB_USER_SUFFIX sslmode=verify-full sslrootcert=/tmp/ca.pem"
}

# ---------------------------------------------------------------- run
cmd_up() {
  sec worm-runtime.cred >/dev/null; sec worm-reader.cred >/dev/null; sec objects.cred >/dev/null
  net; cmd_render; cmd_load
  "${DC[@]}" up -d openbao; sleep 2; cmd_unseal
  "${DC[@]}" up -d --force-recreate keycloak kasdecide reconciler control gateway
  "${DC[@]}" up -d --force-recreate platform
  say "waiting for Keycloak (its first start creates its schema: minutes)"
  local i
  for i in $(seq 120); do kc_up && break; sleep 5; done
  kc_up || die "Keycloak not reachable on $PILOT_BIND_IP:$PILOT_PORT_IDP (docker logs $P-keycloak)"
  cmd_kc_realm # idempotent
  say "waiting for control readiness (databases, ledger reconciled, rollback anchor)"
  for i in $(seq 60); do ready >/dev/null 2>&1 && break; sleep 5; done
  ready; echo
}
kc_up() { curl -fs -o /dev/null --max-time 5 --cacert "$S/tls/ca.pem" --resolve "keycloak:$PILOT_PORT_IDP:$PILOT_BIND_IP" "https://keycloak:$PILOT_PORT_IDP/auth/realms/master"; }
ready() { # control /readyz (database, ledger, authz, rollback anchor) from inside its own network namespace
  docker run --rm --network "container:$P-control" "$CURL" -fsS --max-time 5 http://127.0.0.1:8081/readyz
}
# The signer token is periodic (32 days): renewing it (weekly, cron) keeps it alive; smoke warns below 7 days.
cmd_renew_signer() {
  BAO_TOKEN=$(sec bao-signer.token) bao token renew >/dev/null || die "signer token renewal FAILED (expired or OpenBao sealed?)"
  say "signer token renewed: ttl $(signer_ttl)s"
}
# Recovery: the signer token expired (missed renewals) or was lost/revoked. The operator makes a root token with
# `bao operator generate-root` (unseal key; RUNBOOK-he.md) into a 0600 file; this creates a new periodic signer
# token with the same policy, swaps it in atomically, reloads the reconciler, then revokes that root token.
cmd_rotate_signer() {
  local rf=${PILOT_ROOT_TOKEN_FILE:?set PILOT_ROOT_TOKEN_FILE to the 0600 file holding the generate-root token}
  [ -f "$rf" ] && [ ! -L "$rf" ] || die "$rf is not a regular file"
  local mode; mode=$(stat -c %a "$rf" 2>/dev/null || stat -f %Lp "$rf")
  [ "$mode" = 600 ] || [ "$mode" = 400 ] || die "$rf must be mode 0600 (is $mode)"
  [ -O "$rf" ] || die "$rf must be owned by $(id -un)"
  cmd_unseal
  export BAO_TOKEN; BAO_TOKEN=$(tr -d '\n' <"$rf")
  bao token lookup >/dev/null 2>&1 || die "the token in $rf does not answer (expired, revoked or not a root token)"
  printf 'path "transit/sign/bb-anchor" { capabilities = ["update"] }\npath "auth/token/renew-self" { capabilities = ["update"] }\npath "auth/token/lookup-self" { capabilities = ["read"] }\n' |
    bao policy write bb-anchor-signer - >/dev/null || die "writing the signer policy FAILED"
  local new; new=$(bao token create -orphan -no-default-policy -policy=bb-anchor-signer -period=768h -format=json | jq -r .auth.client_token)
  [ -n "$new" ] && [ "$new" != null ] || die "creating the signer token FAILED"
  (umask 077; printf '%s' "$new" >"$S/bao-signer.token.new") || die "writing the new token FAILED"
  ROT_RF=$rf ROT_DONE=0
  trap 'if [ "$ROT_DONE" != 1 ]; then
          printf "[pilot] root token in %s is still VALID: revoke it (bao token revoke)\n" "$ROT_RF" >&2
          if [ -s "$S/bao-signer.token.new" ]; then printf "[pilot] new signer token: %s (not installed)\n" "$S/bao-signer.token.new" >&2
          else printf "[pilot] new signer token: installed in %s\n" "$S/bao-signer.token" >&2; fi
        fi; bao_close' EXIT
  if [ -s "$S/bao-signer.token" ]; then # the old one, if it still answers, must not stay valid
    sec bao-signer.token | bao write auth/token/revoke token=- >/dev/null 2>&1 || say "old signer token: revoke not accepted (already expired/revoked?)"
    if BAO_TOKEN=$(sec bao-signer.token) bao token lookup >/dev/null 2>&1; then
      say "WARNING: the OLD signer token still answers after the revoke: revoke it by hand"
    fi
  fi
  mv -f "$S/bao-signer.token.new" "$S/bao-signer.token" || die "replacing $S/bao-signer.token FAILED"
  say "new signer token in place (ttl $(signer_ttl)s)"
  cmd_render >/dev/null; load_one reconciler 65532; load_one admin 65532
  "${DC[@]}" up -d --force-recreate reconciler >/dev/null 2>&1 || die "restarting the reconciler FAILED"
  say "reconciler restarted with the new token"
  bao token revoke -self >/dev/null || die "revoking the root token FAILED: revoke it by hand now"
  bao token lookup >/dev/null 2>&1 && die "the root token still answers after revoke -self: revoke it by hand now"
  BAO_TOKEN=; ROT_DONE=1
  say "root token revoked (verified). Delete $rf."
}
# Root token for a recovery (rotate-signer): sys/generate-root with the unseal key (from bao-init.json, on this
# host), a server-generated OTP, decoded here; written to the 0600 file PILOT_ROOT_TOKEN_FILE. Needs the window
# opened by PILOT_BAO_GENERATE_ROOT=1 bao-restart. Nothing secret in any argv: bodies via stdin, decode in python.
cmd_generate_root() {
  local f=${PILOT_ROOT_TOKEN_FILE:?set PILOT_ROOT_TOKEN_FILE to the file to create (0600)}
  [ ! -e "$f" ] || die "$f exists"
  trap 'bao_close' EXIT # the window never stays open after this command, success or not
  # only the (public) internal CA certificate goes into the curl container, never the OpenBao volume
  local c=(docker run --rm -i --network "container:$P-openbao" -e CA="$(cat "$S/tls/ca.pem")" --entrypoint sh "$CURL" -c
    'printf "%s\n" "$CA" >/tmp/ca.pem; exec curl -sS --fail-with-body --cacert /tmp/ca.pem "$@"' sh)
  local u=https://127.0.0.1:8200/v1/sys/generate-root
  "${c[@]}" -X DELETE "$u/attempt" >/dev/null 2>&1 || true # cancel a stale attempt
  local st; st=$(printf '{}' | "${c[@]}" -X PUT --data-binary @- "$u/attempt") || die "starting root generation FAILED (window closed? PILOT_BAO_GENERATE_ROOT=1 ship.sh bao-restart): $st"
  local nonce; nonce=$(jq -r .nonce <<<"$st")
  local up; up=$(jq -nc --arg n "$nonce" --rawfile k <(jq -j '.unseal_keys_b64[0]' "$S/bao-init.json") '{nonce:$n,key:$k}' |
    "${c[@]}" -X PUT --data-binary @- "$u/update") || die "root generation update FAILED"
  jq -e .complete <<<"$up" >/dev/null || die "root generation not complete"
  if ! (umask 077; set -C; { jq -r .encoded_token <<<"$up"; jq -r .otp <<<"$st"; } | python3 -I -c '
import base64, sys
enc, otp = sys.stdin.read().split()
raw = base64.b64decode(enc + "=" * (-len(enc) % 4))
sys.stdout.write(bytes(a ^ b for a, b in zip(raw, otp.encode())).decode())' >"$f") || [ ! -s "$f" ]; then
    [ -e "$f" ] && [ ! -s "$f" ] && rm -f "$f"
    die "decoding the root token FAILED"
  fi
  say "root token written to $f (0600). Next: PILOT_ROOT_TOKEN_FILE=$f ship.sh rotate-signer"
}
# Unauthenticated probe of the root-generation endpoint from this network: 200 = window OPEN.
gr_probe() { docker run --rm --network "$P-net" -e CA="$(cat "$S/tls/ca.pem")" --entrypoint sh "$CURL" -c \
  'printf "%s\n" "$CA" >/tmp/ca.pem; exec curl -s -o /dev/null -w "%{http_code}" --max-time 10 --cacert /tmp/ca.pem https://openbao:8200/v1/sys/generate-root/attempt'; }
bao_close() { # restart OpenBao with the window closed, unless it already is
  [ "$(gr_probe 2>/dev/null)" = 200 ] || return 0
  BAO_WINDOW=0; cmd_bao_restart
  [ "$(gr_probe 2>/dev/null)" != 200 ] || die "root generation is STILL OPEN: run ship.sh bao-restart now"
}
cmd_bao_restart() {
  cmd_render >/dev/null; load_one openbao 100
  "${DC[@]}" up -d --force-recreate openbao >/dev/null 2>&1 || die "restarting OpenBao FAILED"
  local rc; for _ in $(seq 30); do rc=0; bao status >/dev/null 2>&1 || rc=$?; [ $rc = 0 ] || [ $rc = 2 ] && break; sleep 1; done
  cmd_unseal
  say "OpenBao restarted; root generation $([ "$BAO_WINDOW" = 1 ] && echo "OPEN (close it: ship.sh bao-restart)" || echo closed)"
}
signer_ttl() { BAO_TOKEN=$(sec bao-signer.token) bao token lookup -format=json | jq -r .data.ttl; }
cmd_down() { "${DC[@]}" stop; say "stopped (volumes and secrets kept)"; }
cmd_status() { "${DC[@]}" ps; ready && echo; }

# ---------------------------------------------------------------- Keycloak
kc() { # method path [json]  admin REST on the loopback port (never through Caddy). No secret ever in argv:
  # the password, the bearer token and request bodies go through /dev/fd (process substitution).
  local m=$1 p=$2 u="https://keycloak:$PILOT_PORT_IDP/auth"
  local c=(-sS --cacert "$S/tls/ca.pem" --resolve "keycloak:$PILOT_PORT_IDP:$PILOT_BIND_IP")
  [ -n "${KC_TOKEN:-}" ] || KC_TOKEN=$(curl "${c[@]}" -f "$u/realms/master/protocol/openid-connect/token" -d grant_type=password \
    -d client_id=admin-cli -d username=bb-pilot-admin --data-urlencode password@<(pw kc-admin) | jq -r .access_token)
  if [ "${3+set}" = set ]; then # write: returns the HTTP status
    curl "${c[@]}" -X "$m" -H @<(printf 'Authorization: Bearer %s\n' "$KC_TOKEN") -o /dev/null -w '%{http_code}' \
      -H 'Content-Type: application/json' --data-binary @<(printf '%s' "$3") "$u/admin$p"
  else
    curl "${c[@]}" -f -X "$m" -H @<(printf 'Authorization: Bearer %s\n' "$KC_TOKEN") "$u/admin$p"
  fi
}
ok() { case "$1" in 2*|409) ;; *) die "keycloak: HTTP $1 ($2)";; esac; }
cmd_kc_realm() {
  local aud_gw='{"name":"bb-gateway-audience","protocol":"openid-connect","protocolMapper":"oidc-audience-mapper","config":{"included.custom.audience":"bb-gateway","access.token.claim":"true","id.token.claim":"false"}}'
  local aud_ctl='{"name":"bb-control-audience","protocol":"openid-connect","protocolMapper":"oidc-audience-mapper","config":{"included.client.audience":"bb-control","access.token.claim":"true","id.token.claim":"false"}}'
  local amr='{"name":"amr","protocol":"openid-connect","protocolMapper":"oidc-amr-mapper","config":{"access.token.claim":"true","id.token.claim":"true","introspection.token.claim":"true"}}'
  ok "$(kc POST /realms '{"realm":"blackbox","displayName":"BLACKBOX Pilot - synthetic data only, not production-certified","enabled":true,"accessTokenLifespan":300,"bruteForceProtected":true,"failureFactor":10,"registrationAllowed":false,"resetPasswordAllowed":false,"loginWithEmailAllowed":true,"duplicateEmailsAllowed":false,"sslRequired":"all","otpPolicyType":"totp","otpPolicyAlgorithm":"HmacSHA1","otpPolicyDigits":6,"otpPolicyPeriod":30}')" realm
  ok "$(kc PUT /realms/blackbox '{"bruteForceProtected":true,"sslRequired":"all","displayName":"BLACKBOX Pilot - synthetic data only, not production-certified"}')" realm-update
  ok "$(kc POST /realms/blackbox/clients '{"clientId":"bb-control","enabled":true,"publicClient":false,"bearerOnly":false,"standardFlowEnabled":false,"directAccessGrantsEnabled":false,"serviceAccountsEnabled":false,"secret":"'"$(pw kc-control)"'"}')" bb-control
  ok "$(kc POST /realms/blackbox/clients '{"clientId":"bb-portal","enabled":true,"publicClient":true,"standardFlowEnabled":true,"directAccessGrantsEnabled":false,"implicitFlowEnabled":false,"redirectUris":["https://'"$PILOT_HOST"'/"],"webOrigins":["https://'"$PILOT_HOST"'"],"attributes":{"pkce.code.challenge.method":"S256","dpop.bound.access.tokens":"true","post.logout.redirect.uris":"https://'"$PILOT_HOST"'/"},"protocolMappers":['"$aud_ctl"','"$amr"']}')" bb-portal
  ok "$(kc POST /realms/blackbox/clients '{"clientId":"bb-desktop","enabled":true,"publicClient":true,"standardFlowEnabled":true,"directAccessGrantsEnabled":false,"implicitFlowEnabled":false,"redirectUris":["http://127.0.0.1/*"],"attributes":{"pkce.code.challenge.method":"S256","dpop.bound.access.tokens":"true"},"protocolMappers":['"$aud_gw"','"$aud_ctl"','"$amr"']}')" bb-desktop
  # OpenTDF policy administration: the bb-ent-admin service account (realm role bb-grant-admin), DPoP-bound,
  # audience bb-gateway; the gateway exchanges its token at kasdecide for a short platform-admin token.
  local r; for r in opentdf-admin opentdf-standard bb-grant-admin; do ok "$(kc POST /realms/blackbox/roles '{"name":"'"$r"'"}')" "role $r"; done
  ok "$(kc POST /realms/blackbox/clients '{"clientId":"bb-ent-admin","enabled":true,"publicClient":false,"standardFlowEnabled":false,"directAccessGrantsEnabled":false,"serviceAccountsEnabled":true,"secret":"'"$(pw kc-ent-admin)"'","attributes":{"dpop.bound.access.tokens":"true"},"protocolMappers":['"$aud_gw"']}')" bb-ent-admin
  local cid said role
  cid=$(kc GET "/realms/blackbox/clients?clientId=bb-ent-admin" | jq -r '.[0].id')
  said=$(kc GET "/realms/blackbox/clients/$cid/service-account-user" | jq -r .id)
  role=$(kc GET /realms/blackbox/roles/bb-grant-admin)
  ok "$(kc POST "/realms/blackbox/users/$said/role-mappings/realm" "[$role]")" "bb-ent-admin role"
  # amr references for the browser flow (password -> pwd, OTP -> otp, valid 15 min)
  kc GET /realms/blackbox/authentication/flows/browser/executions | jq -r '.[] | select(.providerId=="auth-username-password-form" or .providerId=="auth-otp-form") | "\(.id) \(.providerId) \(.authenticationConfig // "")"' |
  while read -r eid provider cfg; do
    [ -n "$cfg" ] && continue
    local ref=pwd; [ "$provider" = auth-otp-form ] && ref=otp
    ok "$(kc POST "/realms/blackbox/authentication/executions/$eid/config" '{"alias":"amr-'"$ref"'","config":{"default.reference.value":"'"$ref"'","default.reference.maxAge":"900"}}')" "amr $ref"
  done
  say "realm blackbox provisioned (clients bb-control, bb-portal, bb-desktop; brute-force protection; TLS required)"
}
cmd_user() {
  local email=${1:?usage: ship.sh user <email>}
  [[ "$email" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || die "not an e-mail address: $email"
  local tmp; tmp=$(openssl rand -base64 12 | tr -d '/+=')
  local q; q=$(jq -rn --arg e "$email" '$e|@uri')
  local id; id=$(kc GET "/realms/blackbox/users?exact=true&email=$q" | jq -r '.[0].id // empty')
  if [ -z "$id" ]; then
    ok "$(kc POST /realms/blackbox/users "$(jq -nc --arg e "$email" '{username:$e,email:$e,emailVerified:true,enabled:true,firstName:"Pilot",lastName:"User"}')")" "user"
    id=$(kc GET "/realms/blackbox/users?exact=true&email=$q" | jq -r '.[0].id')
  fi
  local cr; for cr in $(kc GET "/realms/blackbox/users/$id/credentials" | jq -r '.[] | select(.type=="otp") | .id'); do
    ok "$(kc DELETE "/realms/blackbox/users/$id/credentials/$cr" '')" "reset authenticator" # a reset re-enrols TOTP
  done
  ok "$(kc PUT "/realms/blackbox/users/$id" '{"emailVerified":true,"enabled":true,"requiredActions":["CONFIGURE_TOTP"]}')" "user actions"
  ok "$(kc PUT "/realms/blackbox/users/$id/reset-password" "$(printf '{"type":"password","value":"%s","temporary":true}' "$tmp")")" "password" # printf: a builtin, no argv
  local base; base="$R/user-$(printf '%s' "$email" | tr -c 'A-Za-z0-9' _)"
  echo "$id" >"$base.sub"; (umask 077; printf '%s\n' "$tmp" >"$base.tmppw")
  say "user $email (sub $id): temporary password in $base.tmppw (0600; give it to the user, then delete the file)"
  say "  -> https://$PILOT_HOST : new password + authenticator app at first sign-in"
}
cmd_tenant() {
  local slug=${1:?usage: ship.sh tenant <slug> <owner-email>} email=${2:?usage: ship.sh tenant <slug> <owner-email>}
  local f; f="$R/user-$(printf '%s' "$email" | tr -c 'A-Za-z0-9' _).sub"
  [ -s "$f" ] || die "no user $email yet (ship.sh user $email)"
  admin_run -e BLACKBOX_TENANT_SLUG="$slug" -e BLACKBOX_MEMBER_SUBJECT="$(cat "$f")" -e BLACKBOX_MEMBER_DISPLAY_NAME="$email" \
    "$P-control:$PILOT_TAG" tenant-create
}

sub_of() { local f; f="$R/user-$(printf '%s' "$1" | tr -c 'A-Za-z0-9' _).sub"; [ -s "$f" ] || die "no user $1 yet (ship.sh user $1)"; cat "$f"; }
cmd_member() {
  local t=${1:?usage: ship.sh member <tenant-id> <email> <admin|member>} email=${2:?} role=${3:?}
  case $role in admin|member) ;; *) die "role must be admin or member" ;; esac
  admin_run -e BLACKBOX_TENANT_ID="$t" -e BLACKBOX_MEMBER_SUBJECT="$(sub_of "$email")" -e BLACKBOX_MEMBER_ROLE="$role" \
    -e BLACKBOX_MEMBER_DISPLAY_NAME="$email" "$P-control:$PILOT_TAG" member-create
}
# OpenTDF policy through the PUBLIC key-gateway URL (DPoP proofs are bound to it), from a container that reaches
# the shared Caddy like control does; bb-ent-admin client credentials; audit log kept in a volume.
cmd_provision() {
  local t=${1:?usage: ship.sh provision <tenant-id> <asset-id>...}; shift; [ $# -ge 1 ] || die "at least one asset id"
  local a; a=$(IFS=,; echo "$*")
  docker run --rm --network "$P-net" --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --add-host "$PILOT_KAS_HOST:$PILOT_PUBLIC_ADDR" --add-host "$PILOT_HOST:$PILOT_PUBLIC_ADDR" \
    -v "$P-sec-tools:/s:ro" -v "$P-admin-audit:/audit" \
    -e BB_PLATFORM_URL="https://$PILOT_KAS_HOST" -e BB_KAS_URL="https://$PILOT_KAS_HOST" -e BB_CA_FILE=/s/ca-bundle.pem \
    -e BB_TOKEN_ENDPOINT="$ISSUER/protocol/openid-connect/token" -e BB_AUTH_ENDPOINT="$ISSUER/protocol/openid-connect/auth" \
    -e BB_ADMIN_CLIENT_ID=bb-ent-admin --env-file <(printf 'BB_ADMIN_CLIENT_SECRET=%s\n' "$(pw kc-ent-admin)") -e BB_AUDIT_LOG=/audit/admin-audit.jsonl \
    "$P-tools:$PILOT_TAG" provision --tenants "$t" --assets "$a"
}

# ---------------------------------------------------------------- smoke
cmd_smoke() { bash "$HERE/smoke.sh"; }

c=${1:-}; shift || true
case $c in
push) cmd_push "$@" ;; build) cmd_build ;; render) cmd_render ;; load) cmd_load ;;
bao-init) cmd_bao_init ;; unseal) cmd_unseal ;; db-init) cmd_db_init ;; anchor-bootstrap) cmd_anchor_bootstrap ;;
up) cmd_up ;; down) cmd_down ;; status) cmd_status ;; kc-realm) cmd_kc_realm ;; user) cmd_user "$@" ;; tenant) cmd_tenant "$@" ;;
member) cmd_member "$@" ;; provision) cmd_provision "$@" ;; renew-signer) cmd_renew_signer ;; rotate-signer) cmd_rotate_signer ;; bao-restart) cmd_bao_restart ;; generate-root) cmd_generate_root ;; signer-ttl) signer_ttl ;;
smoke) cmd_smoke ;;
*) sed -n '2,26p' "$0"; exit 2 ;;
esac
