#!/usr/bin/env bash
# make demo-up | demo-down | demo-status — the WHOLE local system as one stack (DEV ONLY, synthetic data):
#   one Keycloak realm (web app, desktop app, admin clients; users alice, bob, carol, dave, erin),
#   one PostgreSQL (main database + revocation ledger), one rollback anchor (RustFS Object Lock WORM),
#   the KAS gateway + OpenTDF platform/KAS + key-release authority (bbkasdecide) + reconciler
#   (infra/dev/opentdf/up.sh, unchanged), the control API with the Data Pool web app behind TLS,
#   Supervisor console roles, a dev OpenBao for the secrets broker and the sandbox prerequisites.
# Everything binds to 127.0.0.1. Every secret is generated per install into $STATE (git-ignored, 0700).
#
#   DEMO_PURGE=1 make demo-down       also delete the generated state (CA, keys, passwords)
#   DEMO_TRUST_CA=1 make demo-up      trust the demo CA in your login keychain for TLS only (asks for your password);
#                                     make demo-down removes that trust again
#   DEMO_DESKTOP_SETTINGS=1 make demo-up   write the desktop app's settings.json for this stack
#   DEMO_SEED_HOOK=<script>           synthetic-data seed script (default: infra/dev/full/seed-demo.sh if present)
#   make demo-invitee EMAIL=<address> a sign-in for that address in the demo realm (e-mail verified, authenticator
#                                     enrolled at first sign-in, temporary password printed) to accept an invitation
#
# Ports (fixed): gateway/KAS 19000, KAS bypass probe 19001, key-release authority 19002, PostgreSQL 19003,
# capability issuer 19004, WORM 19005, Keycloak 19080 (mgmt 19081), web app + control API (TLS) 19030,
# control ops/readiness 19031, control (plain, loopback upstream) 19032, OpenBao 19040;
# behind the fronts: Keycloak 19082, key gateway 19006 (internal CA, never to be trusted by a person).
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd -P)
ROOT=$(cd "$HERE/../../.." && pwd -P)
STATE=${DEMO_STATE:-$HERE/.state}
export BB_ENT_NAME=bb-demo BB_ENT_PORT_BASE=190 BB_ENT_STATE="$STATE/ent" BB_ENT_WAIT_ITER=${BB_ENT_WAIT_ITER:-1800}
# Keycloak and the key gateway are published on 19082 / 19006 (internal CA); the person-facing ports 19080 / 19000 / 19030
# are TLS fronts with certificates from the NAME-CONSTRAINED public CA (public-ca.sh: localhost, 127.0.0.1, ::1 only).
export BB_ENT_KC_PUBLISH_PORT=19082 BB_ENT_GW_PUBLISH_PORT=19006 BB_ENT_DEFER_POLICY=1
PUB="$STATE/public-ca"
WEB=https://localhost:19030 OPS=http://127.0.0.1:19031 CTL_PLAIN=127.0.0.1:19032 BAO_PORT=19040
export BB_PORTAL_ORIGIN=$WEB
BAO_IMAGE=openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9
say() { printf '[demo] %s\n' "$*"; }
alive() { [ -f "$STATE/$1.pid" ] && kill -0 "$(cat "$STATE/$1.pid")" 2>/dev/null; }
code() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$@"; }

stop_procs() {
  local p
  for p in front-web front-idp front-gw control; do
    if alive "$p"; then pkill -P "$(cat "$STATE/$p.pid")" 2>/dev/null; kill "$(cat "$STATE/$p.pid")" 2>/dev/null; fi
    rm -f "$STATE/$p.pid"
  done
}

status() {
  echo "containers:"; docker ps -a --filter "name=^$BB_ENT_NAME-" --format '  {{.Names}}  {{.Status}}'
  for p in control front-web front-idp front-gw; do if alive "$p"; then echo "  $p: running (pid $(cat "$STATE/$p.pid"))"; else echo "  $p: stopped"; fi; done
  local ca="$PUB/ca.pem"
  [ -f "$ca" ] || { echo "not installed (run make demo-up)"; return 1; }
  echo "readiness:"
  echo "  identity provider   $(code --cacert "$ca" https://localhost:19080/auth/realms/blackbox)  https://localhost:19080/auth/realms/blackbox"
  echo "  key gateway         $(code --cacert "$ca" https://localhost:19000/healthz)  https://localhost:19000"
  echo "  control /readyz     $(code $OPS/readyz)  $OPS/readyz"
  echo "  web app + API       $(code --cacert "$ca" $WEB/v1/healthz)  $WEB"
  echo "  OpenBao (dev)       $(code http://127.0.0.1:$BAO_PORT/v1/sys/health)  http://127.0.0.1:$BAO_PORT"
  echo "  secrets broker      library only (no service on main): exercised by make e2e"
  echo "credentials: $STATE/CREDENTIALS.md (local only)"
}

KEYCHAIN="$HOME/Library/Keychains/login.keychain-db"
trust_ca() { # TLS policy only (-p ssl); the fingerprint is recorded so demo-down removes exactly this certificate
  local fp; fp=$(openssl x509 -noout -fingerprint -sha1 -in "$PUB/ca.pem" | cut -d= -f2 | tr -d :)
  security add-trusted-cert -r trustRoot -p ssl -k "$KEYCHAIN" "$PUB/ca.pem" && echo "$fp" >"$STATE/trusted-ca" &&
    say "demo CA (localhost only, TLS only) trusted in your login keychain; make demo-down removes it"
}
untrust_ca() {
  [ -f "$STATE/trusted-ca" ] || return 0
  security delete-certificate -t -Z "$(cat "$STATE/trusted-ca")" "$KEYCHAIN" >/dev/null 2>&1 && say "demo CA removed from your login keychain" ||
    say "demo CA was not in your login keychain any more"
  rm -f "$STATE/trusted-ca"
}

down() {
  stop_procs
  untrust_ca
  docker rm -f "$BB_ENT_NAME-bao" >/dev/null 2>&1
  BB_ENT_PURGE=0 bash "$ROOT/infra/dev/opentdf/down.sh" >/dev/null 2>&1
  if [ "${DEMO_PURGE:-0}" = 1 ]; then rm -rf "$STATE"; say "state deleted"; fi
  say "demo-down OK"
}

up() {
  command -v docker >/dev/null && docker info >/dev/null 2>&1 || { echo "docker is not running" >&2; return 1; }
  local free; free=$(df -g "$ROOT" 2>/dev/null | awk 'NR==2{print $4}')
  [ -z "$free" ] || [ "$free" -ge 10 ] || { echo "less than 10 GB free on $(df -h "$ROOT" | awk 'NR==2{print $1}')" >&2; return 1; }
  if alive control && [ "$(code "$OPS/readyz")" = 200 ]; then say "already running"; status; return 0; fi
  mkdir -p "$STATE/bin" "$STATE/logs" && chmod 700 "$STATE"
  umask 077
  stop_procs # our own fronts/control from an earlier, failed run must not count as "another program"
  local p
  for p in 19000 19001 19002 19003 19004 19005 19006 19030 19031 19032 19040 19080 19081 19082; do
    if lsof -nP -iTCP:$p -sTCP:LISTEN >/dev/null 2>&1 && ! docker ps --format '{{.Ports}}' | grep -q "127.0.0.1:$p->"; then
      echo "port $p is in use by another program" >&2; return 1
    fi
  done

  (cd "$ROOT" && go build -trimpath -o "$STATE/bin/tlsproxy" ./infra/dev/full/tlsproxy) || return 1
  say "1/8 identity provider, database, ledger, rollback anchor, key gateway, KAS, key-release authority (several minutes)"
  bash "$ROOT/infra/dev/opentdf/up.sh" >"$STATE/logs/stack.log" 2>&1 || { tail -30 "$STATE/logs/stack.log"; say "stack FAILED (log: $STATE/logs/stack.log)"; return 1; }
  # shellcheck disable=SC1091
  source "$STATE/ent/env"
  local T="$STATE/ent/tls" IDP=https://localhost:19080/auth/realms/blackbox
  local had=0 renewed; [ -f "$PUB/ca.pem" ] && had=1
  renewed=$(bash "$HERE/public-ca.sh" "$PUB") || return 1
  if [ -n "$renewed" ] && [ "$had" = 1 ]; then
    untrust_ca
    say "NOTICE: the demo CA was RE-CREATED (expired or within 7 days of expiry; its key is never kept). Browsers, the keychain"
    say "        and the desktop app must trust the NEW $PUB/ca.pem (DEMO_TRUST_CA=1 make demo-up, or accept the warning again)."
  fi
  local front=(-cert "$PUB/leaf.pem" -key "$PUB/leaf-key.pem")
  "$STATE/bin/tlsproxy" -listen 127.0.0.1:19080 "${front[@]}" -upstream https://127.0.0.1:19082 -upstream-ca "$BB_CA_FILE" >"$STATE/logs/front-idp.log" 2>&1 &
  echo $! >"$STATE/front-idp.pid"
  "$STATE/bin/tlsproxy" -listen 127.0.0.1:19000 "${front[@]}" -upstream https://127.0.0.1:19006 -upstream-ca "$BB_CA_FILE" >"$STATE/logs/front-gw.log" 2>&1 &
  echo $! >"$STATE/front-gw.pid"
  for _ in $(seq 60); do [ "$(code --cacert "$PUB/ca.pem" https://localhost:19000/healthz)" = 200 ] && break; sleep 1; done
  say "1b/8 OpenTDF policy (through the public gateway URL)"
  local i
  for i in 1 2 3 4 5 6; do
    BB_AUDIT_LOG="$STATE/ent/audit/admin-audit.jsonl" BB_CA_FILE="$PUB/ca.pem" \
      "$STATE/ent/bin/bbent-admin" provision --tenants "$BB_TENANT_A,$BB_TENANT_B" --assets "$BB_ASSET_A,$BB_ASSET_B" >>"$STATE/logs/stack.log" 2>&1 && break
    [ "$i" = 6 ] && { say "OpenTDF policy FAILED (log: $STATE/logs/stack.log)"; return 1; }
    sleep 20
  done

  say "2/8 OpenBao (dev server, for the secrets broker)"
  if ! docker ps --format '{{.Names}}' | grep -qx "$BB_ENT_NAME-bao"; then
    [ -f "$STATE/bao.token" ] || openssl rand -hex 24 >"$STATE/bao.token"
    docker run -d --name "$BB_ENT_NAME-bao" --rm -p "127.0.0.1:$BAO_PORT:8200" -e "BAO_DEV_ROOT_TOKEN_ID=$(cat "$STATE/bao.token")" \
      "$BAO_IMAGE" server -dev -dev-listen-address=0.0.0.0:8200 >/dev/null || return 1
  fi

  say "3/8 binaries (control API, TLS front, account set-up, sandbox prerequisites)"
  local arch; case "$(docker info --format '{{.Architecture}}')" in aarch64|arm64) arch=arm64;; *) arch=amd64;; esac
  (cd "$ROOT" && go build -trimpath -o "$STATE/bin/control" ./services/control/cmd/control &&
    go build -trimpath -o "$STATE/bin/demoprovision" ./services/control/cmd/demoprovision &&
    CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -o "$STATE/bin/linux/bbinit" ./services/sandbox/cmd/bbinit &&
    CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -o "$STATE/bin/linux/bbfwd" ./services/sandbox/cmd/bbfwd) || return 1

  say "4/8 web app"
  local web="$ROOT/apps/datapool-web" webdir=""
  if [ -f "$web/dist/index.html" ] && [ -z "$(find "$web/src" "$web/index.html" -newer "$web/dist/index.html" 2>/dev/null | head -1)" ]; then
    webdir="$web/dist"
  elif command -v npm >/dev/null; then
    (cd "$web" && npm ci --no-audit --no-fund >"$STATE/logs/web-build.log" 2>&1 && npm run build >>"$STATE/logs/web-build.log" 2>&1) && webdir="$web/dist" ||
      say "web app build failed (log: $STATE/logs/web-build.log); serving the API only"
  else
    say "npm not found: serving the API only (install Node.js to get the web app)"
  fi

  say "5/8 accounts: erin (tenant administrator, ledgered memberships), Supervisor console roles"
  BLACKBOX_ENV=dev BB_IDP_ISSUER=$IDP "$STATE/bin/demoprovision" >"$STATE/console.env" || return 1
  set -a; source "$STATE/console.env"; set +a

  say "6/8 control API + web app (DPoP, rollback anchor) behind TLS on $WEB"
  printf '%s' "$BB_SCOPE_KEY" >"$STATE/scope.key"; printf '%s' "$BB_LEDGER_STATE_KEY" >"$STATE/ledger-state.key"
  local enc_ca; enc_ca=$(python3 -I -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1], safe="/"))' "$BB_CA_FILE")
  pg() { printf 'postgres://%s:%s@%s/%s?sslmode=verify-full&sslrootcert=%s' "$1" "$2" "$BB_DB_ADDR" "$3" "$enc_ca"; }
  local run_env=(BLACKBOX_ENV=dev BLACKBOX_LISTEN_ADDR=$CTL_PLAIN BLACKBOX_OPS_LISTEN_ADDR=127.0.0.1:19031 BLACKBOX_DATAPOOL=enabled
    BLACKBOX_PG_DSN="$(pg bb_app "$BB_APP_DB_PASSWORD" blackbox)" BLACKBOX_LEDGER_DSN="$(pg bb_lgw "$BB_LEDGER_WRITER_PASSWORD" bb_ledger)"
    BLACKBOX_SCOPE_KEY_FILE="$STATE/scope.key" BLACKBOX_LEDGER_STATE_KEY_FILE="$STATE/ledger-state.key"
    BLACKBOX_OIDC_ISSUER=$IDP BLACKBOX_OIDC_AUDIENCE=bb-control BLACKBOX_OIDC_ALLOWED_AZP=bb-portal,bb-desktop BLACKBOX_OIDC_CA_FILE="$PUB/ca.pem"
    BLACKBOX_DPOP=required BLACKBOX_PUBLIC_URL=$WEB BLACKBOX_TRUSTED_PROXY_CIDRS=127.0.0.1/32
    BLACKBOX_REDEEM_STEPUP_AMR=otp BLACKBOX_REDEEM_STEPUP_MAX_AGE=15m
    BLACKBOX_SUP_KILL_DSN="$(pg bbd_sup_kill "$BB_DEMO_SUP_KILL_PASSWORD" blackbox)" BLACKBOX_SUP_AUDIT_DSN="$(pg bbd_sup_audit "$BB_DEMO_SUP_AUDIT_PASSWORD" blackbox)"
    BLACKBOX_DEVICE_ADMIN_URL="$BB_CONTROL_URL" BLACKBOX_DEVICE_ADMIN_HTU_BASE="$BB_KAS_URL" BLACKBOX_DEVICE_ADMIN_CA_FILE="$BB_CA_FILE"
    BLACKBOX_DEVICE_ADMIN_CERT_FILE="$BB_ADMIN_CERT" BLACKBOX_DEVICE_ADMIN_KEY_FILE="$BB_ADMIN_KEY"
    BLACKBOX_ROLLBACK_ANCHOR=worm BLACKBOX_LEDGER_ID="$BB_LEDGER_ID" BLACKBOX_ANCHOR_WORM_ENDPOINT="$BB_ANCHOR_WORM_URL" BLACKBOX_ANCHOR_WORM_BUCKET=bb-anchor
    BLACKBOX_ANCHOR_WORM_PREFIX="ledger/$BB_LEDGER_ID/" BLACKBOX_ANCHOR_WORM_CREDENTIALS_FILE="$STATE/ent/worm.cred" BLACKBOX_ANCHOR_PUBLIC_KEY="$BB_ANCHOR_PUBLIC_KEY"
    BLACKBOX_ANCHOR_MAX_AGE=60s BLACKBOX_ANCHOR_REFRESH=1s)
  [ -n "$webdir" ] && run_env+=(BLACKBOX_WEB_DIR="$webdir" BLACKBOX_WEB_OIDC_CLIENT_ID=bb-portal)
  env "${run_env[@]}" "$STATE/bin/control" config check >"$STATE/logs/control-config.log" 2>&1 || { cat "$STATE/logs/control-config.log"; return 1; }
  ( for attempt in 1 2 3 4 5 6; do # exit 2 = a dependency unreachable at start (loaded host): retry
      rc=0; env "${run_env[@]}" "$STATE/bin/control" || rc=$?; [ "$rc" = 2 ] || exit "$rc"; sleep 10
    done ) >"$STATE/logs/control.log" 2>&1 &
  echo $! >"$STATE/control.pid"
  "$STATE/bin/tlsproxy" -listen 127.0.0.1:19030 "${front[@]}" -upstream "http://$CTL_PLAIN" >"$STATE/logs/front-web.log" 2>&1 &
  echo $! >"$STATE/front-web.pid"

  say "7/8 waiting for readiness"
  local ok=
  for _ in $(seq 600); do
    [ "$(code "$OPS/readyz")" = 200 ] && [ "$(code --cacert "$PUB/ca.pem" "$WEB/v1/healthz")" = 200 ] && ok=1 && break
    alive control || break
    sleep 1
  done
  [ -n "$ok" ] || { tail -20 "$STATE/logs/control.log"; say "control API not ready (log: $STATE/logs/control.log)"; return 1; }

  say "8/8 local files: credentials, desktop settings, seed"
  write_env "$IDP"
  write_credentials
  python3 -I - "$STATE/desktop-settings.json" "$WEB" "$IDP" "$PUB/ca.pem" <<'PY'
import json, sys
out, web, idp, ca = sys.argv[1:]
json.dump({"control_url": web, "gateway_url": "https://localhost:19000", "auth_endpoint": idp + "/protocol/openid-connect/auth",
           "token_endpoint": idp + "/protocol/openid-connect/token", "client_id": "bb-desktop", "ca_file": ca}, open(out, "w"), indent=2)
PY
  local dsdir="$HOME/Library/Application Support/dev.blackbox.viewer"
  if [ "${DEMO_DESKTOP_SETTINGS:-0}" = 1 ]; then
    mkdir -p "$dsdir" && { [ ! -f "$dsdir/settings.json" ] || cp -p "$dsdir/settings.json" "$dsdir/settings.json.bak-$(date +%s)"; } &&
      install -m 600 "$STATE/desktop-settings.json" "$dsdir/settings.json" && say "desktop settings written: $dsdir/settings.json"
  fi
  local hook=${DEMO_SEED_HOOK:-$HERE/seed-demo.sh}
  if [ -x "$hook" ] && [ ! -f "$STATE/seeded" ]; then
    DEMO_ENV_FILE="$STATE/demo.env" bash "$hook" >"$STATE/logs/seed.log" 2>&1 && touch "$STATE/seeded" && say "seeded ($hook)" ||
      say "seed hook FAILED (log: $STATE/logs/seed.log)"
  elif [ ! -x "$hook" ]; then say "no seed hook ($hook): tenants A/B and their bootstrap assets only"; fi
  [ "${DEMO_TRUST_CA:-0}" = 1 ] && [ ! -f "$STATE/trusted-ca" ] && trust_ca

  cat <<EOF

==== BLACKBOX local demo is up (DEV ONLY, synthetic data, loopback only) ====
 Web app ............ $WEB
 Desktop app ........ open "BLACKBOX Viewer"; settings file: $STATE/desktop-settings.json
                      install it:  mkdir -p "$dsdir" && install -m 600 "$STATE/desktop-settings.json" "$dsdir/settings.json"
 Sign-in (Keycloak) . $IDP
 Key gateway ........ https://localhost:19000
 Users + passwords .. $STATE/CREDENTIALS.md  (erin = tenant administrator with an authenticator code)
 Browser trust ...... the demo CA is valid only for TLS servers named localhost, 127.0.0.1, ::1, and its key is deleted.
                      Accept the browser warning once per site, or trust it for TLS only (demo-down removes it again):
                      DEMO_TRUST_CA=1 make demo-up
 Status / stop ...... make demo-status   |   make demo-down   (DEMO_PURGE=1 also deletes keys and passwords)
EOF
}

write_env() { # everything a seed hook may need (local, 0600)
  cat >"$STATE/demo.env" <<EOF
DEMO_WEB_URL=$WEB
DEMO_IDP_ISSUER=$1
DEMO_CA_FILE='$PUB/ca.pem'
DEMO_DB_CA_FILE='$BB_CA_FILE'
DEMO_GATEWAY_URL=https://localhost:19000
DEMO_KC_ADMIN_URL=https://localhost:19080/auth
DEMO_KC_ADMIN_USER=bb-dev-admin
DEMO_KC_ADMIN_PASSWORD=$BB_ENT_KC_ADMIN_PASSWORD
DEMO_TENANT_A=$BB_TENANT_A
DEMO_TENANT_B=$BB_TENANT_B
DEMO_DB_ADDR=$BB_DB_ADDR
DEMO_OWNER_DB_PASSWORD=$BB_OWNER_DB_PASSWORD
DEMO_LEDGER_WRITER_PASSWORD=$BB_LEDGER_WRITER_PASSWORD
DEMO_SCOPE_KEY_FILE='$STATE/scope.key'
DEMO_ENT_ENV='$STATE/ent/env'
DEMO_CREDENTIALS='$STATE/CREDENTIALS.md'
EOF
}

write_credentials() {
  local uri
  uri=$(python3 -I -c 'import base64,sys; print("otpauth://totp/BLACKBOX:erin?secret=%s&issuer=BLACKBOX&digits=6&period=30&algorithm=SHA1" % base64.b32encode(sys.argv[1].encode()).decode().rstrip("="))' "$BB_ERIN_OTP_SECRET")
  cat >"$STATE/CREDENTIALS.md" <<EOF
# BLACKBOX local demo — users (LOCAL ONLY, synthetic, regenerated per install; never commit or share)

| User | Role | Password | Authenticator |
|---|---|---|---|
| erin | administrator of tenants A and B (web app: grants, revocation, security console) | \`$BB_ERIN_PASSWORD\` | $uri |
| dave | administrator of tenants A and B (approves desktop devices) | \`$BB_DAVE_PASSWORD\` | — |
| alice | member of tenant A, may view asset A | \`$BB_ALICE_PASSWORD\` | — |
| bob | member of tenant A, no grant | \`$BB_BOB_PASSWORD\` | — |
| carol | member of tenant B, may view asset B | \`$BB_CAROL_PASSWORD\` | — |

Tenants: A = $BB_TENANT_A, B = $BB_TENANT_B. Identity provider admin console: https://localhost:19080/auth/admin (user bb-dev-admin, password in $STATE/ent/secrets.env).
EOF
}

invitee() { # DEV ONLY: a Keycloak user for an e-mail address, so its owner can accept a demo invitation
  local email=${1:-}
  [[ "$email" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || { echo "usage: make demo-invitee EMAIL=<address>" >&2; return 2; }
  [ -f "$STATE/ent/secrets.env" ] && [ -f "$PUB/ca.pem" ] || { echo "demo not installed (make demo-up)" >&2; return 1; }
  # shellcheck disable=SC1091
  KC_PW=$(source "$STATE/ent/secrets.env" && echo "$BB_ENT_KC_ADMIN_PASSWORD") EMAIL=$email CA=$PUB/ca.pem python3 -I - <<'PY'
import json, os, secrets, ssl, sys, urllib.error, urllib.parse, urllib.request
kc, email = "https://localhost:19080/auth", os.environ["EMAIL"]
ctx = ssl.create_default_context(cafile=os.environ["CA"])
def call(method, path, body=None, form=None, tok=None):
    data = urllib.parse.urlencode(form).encode() if form else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(kc + path, data=data, method=method)
    req.add_header("Content-Type", "application/x-www-form-urlencoded" if form else "application/json")
    if tok: req.add_header("Authorization", "Bearer " + tok)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=20) as r:
            b = r.read()
            return json.loads(b) if b else None
    except urllib.error.HTTPError as e:
        sys.exit(f"identity provider: {method} {path.split('?')[0]} -> HTTP {e.code} {e.read()[:300].decode(errors='replace')}")
try:
    tok = call("POST", "/realms/master/protocol/openid-connect/token",
               form={"grant_type": "password", "client_id": "admin-cli", "username": "bb-dev-admin", "password": os.environ["KC_PW"]})["access_token"]
except urllib.error.URLError as e:
    sys.exit(f"identity provider not reachable at {kc} ({e}); is the demo up (make demo-status)?")
pw = secrets.token_urlsafe(12)
users = call("GET", "/admin/realms/blackbox/users?exact=true&email=" + urllib.parse.quote(email), tok=tok)
if users:
    uid, what = users[0]["id"], "existing user: password reset"
else:
    call("POST", "/admin/realms/blackbox/users", tok=tok, body={"username": email, "email": email, "emailVerified": True, "enabled": True,
          "firstName": "Demo", "lastName": "Invitee"})  # Keycloak 26 user profile: else VERIFY_PROFILE at sign-in
    uid, what = call("GET", "/admin/realms/blackbox/users?exact=true&email=" + urllib.parse.quote(email), tok=tok)[0]["id"], "created"
call("PUT", f"/admin/realms/blackbox/users/{uid}", tok=tok, body={"emailVerified": True, "enabled": True, "requiredActions": ["CONFIGURE_TOTP"]})
call("PUT", f"/admin/realms/blackbox/users/{uid}/reset-password", tok=tok, body={"type": "password", "value": pw, "temporary": True})
print(f"""[demo] invitee {what} (DEV ONLY, local demo realm)
 sign in at ......... https://localhost:19030  (Keycloak: https://localhost:19080/auth/realms/blackbox)
 user ............... {email}
 temporary password . {pw}   (you choose a new one, then enrol an authenticator app, at first sign-in)
 identity ........... sub {uid}  (the invitation must be addressed to {email})""")
PY
}

case ${1:-} in
invitee) invitee "${2:-}" ;;
up) up ;;
down) down ;;
status) status ;;
*) echo "usage: full.sh up|down|status|invitee <email>" >&2; exit 2 ;;
esac
