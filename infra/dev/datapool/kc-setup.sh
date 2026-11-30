#!/usr/bin/env bash
# Imports the reusable realm (keycloak/realm-blackbox.json: clients only, no
# users, no secrets) into a running Keycloak, then creates DEV-ONLY synthetic
# users whose passwords come from secrets/users.env, enrols investor-one and
# investor-two in TOTP (secrets/users.env *_OTP_SECRET) and adds the AMR mapper
# so access tokens carry amr (pwd, otp). Idempotent.
# Usage: kc-setup.sh [container [web-origin]]   (default ${BB_POOL_NAME:-bb-pool}-kc; the web origin
# is added to the bb-portal client's redirect URIs and web origins)
set -euo pipefail
cd "$(dirname "$0")"
c=${1:-"${BB_POOL_NAME:-bb-pool}-kc"} web=${2:-}
set -a; . secrets/kc.env; . secrets/users.env; set +a
login() { docker exec -i "$c" /opt/keycloak/bin/kcadm.sh config credentials --server http://127.0.0.1:8080 --realm master \
  --user "$KC_BOOTSTRAP_ADMIN_USERNAME" --password "$KC_BOOTSTRAP_ADMIN_PASSWORD" >/dev/null; }
# On a loaded host the admin CLI token can expire between calls: log in again
# and retry once on HTTP 401 (stdin is buffered so a piped body can be resent).
kc() {
  local in="" out rc a
  for a in "$@"; do [ "$a" = "-" ] && in=$(cat); done # only "-f -" reads a body
  out=$(printf '%s' "$in" | docker exec -i "$c" /opt/keycloak/bin/kcadm.sh "$@" 2>&1) && { printf '%s\n' "$out"; return 0; }
  rc=$?
  if printf '%s' "$out" | grep -q 'HTTP 401'; then
    login
    printf '%s' "$in" | docker exec -i "$c" /opt/keycloak/bin/kcadm.sh "$@"
    return
  fi
  printf '%s\n' "$out" >&2
  return $rc
}
kc config credentials --server http://127.0.0.1:8080 --realm master \
  --user "$KC_BOOTSTRAP_ADMIN_USERNAME" --password "$KC_BOOTSTRAP_ADMIN_PASSWORD" >/dev/null
# The admin CLI token lives 60 s by default: too short for this script on a loaded
# host (HTTP 401 halfway). DEV-ONLY: 15 min for the master realm, then log in again.
kc update realms/master -s accessTokenLifespan=900 >/dev/null
kc config credentials --server http://127.0.0.1:8080 --realm master \
  --user "$KC_BOOTSTRAP_ADMIN_USERNAME" --password "$KC_BOOTSTRAP_ADMIN_PASSWORD" >/dev/null
if ! kc get realms/blackbox >/dev/null 2>&1; then
  kc create realms -f - <keycloak/realm-blackbox.json
fi
user() { # username email first last password
  local id
  id=$(kc get users -r blackbox -q "username=$1" -q exact=true --fields id --format csv --noquotes | head -1)
  if [ -z "$id" ]; then
    kc create users -r blackbox -s "username=$1" -s "email=$2" -s emailVerified=true -s enabled=true \
      -s "firstName=$3" -s "lastName=$4" >/dev/null
  fi
  kc set-password -r blackbox --username "$1" --new-password "$5" >/dev/null
}
user acme-admin     acme-admin@example.test     Acme      Admin    "$ACME_ADMIN_PASSWORD"
user acme-analyst   acme-analyst@example.test   Acme      Analyst  "$ACME_ANALYST_PASSWORD"
user globex-admin   globex-admin@example.test   Globex    Admin    "$GLOBEX_ADMIN_PASSWORD"
user investor-one   investor-one@example.test   Investor  One      "$INVESTOR_ONE_PASSWORD"
user investor-two   investor-two@example.test   Investor  Two      "$INVESTOR_TWO_PASSWORD"
user outsider       outsider@example.test       Out       Sider    "$OUTSIDER_PASSWORD"
# OTP enrolment. The admin API cannot add an OTP credential to an existing user,
# so the user is re-imported (same id, so the token subject is unchanged) with
# password + TOTP credentials. Skipped when the user already has an OTP credential.
otp_user() { # username email first last password secret
  local id
  id=$(kc get users -r blackbox -q "username=$1" -q exact=true --fields id --format csv --noquotes | head -1)
  if kc get "users/$id/credentials" -r blackbox --fields type --format csv --noquotes | grep -qx otp; then return; fi
  python3 -I -c 'import json,sys
a=sys.argv[1:]
print(json.dumps({"ifResourceExists":"OVERWRITE","users":[{"id":a[0],"username":a[1],"email":a[2],"emailVerified":True,"enabled":True,
 "firstName":a[3],"lastName":a[4],"credentials":[{"type":"password","value":a[5],"temporary":False},
 {"type":"otp","userLabel":"dev-totp","secretData":json.dumps({"value":a[6]}),
  "credentialData":json.dumps({"subType":"totp","digits":6,"counter":0,"period":30,"algorithm":"HmacSHA1"})}]}]}))' \
    "$id" "$@" | kc create partialImport -r blackbox -f - >/dev/null
}
otp_user investor-one investor-one@example.test Investor One "$INVESTOR_ONE_PASSWORD" "$INVESTOR_ONE_OTP_SECRET"
otp_user investor-two investor-two@example.test Investor Two "$INVESTOR_TWO_PASSWORD" "$INVESTOR_TWO_OTP_SECRET"
otp_user acme-admin acme-admin@example.test Acme Admin "$ACME_ADMIN_PASSWORD" "$ACME_ADMIN_OTP_SECRET"
otp_user globex-admin globex-admin@example.test Globex Admin "$GLOBEX_ADMIN_PASSWORD" "$GLOBEX_ADMIN_OTP_SECRET"
# amr claim (RFC 8176 values: pwd, otp) in access tokens of the browser clients.
for client in bb-portal bb-desktop; do
  cid=$(kc get clients -r blackbox -q "clientId=$client" --fields id --format csv --noquotes | head -1)
  if ! kc get "clients/$cid/protocol-mappers/models" -r blackbox --fields name --format csv --noquotes | grep -qx amr; then
    kc create "clients/$cid/protocol-mappers/models" -r blackbox -f - >/dev/null <<'JSON'
{"name":"amr","protocol":"openid-connect","protocolMapper":"oidc-amr-mapper",
 "config":{"access.token.claim":"true","id.token.claim":"true","introspection.token.claim":"true"}}
JSON
  fi
done
# The AMR mapper reports the "authentication reference" of each browser-flow
# step completed within its max age (seconds): password form -> pwd, OTP form
# -> otp. maxAge must cover the API's step-up window (15 min); 0 drops the
# reference almost at once.
kc get authentication/flows/browser/executions -r blackbox --format csv --noquotes --fields id,providerId,authenticationConfig |
while IFS=, read -r eid provider cfg; do
  case $provider in auth-username-password-form) ref=pwd ;; auth-otp-form) ref=otp ;; *) continue ;; esac
  body=$(printf '{"alias":"amr-%s","config":{"default.reference.value":"%s","default.reference.maxAge":"900"}}' "$ref" "$ref")
  if [ -n "$cfg" ]; then
    printf '%s' "$body" | kc update "authentication/config/$cfg" -r blackbox -f - >/dev/null
  else
    printf '%s' "$body" | kc create "authentication/executions/$eid/config" -r blackbox -f - >/dev/null
  fi
done
if [ -n "$web" ]; then
  cid=$(kc get clients -r blackbox -q clientId=bb-portal --fields id --format csv --noquotes | head -1)
  kc update "clients/$cid" -r blackbox -s "redirectUris=[\"http://127.0.0.1:18350/*\",\"$web/*\"]" \
    -s "webOrigins=[\"http://127.0.0.1:18350\",\"$web\"]" -s "attributes.\"post.logout.redirect.uris\"=http://127.0.0.1:18350/*##$web/*"
  # BB_POOL_DPOP=required: bb-portal access tokens are DPoP-bound (cnf.jkt, RFC 9449).
  dpop=false; [ "${BB_POOL_DPOP:-}" = required ] && dpop=true
  kc update "clients/$cid" -r blackbox -s "attributes.\"dpop.bound.access.tokens\"=$dpop"
fi
echo "keycloak realm 'blackbox' ready"
