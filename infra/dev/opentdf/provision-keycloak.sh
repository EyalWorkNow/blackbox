#!/usr/bin/env bash
# Provisions the dev Keycloak realm used by the Enterprise slice (shared contract v1 §2).
# Reusable against any Keycloak: KC_URL (https), KC_CA (the only trusted CA), KC_ADMIN_USER,
# KC_ADMIN_PASSWORD, and a secrets file (SECRETS_FILE) holding the generated dev
# passwords/secrets. Idempotent. DEV ONLY.
#
# Realm `blackbox`:
#   bb-control   confidential resource server (API audience), no flows
#   bb-portal    public, Auth Code + PKCE, DPoP-bound, audience bb-control (control API) + amr claim; loopback redirect (make e2e)
#   bb-desktop   public, Auth Code + PKCE, loopback redirect, DPoP-bound, audiences bb-gateway + bb-control (desktop app)
#   bb-dev-cli   public, Auth Code + PKCE S256 (required), loopback redirect, DPoP-bound, audience bb-gateway
#   bb-dev-short same as bb-dev-cli, 10 s access tokens       (DEV ONLY: expiry tests)
#   bb-dev-noaud same as bb-dev-cli WITHOUT bb-gateway audience (DEV ONLY: wrong-audience test)
#   No client of either realm allows the password grant (directAccessGrantsEnabled=false).
#   bb-ent-admin confidential service account, realm role bb-grant-admin, audience bb-gateway
#   users: alice (authorized, tenant A), bob (unauthorized), carol (authorized, tenant B)
# Realm `bb-other` (wrong-issuer test): user alice (same password) + bb-dev-cli (PKCE) with bb-gateway audience.
# Tokens never carry audience bb-kas: KAS trusts only the control-plane capability issuer (ADR-0011).
# Writes the user subject IDs to SUBS_FILE (BB_ALICE_SUB=... etc.).
set -euo pipefail
: "${KC_CA:?}" "${KC_URL:?}" "${KC_ADMIN_USER:?}" "${KC_ADMIN_PASSWORD:?}" "${SECRETS_FILE:?}" "${SUBS_FILE:?}"
# shellcheck disable=SC1090
source "$SECRETS_FILE"

curl() { command curl --cacert "$KC_CA" --proto =https "$@"; }
tok() {
  curl -fsS -X POST "$KC_URL/realms/master/protocol/openid-connect/token" \
    --data-urlencode grant_type=password --data-urlencode client_id=admin-cli \
    --data-urlencode "username=$KC_ADMIN_USER" --data-urlencode "password=$KC_ADMIN_PASSWORD" | jq -r .access_token
}
TOKEN=$(tok); TOKEN_AT=$SECONDS
api() { # method path [json]
  local m=$1 p=$2 d=${3:-}
  # admin-cli tokens live 60 s; on a loaded host provisioning takes longer (seen: HTTP 401)
  if (( SECONDS - TOKEN_AT > 30 )); then TOKEN=$(tok); TOKEN_AT=$SECONDS; fi
  if [ -n "$d" ]; then
    curl -sS -o /dev/null -w '%{http_code}' -X "$m" "$KC_URL/admin$p" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d "$d"
  else
    curl -fsS -X "$m" "$KC_URL/admin$p" -H "Authorization: Bearer $TOKEN"
  fi
}
ok() { case "$1" in 2*|409) ;; *) echo "keycloak admin call failed: HTTP $1 ($2)" >&2; exit 1;; esac; }

ctl_aud_mapper='{"name":"bb-control-audience","protocol":"openid-connect","protocolMapper":"oidc-audience-mapper","config":{"included.client.audience":"bb-control","access.token.claim":"true","id.token.claim":"false"}}'
amr_mapper='{"name":"amr","protocol":"openid-connect","protocolMapper":"oidc-amr-mapper","config":{"access.token.claim":"true","id.token.claim":"true","introspection.token.claim":"true"}}'
aud_mapper='{"name":"bb-gateway-audience","protocol":"openid-connect","protocolMapper":"oidc-audience-mapper","config":{"included.custom.audience":"bb-gateway","access.token.claim":"true","id.token.claim":"false"}}'

realm() {
  local j; j=$(jq -nc --arg r "$1" '{realm:$r,enabled:true,accessTokenLifespan:300,bruteForceProtected:false}')
  ok "$(api POST /realms "$j")" "realm $1"
}
client() { # realm json
  local j=$2
  ok "$(api POST "/realms/$1/clients" "$j")" "client in $1"
}
user() { # realm name password
  local j; j=$(jq -nc --arg u "$2" --arg p "$3" '{username:$u,enabled:true,emailVerified:true,firstName:$u,lastName:"dev",email:($u+"@example.invalid"),credentials:[{type:"password",value:$p,temporary:false}]}')
  ok "$(api POST "/realms/$1/users" "$j")" "user $2"
}

realm blackbox
ok "$(api POST /realms/blackbox/roles '{"name":"opentdf-admin"}')" role
ok "$(api POST /realms/blackbox/roles '{"name":"opentdf-standard"}')" role
ok "$(api POST /realms/blackbox/roles '{"name":"bb-grant-admin"}')" role
client blackbox '{"clientId":"bb-control","enabled":true,"publicClient":false,"bearerOnly":false,"standardFlowEnabled":false,"directAccessGrantsEnabled":false,"serviceAccountsEnabled":false,"secret":"'"$BB_CONTROL_SECRET"'"}'
# BB_PORTAL_ORIGIN (optional, make demo-up): the web app's origin; its "/" redirect and CORS origin are added.
portal_redirects='"http://localhost:18300/*","http://127.0.0.1/callback"'; portal_origins=''
if [ -n "${BB_PORTAL_ORIGIN:-}" ]; then portal_redirects+=',"'"$BB_PORTAL_ORIGIN"'/"'; portal_origins='"webOrigins":["'"$BB_PORTAL_ORIGIN"'"],'; fi
client blackbox '{"clientId":"bb-portal","enabled":true,"publicClient":true,"standardFlowEnabled":true,"directAccessGrantsEnabled":false,"redirectUris":['"$portal_redirects"'],'"$portal_origins"'"attributes":{"pkce.code.challenge.method":"S256","dpop.bound.access.tokens":"true"},"protocolMappers":['"$ctl_aud_mapper"','"$amr_mapper"']}'
# The desktop also calls the control API's Data Pool routes (protected upload/download): aud bb-control, amr for step-up.
client blackbox '{"clientId":"bb-desktop","enabled":true,"publicClient":true,"standardFlowEnabled":true,"directAccessGrantsEnabled":false,"redirectUris":["http://127.0.0.1/*"],"attributes":{"pkce.code.challenge.method":"S256","dpop.bound.access.tokens":"true"},"protocolMappers":['"$aud_mapper"','"$ctl_aud_mapper"','"$amr_mapper"']}'
CLI='"enabled":true,"publicClient":true,"standardFlowEnabled":true,"directAccessGrantsEnabled":false,"implicitFlowEnabled":false,"redirectUris":["http://127.0.0.1/callback"]'
client blackbox '{"clientId":"bb-dev-cli",'"$CLI"',"attributes":{"pkce.code.challenge.method":"S256","dpop.bound.access.tokens":"true"},"protocolMappers":['"$aud_mapper"']}'
client blackbox '{"clientId":"bb-dev-short",'"$CLI"',"attributes":{"pkce.code.challenge.method":"S256","dpop.bound.access.tokens":"true","access.token.lifespan":"10"},"protocolMappers":['"$aud_mapper"']}'
client blackbox '{"clientId":"bb-dev-noaud",'"$CLI"',"attributes":{"pkce.code.challenge.method":"S256","dpop.bound.access.tokens":"true"}}'
client blackbox '{"clientId":"bb-ent-admin","enabled":true,"publicClient":false,"standardFlowEnabled":false,"directAccessGrantsEnabled":false,"serviceAccountsEnabled":true,"secret":"'"$BB_ENT_ADMIN_SECRET"'","attributes":{"dpop.bound.access.tokens":"true"},"protocolMappers":['"$aud_mapper"']}'
# grant bb-grant-admin to the bb-ent-admin service account
cid=$(api GET "/realms/blackbox/clients?clientId=bb-ent-admin" | jq -r '.[0].id')
said=$(api GET "/realms/blackbox/clients/$cid/service-account-user" | jq -r .id)
role=$(api GET /realms/blackbox/roles/bb-grant-admin)
ok "$(api POST "/realms/blackbox/users/$said/role-mappings/realm" "[$role]")" role-mapping
user blackbox alice "$BB_ALICE_PASSWORD"
user blackbox bob "$BB_BOB_PASSWORD"
user blackbox carol "$BB_CAROL_PASSWORD"
user blackbox dave "$BB_DAVE_PASSWORD"
user blackbox erin "$BB_ERIN_PASSWORD"
# erin (make e2e: a tenant administrator who acts through the control API) is enrolled in TOTP, so
# her tokens satisfy the API's step-up (amr otp). The admin API cannot add an OTP credential to an
# existing user: re-import her (same id, so the token subject is unchanged) with both credentials.
erin=$(api GET "/realms/blackbox/users?username=erin&exact=true" | jq -er '.[0].id')
if ! api GET "/realms/blackbox/users/$erin/credentials" | jq -e 'any(.[]; .type == "otp")' >/dev/null; then
  j=$(jq -nc --arg id "$erin" --arg p "$BB_ERIN_PASSWORD" --arg s "$BB_ERIN_OTP_SECRET" '{ifResourceExists:"OVERWRITE",users:[{id:$id,username:"erin",
    email:"erin@example.invalid",emailVerified:true,enabled:true,firstName:"erin",lastName:"dev",credentials:[{type:"password",value:$p,temporary:false},
    {type:"otp",userLabel:"dev-totp",secretData:({value:$s}|tojson),credentialData:({subType:"totp",digits:6,counter:0,period:30,algorithm:"HmacSHA1"}|tojson)}]}]}')
  ok "$(api POST /realms/blackbox/partialImport "$j")" "erin otp"
fi
# amr references for the browser flow (password form -> pwd, OTP form -> otp), valid 15 min.
api GET /realms/blackbox/authentication/flows/browser/executions | jq -r '.[] | select(.providerId=="auth-username-password-form" or .providerId=="auth-otp-form") | "\(.id) \(.providerId) \(.authenticationConfig // "")"' |
while read -r eid provider cfg; do
  [ -n "$cfg" ] && continue
  ref=pwd; [ "$provider" = auth-otp-form ] && ref=otp
  ok "$(api POST "/realms/blackbox/authentication/executions/$eid/config" '{"alias":"amr-'"$ref"'","config":{"default.reference.value":"'"$ref"'","default.reference.maxAge":"900"}}')" "amr $ref"
done

realm bb-other
client bb-other '{"clientId":"bb-dev-cli",'"$CLI"',"attributes":{"pkce.code.challenge.method":"S256","dpop.bound.access.tokens":"true"},"protocolMappers":['"$aud_mapper"']}'
user bb-other alice "$BB_ALICE_PASSWORD"
sub() { api GET "/realms/$1/users?username=$2&exact=true" | jq -er '.[0].id'; }
{
  echo "BB_ALICE_SUB=$(sub blackbox alice)"
  echo "BB_BOB_SUB=$(sub blackbox bob)"
  echo "BB_CAROL_SUB=$(sub blackbox carol)"
  echo "BB_DAVE_SUB=$(sub blackbox dave)"
  echo "BB_ERIN_SUB=$(sub blackbox erin)"
} >"$SUBS_FILE"
echo "keycloak realms provisioned"
