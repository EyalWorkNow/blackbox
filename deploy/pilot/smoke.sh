#!/usr/bin/env bash
# BLACKBOX pilot smoke test: readiness (both databases, ledger reconciled, rollback anchor), OIDC discovery and
# the web app + API through the public names, one API call (unauthenticated -> refused), the key gateway, and
# the Keycloak admin console NOT published. Read-only. PILOT_SMOKE_RESOLVE=<ip:port> pins the public names
# to another address (local proof); in production they resolve through DNS.
set -uo pipefail
H=${PILOT_HOME:?}; set -a; . "$H/pilot.env"; set +a
P=$PILOT_PROJECT
CURL_IMG=curlimages/curl:8.11.1@sha256:c1fe1679c34d9784c1b0d1e5f62ac0a79fca01fb6377cdd33e90473c6f9f9a69
fail=0
chk() { if [ "$2" = "$3" ]; then printf 'PASS  %-58s %s\n' "$1" "$2"; else printf 'FAIL  %-58s got %s, want %s\n' "$1" "$2" "$3"; fail=1; fi; }
pub() { # host path -> "code body"
  local a=(-s --max-time 15 -o /tmp/bbpilot-smoke.$$ -w '%{http_code}')
  if [ -n "${PILOT_SMOKE_RESOLVE:-}" ]; then
    a+=(--resolve "$1:443:${PILOT_SMOKE_RESOLVE%:*}" --connect-to "$1:443:${PILOT_SMOKE_RESOLVE}")
  fi
  [ -z "${PILOT_EXTRA_CA_FILE:-}" ] || a+=(--cacert "$PILOT_EXTRA_CA_FILE")
  curl "${a[@]}" "https://$1$2"
}
body() { cat /tmp/bbpilot-smoke.$$ 2>/dev/null; }
r=$(docker run --rm --network "container:$P-control" "$CURL_IMG" -s --max-time 10 -o /dev/null -w '%{http_code}' http://127.0.0.1:8081/readyz)
chk "control /readyz (db, ledger, authz_ready, rollback_anchor)" "$r" 200
docker run --rm --network "container:$P-control" "$CURL_IMG" -s --max-time 10 http://127.0.0.1:8081/readyz; echo
chk "OIDC discovery https://$PILOT_HOST/auth/realms/blackbox" "$(pub "$PILOT_HOST" /auth/realms/blackbox/.well-known/openid-configuration)" 200
iss=$(body | sed -n 's/.*"issuer":"\([^"]*\)".*/\1/p')
chk "  issuer" "$iss" "https://$PILOT_HOST/auth/realms/blackbox"
chk "  DPoP supported (dpop_signing_alg_values_supported)" "$(body | grep -c dpop_signing_alg_values_supported)" 1
chk "web app https://$PILOT_HOST/" "$(pub "$PILOT_HOST" /)" 200
chk "API GET /v1/healthz" "$(pub "$PILOT_HOST" /v1/healthz)" 200
chk "API GET /v1/workspaces without a token -> refused" "$(pub "$PILOT_HOST" /v1/workspaces)" 401
chk "  error code" "$(body | sed -n 's/.*"code":"\([A-Z_]*\)".*/\1/p')" AUTH_REQUIRED
chk "key gateway https://$PILOT_KAS_HOST/healthz" "$(pub "$PILOT_KAS_HOST" /healthz)" 200
chk "Keycloak admin console not published" "$(pub "$PILOT_HOST" /auth/admin/)" 404
chk "Keycloak master realm not published" "$(pub "$PILOT_HOST" /auth/realms/master/.well-known/openid-configuration)" 404
for s in openbao keycloak kasdecide reconciler control gateway platform; do
  chk "container $P-$s running" "$(docker inspect -f '{{.State.Running}}' "$P-$s" 2>/dev/null)" true
done
chk "OpenBao sealed" "$(docker exec "$P-openbao" bao status -format=json 2>/dev/null | sed -n 's/.*"sealed": *\([a-z]*\).*/\1/p')" false
gr=$(docker run --rm --network "$P-net" -e CA="$(cat "$H/secrets/tls/ca.pem")" --entrypoint sh "$CURL_IMG" -c \
  'printf "%s\n" "$CA" >/tmp/ca.pem; exec curl -s -o /dev/null -w "%{http_code}" --max-time 10 --cacert /tmp/ca.pem https://openbao:8200/v1/sys/generate-root/attempt')
echo "      OpenBao root-generation window: $([ "$gr" = 200 ] && echo OPEN || echo "closed (HTTP $gr)")"
chk "OpenBao root generation refused without a token (window closed)" "$([ -n "$gr" ] && [ "$gr" != 200 ] && echo refused || echo "OPEN/unknown ($gr)")" refused
ttl=$(PILOT_HOME="$H" bash "$(dirname "$0")/ship.sh" signer-ttl 2>/dev/null || echo 0)
chk "OpenBao signer token valid for more than 7 days (ship.sh renew-signer)" "$([ "${ttl:-0}" -gt 604800 ] && echo yes || echo "no (ttl ${ttl}s)")" yes
for s in kasdecide reconciler control; do
  chk "$s runs in production mode (no dev/test setting)" "$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$P-$s" | grep -cE '^(BLACKBOX|BBKD)_ENV=(dev|test)$|disabled-dev-only|SAME_UID')" 0
done
rm -f /tmp/bbpilot-smoke.$$
[ $fail = 0 ] && echo "SMOKE PASSED" || { echo "SMOKE FAILED"; exit 1; }
