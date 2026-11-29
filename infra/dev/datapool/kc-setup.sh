#!/usr/bin/env bash
# Imports the reusable realm (keycloak/realm-blackbox.json: clients only, no
# users, no secrets) into a running Keycloak, then creates DEV-ONLY synthetic
# users whose passwords come from secrets/users.env. Idempotent.
# Usage: kc-setup.sh [container]   (default bb-pool-kc)
set -euo pipefail
cd "$(dirname "$0")"
c=${1:-bb-pool-kc}
set -a; . secrets/kc.env; . secrets/users.env; set +a
kc() { docker exec -i "$c" /opt/keycloak/bin/kcadm.sh "$@"; }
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
echo "keycloak realm 'blackbox' ready"
