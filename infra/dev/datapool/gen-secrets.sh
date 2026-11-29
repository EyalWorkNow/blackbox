#!/usr/bin/env bash
# Generates DEV-ONLY random credentials once into ./secrets (git-ignored).
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p secrets && chmod 700 secrets
r() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "${1:-32}"; }
[ -f secrets/pg.env ] || printf 'POSTGRES_USER=bb_super\nPOSTGRES_PASSWORD=%s\nPOSTGRES_DB=blackbox\n' "$(r)" >secrets/pg.env
[ -f secrets/kc.env ] || printf 'KC_BOOTSTRAP_ADMIN_USERNAME=bb-kc-admin\nKC_BOOTSTRAP_ADMIN_PASSWORD=%s\n' "$(r)" >secrets/kc.env
[ -f secrets/users.env ] || printf 'ACME_ADMIN_PASSWORD=%s
ACME_ANALYST_PASSWORD=%s
GLOBEX_ADMIN_PASSWORD=%s
INVESTOR_ONE_PASSWORD=%s
INVESTOR_TWO_PASSWORD=%s
OUTSIDER_PASSWORD=%s
' "$(r 20)" "$(r 20)" "$(r 20)" "$(r 20)" "$(r 20)" "$(r 20)" >secrets/users.env
chmod 600 secrets/*.env
[ -f secrets/app.env ] || printf 'BB_OWNER_PASSWORD=%s\nBB_APP_PASSWORD=%s\n' "$(r)" "$(r)" >secrets/app.env
[ -f secrets/scope.key ] || openssl rand -hex 32 >secrets/scope.key
chmod 600 secrets/*
