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
# TOTP secrets of the users enrolled in OTP by kc-setup.sh (redemption and the
# admins' destructive actions require MFA).
for u in INVESTOR_ONE INVESTOR_TWO ACME_ADMIN GLOBEX_ADMIN; do
  grep -q "^${u}_OTP_SECRET=" secrets/users.env || printf '%s_OTP_SECRET=%s\n' "$u" "$(r 32)" >>secrets/users.env
done
chmod 600 secrets/*.env
[ -f secrets/app.env ] || printf 'BB_OWNER_PASSWORD=%s\nBB_APP_PASSWORD=%s\n' "$(r)" "$(r)" >secrets/app.env
# DATA-04 revocation ledger (separate database): owner, writer (API), reader (reconciler).
for k in BB_LEDGER_OWNER_PASSWORD BB_LEDGER_WRITER_PASSWORD BB_LEDGER_READER_PASSWORD; do
  grep -q "^$k=" secrets/app.env || printf '%s=%s\n' "$k" "$(r)" >>secrets/app.env
done
[ -f secrets/scope.key ] || openssl rand -hex 32 >secrets/scope.key
[ -f secrets/ledger.key ] || openssl rand -hex 32 >secrets/ledger.key
[ -f secrets/ledger-state.key ] || openssl rand -hex 32 >secrets/ledger-state.key # ledger answers (DATA-06); not in the main DB
chmod 600 secrets/*
