#!/usr/bin/env bash
# Generates DEV-ONLY random credentials once into ./secrets (git-ignored).
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p secrets && chmod 700 secrets
# Random alphanumeric string of length $1 (default 32). Not `tr </dev/urandom | head`: under
# `set -o pipefail` tr dies of SIGPIPE when head exits, which aborted this script at random.
r() { local n=${1:-32}; openssl rand -base64 $((n * 2)) | LC_ALL=C tr -dc 'A-Za-z0-9' | cut -c1-"$n"; }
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
# + the Supervisor console's tenant-bound kill/audit roles and the (dev) Supervisor admin that binds tenants.
for k in BB_LEDGER_OWNER_PASSWORD BB_LEDGER_WRITER_PASSWORD BB_LEDGER_READER_PASSWORD BB_SUP_KILL_PASSWORD BB_SUP_AUDIT_PASSWORD BB_SUP_ADMIN_PASSWORD; do
  grep -q "^$k=" secrets/app.env || printf '%s=%s\n' "$k" "$(r)" >>secrets/app.env
done
# Rollback anchor (ADR-0010), DEV ONLY: WORM credentials and a DEV Ed25519 checkpoint key
# (seed for the reconciler's dev signer, public key pinned in its configuration).
if [ ! -f secrets/anchor.env ]; then
  ak=$(r 20); sk=$(r 40)
  printf 'RUSTFS_ACCESS_KEY=%s\nRUSTFS_SECRET_KEY=%s\n' "$ak" "$sk" >secrets/worm.env
  openssl genpkey -algorithm ed25519 -outform DER -out secrets/anchor-dev.der 2>/dev/null
  printf 'access_key_id=%s\nsecret_access_key=%s\n' "$ak" "$sk" >secrets/worm.cred
  printf 'BB_ANCHOR_DEV_SEED=%s\nBB_ANCHOR_PUBLIC_KEY=%s\n' \
    "$(tail -c 32 secrets/anchor-dev.der | xxd -p -c 64)" \
    "$(openssl pkey -inform DER -in secrets/anchor-dev.der -pubout -outform DER | base64 | tr -d '\n')" >secrets/anchor.env
  rm -f secrets/anchor-dev.der
fi
[ -f secrets/scope.key ] || openssl rand -hex 32 >secrets/scope.key
[ -f secrets/ledger.key ] || openssl rand -hex 32 >secrets/ledger.key
[ -f secrets/ledger-state.key ] || openssl rand -hex 32 >secrets/ledger-state.key # ledger answers (DATA-06); not in the main DB
find secrets -maxdepth 1 -type f -exec chmod 600 {} +   # files only (demo state dirs live here too)
