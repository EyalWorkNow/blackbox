#!/usr/bin/env bash
# Offline tests of restore.sh's pre-flight checks (no database needed; BB_PG_EXEC=false makes any
# server access fail with "cannot query the server", i.e. a run that reaches it PASSED pre-flight).
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
fail=0
mk() { rm -rf "$t/bk"; mkdir -p "$t/bk"; (cd "$t/bk" && printf a >main.dump && printf b >ledger.dump && printf c >globals.sql &&
  for f in main.dump ledger.dump globals.sql; do if command -v sha256sum >/dev/null && sha256sum --version 2>/dev/null | grep -q GNU; then sha256sum $f; else shasum -a 256 $f; fi; done >MANIFEST); }
run() { BB_PG_EXEC=false BB_PG_USER=x BB_BACKUP_DIR="$t/bk" BB_TARGET_MAIN_DB=bb_x BB_MAIN_OWNER=bb_owner BLACKBOX_ENV="${ENVV-dev}" "$@" bash "$here/restore.sh" $FLAG 2>&1; }
FLAG=
expect() { # name want-substring output
  if grep -qF -- "$2" <<<"$3"; then echo "PASS $1"; else echo "FAIL $1: want '$2' got: $3"; fail=1; fi; }
ssh-keygen -q -t ed25519 -N '' -C test -f "$t/key" >/dev/null
printf 'bb-backup namespaces="bb-backup" %s\n' "$(cut -d' ' -f1,2 "$t/key.pub")" >"$t/allowed"
ssh-keygen -q -t ed25519 -N '' -C other -f "$t/other" >/dev/null

mk; expect "intact, unsigned → reaches server (with warning)" "cannot query the server" "$(run env)"
mk; printf X >>"$t/bk/main.dump"; expect "tampered dump refused" "checksum mismatch (main.dump)" "$(run env)"
mk; sed -i.bak '/ledger.dump/d' "$t/bk/MANIFEST"; expect "missing entry refused" "must list exactly" "$(run env)"
mk; (cd "$t/bk" && printf d >extra.sql && shasum -a 256 extra.sql >>MANIFEST); expect "extra entry refused" "must list exactly" "$(run env)"
mk; grep main.dump "$t/bk/MANIFEST" >"$t/dup"; cat "$t/dup" >>"$t/bk/MANIFEST"; expect "duplicate entry refused" "must list exactly" "$(run env)"
mk; ssh-keygen -Y sign -q -f "$t/key" -n bb-backup "$t/bk/MANIFEST"; expect "signed + verified → reaches server" "cannot query the server" "$(run env BB_BACKUP_ALLOWED_SIGNERS="$t/allowed")"
mk; expect "signature required but missing" "MANIFEST.sig missing" "$(run env BB_BACKUP_ALLOWED_SIGNERS="$t/allowed")"
mk; ssh-keygen -Y sign -q -f "$t/other" -n bb-backup "$t/bk/MANIFEST"; expect "wrong signer refused" "does not verify" "$(run env BB_BACKUP_ALLOWED_SIGNERS="$t/allowed")"
mk; ssh-keygen -Y sign -q -f "$t/key" -n bb-backup "$t/bk/MANIFEST"; printf X >>"$t/bk/main.dump"; (cd "$t/bk" && sed -i.bak '/main.dump/d' MANIFEST && shasum -a 256 main.dump >>MANIFEST)
expect "attacker rewrote dump AND MANIFEST → signature refuses" "does not verify" "$(run env BB_BACKUP_ALLOWED_SIGNERS="$t/allowed")"
# Outside dev/test: unsigned refused unless --allow-unsigned; signed accepted.
mk; out=$(ENVV=prod run env); expect "prod unsigned refused" "BB_BACKUP_ALLOWED_SIGNERS is required outside" "$out"
mk; out=$(ENVV= run env); expect "unset env unsigned refused" "BB_BACKUP_ALLOWED_SIGNERS is required outside" "$out"
mk; FLAG=--allow-unsigned; out=$(ENVV=prod run env); FLAG=; expect "prod --allow-unsigned proceeds (integrity only)" "cannot query the server" "$out"
mk; ssh-keygen -Y sign -q -f "$t/key" -n bb-backup "$t/bk/MANIFEST"; out=$(ENVV=prod run env BB_BACKUP_ALLOWED_SIGNERS="$t/allowed"); expect "prod signed proceeds" "cannot query the server" "$out"
exit $fail
