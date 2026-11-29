#!/usr/bin/env bash
# make ent-mutation: mutation check for the gateway revocation check. Temporarily breaks
# grants.Store.Allowed so it ignores revocation, runs the full demo from a clean state, and
# passes only if the demo FAILS at step 9 (revoked user denied). The source is always restored.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd -P)
ROOT=$(cd "$HERE/../../.." && pwd)
F="$ROOT/services/bbhelper/internal/grants/grants.go"
BAK="$HERE/.state-grants.go.orig"
LOG="$HERE/.state-mutation.log"
cp "$F" "$BAK"
trap 'cp "$BAK" "$F"' EXIT
pat='if g.Subject == subject && g.Tenant == tenant && g.RevokedAt == nil {'
grep -qF "$pat" "$F" || { echo "mutation: target not found" >&2; exit 2; }
# The first occurrence is Allowed(): make it ignore revocation.
awk -v done=0 '!done && index($0, "g.RevokedAt == nil {") { sub(/ && g\.RevokedAt == nil/, " /* MUTANT: revocation ignored */"); done=1 } { print }' "$BAK" >"$F"
echo "mutation: applied:"
diff "$BAK" "$F"
bash "$HERE/demo.sh" 2>&1 | tee "$LOG"
rc=${PIPESTATUS[0]}
if [ "$rc" -ne 0 ] && grep -q "STEP 9 FAILED" "$LOG"; then
  echo "mutation: KILLED (demo failed at step 9 as required)"
  exit 0
fi
echo "mutation: SURVIVED or failed elsewhere (rc=$rc)" >&2
exit 1
