#!/usr/bin/env bash
# make e2e-mutation: each mutant breaks one security check in the source (one or more files:
# several table lines with the same id form ONE mutant), runs the FULL e2e (run.sh, clean stack)
# and is KILLED only if the run fails at the step that guards that check ("STEP <id> FAILED").
# Sources are restored and compared byte-for-byte after every mutant. MUTANTS=E1,E3 runs a subset.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd -P)
ROOT=$(cd "$HERE/../../.." && pwd)
# E3 (verifier-only approval re-check removed) is not listed: it survives because sup.register_capability
# and sup.consume enforce the approval too (see docs/work/evidence/E2E.md).
# id ^ file ^ exact original ^ replacement ^ occurrences ^ step that must fail ^ meaning
IFS= read -r -d '' MUTANTS_TABLE <<'T'
E1^services/control/internal/db/migrations/0200_supervisor.sql^    WHEN c.revoked_at IS NOT NULL THEN 'capability revoked'^    WHEN false THEN 'capability revoked'^1^12^sup.consume ignores capability revocation (online revocation check removed)
E4^services/control/internal/supervisor/authorizers.go^		Params: map[string]string{"method": method}})^		Params: map[string]string{"method": method}}); err = nil^1^9^sandbox Authorizer adapter ignores the Supervisor verdict
E5^services/control/internal/supervisor/issuer.go^	if sp.Operation.Sensitive() {^	if sp.Operation.Sensitive() && false {^1^9^approval requirement removed at issuance (Go issuer + sup.register_capability + table CHECK)
E5^services/control/internal/db/migrations/0200_supervisor.sql^  v_sens := sup.operation_sensitive(v_op);^  v_sens := false;^1^9^
E5^services/control/internal/db/migrations/0200_supervisor.sql^  CHECK (NOT sup.operation_sensitive(operation) OR (request_id IS NOT NULL AND max_uses = 1))^  CHECK (true)^1^9^
T
only=${MUTANTS:-}
killed=0; total=0
mkdir -p "$HERE/.mut"
ids=$(printf '%s' "$MUTANTS_TABLE" | cut -d'^' -f1 | awk 'NF && !s[$0]++')
apply() { # file orig repl count
  ORIG="$2" REPL="$3" N="$4" python3 -c 'import os,sys
p=sys.argv[1]; s=open(p).read(); o=os.environ["ORIG"]; r=os.environ["REPL"]
assert s.count(o)==int(os.environ["N"]), "target count mismatch: %d" % s.count(o)
open(p,"w").write(s.replace(o,r))' "$ROOT/$1"
}
restore_all() {
  local b
  for b in "$HERE"/.mut/*-*.orig; do [ -f "$b" ] && [ -f "$b.path" ] && cp "$b" "$(cat "$b.path")"; done
  rm -f "$HERE"/.mut/*-*.orig "$HERE"/.mut/*-*.orig.path
}
trap restore_all EXIT
for id in $ids; do
  if [ -n "$only" ] && [[ ",$only," != *",$id,"* ]]; then continue; fi
  total=$((total+1)); want=""; what=""; n=0; ok=1
  while IFS='^' read -r mid file orig repl count step meaning; do
    [ "$mid" = "$id" ] || continue
    n=$((n+1)); [ -n "$step" ] && want=$step; [ -n "$meaning" ] && [ -z "$what" ] && what=$meaning
    bak="$HERE/.mut/$id-$(printf '%s' "$file" | tr '/' '_').orig" # one pristine backup per file
    if [ ! -f "$bak" ]; then cp "$ROOT/$file" "$bak"; printf '%s' "$ROOT/$file" >"$bak.path"; fi
    if ! apply "$file" "$orig" "$repl" "$count"; then echo "mutation $id: target not found in $file" >&2; ok=0; break; fi
    echo "mutation $id ($what): $file"; diff "$bak" "$ROOT/$file" | sed 's/^/    /' # proof the mutation applied
  done <<<"$MUTANTS_TABLE"
  if [ "$ok" = 1 ]; then log="$HERE/.mut/$id.log"; bash "$HERE/run.sh" >"$log" 2>&1; rc=$?; fi
  for b in "$HERE"/.mut/"$id"-*.orig; do
    cp "$b" "$(cat "$b.path")"
    if ! cmp -s "$b" "$(cat "$b.path")"; then echo "mutation $id: source NOT restored" >&2; exit 2; fi
    rm -f "$b" "$b.path"
  done
  [ "$ok" = 1 ] || exit 2
  if grep -q "stack failed to start" "$log"; then
    echo "mutation $id: INVALID (stack did not start; see $log)" >&2
  elif [ "$rc" -ne 0 ] && grep -q "STEP $want FAILED" "$log"; then
    echo "mutation $id: KILLED at step $want ($(grep -m1 "FAIL \[" "$log" | cut -c1-220))"; killed=$((killed+1))
  else
    echo "mutation $id: SURVIVED or failed elsewhere (rc=$rc; first failure: $(grep -m1 'FAIL \[' "$log" | cut -c1-200))" >&2
  fi
done
echo "mutation: $killed/$total killed"
[ "$killed" -eq "$total" ]
