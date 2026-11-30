#!/usr/bin/env bash
# make ent-mutation: mutation checks (M1-M12). Each mutant breaks one security check in the source,
# runs the full demo from a clean state, and is KILLED only if the demo fails at the step
# that guards that check. Sources are always restored. MUTANTS=M1,M3 runs a subset.
# Not listed: the gateway's policy-asset == capability-asset check (gateway.go) is masked by two
# other layers (execution-time re-check and KAS ABAC); its mutant survives, see TDF-GW.md.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd -P)
ROOT=$(cd "$HERE/../../.." && pwd)
GW=services/bbhelper/internal/gateway/gateway.go
DEC=services/bbhelper/internal/decision/decision.go
CTL=services/control/cmd/bbkasdecide/main.go
CAP=services/control/internal/kascap/kascap.go
# id ^ file ^ exact original ^ replacement ^ step that must fail ^ meaning  ('^' separates: patterns contain '|')
MUTANTS_TABLE=$(cat <<'T'
M1^DEC^		return false, ErrPending^		return true, nil^U^gateway execution-time re-check fails OPEN when the DB is not reconciled
M2^GW^	case !ok:^	case !ok && false:^9^gateway execution-time re-check ignores a control-plane deny (revoked within capability lifetime)
M3^GW^		if tenant != "" && (d.Tenant != tenant || d.Asset != asset) {^		if tenant != "" && asset != "" && false {^I4^gateway accepts several tenants/assets in one rewrap
M4^CTL^		if ca == nil || clientID(r) != GatewayClient {^		if ca == nil || clientID(r) == "" {^T5^control plane accepts any dev-CA client cert for the re-check
M5^CTL^		res, err := d.Revoke(r.Context(), in.Tenant, in.Grant)^		res, err := "change", error(nil)^7^revoke endpoint reports success without the ledgered revocation
M6^CAP^		jwt.WithKeySet(set, jws.WithInferAlgorithmFromKey(true)),^		jwt.WithKeySet(set, jws.WithInferAlgorithmFromKey(true)), jwt.WithVerify(false),^G5^control does not verify the end-user token signature (compromised gateway forges identity)
M7^CAP^	if err := a.replay.Use(u.Subject, u.JKT, u.proofJTI, u.proofExp, a.now()); err != nil {^	if err := error(nil); err != nil {^G2^control never records DPoP jtis (no replay protection)
M8^CAP^	if err1 != nil || err2 != nil || got != want {^	if err1 != nil || err2 != nil || got != want && false {^G4^control does not bind the proof to the requested asset (htu)
M9^CAP^		return "", time.Time{}, errors.New("DPoP proof iat outside window (expired or future)")^		_ = 0^G6^control accepts expired DPoP proofs
M11^CTL^Ledger: ledger.Store{Pool: lp, StateKey: lsk}, Anchor: an, DisableAnchor: noAnchor}^Ledger: ledger.Store{Pool: lp, StateKey: lsk}, Anchor: an, DisableAnchor: noAnchor || an != nil}^R^control decisions ignore the rollback anchor (joint DB+ledger rollback)
M12^CTL^LedgerID: e["BBKD_LEDGER_ID"], Anchor: an, DisableAnchor: noAnchor}^LedgerID: e["BBKD_LEDGER_ID"], Anchor: an, DisableAnchor: noAnchor || an != nil}^R^reconciler ignores the rollback anchor (reconciles a jointly restored DB+ledger)
M10^CTL^		if clientID(r) != GatewayClient || ca == nil {^		if clientID(r) == "" || ca == nil {^G0^capability endpoint accepts any dev-CA client cert
T
)
only=${MUTANTS:-}
killed=0; total=0
while IFS='^' read -r id f orig repl want what; do
  [ -z "$id" ] && continue
  if [ -n "$only" ] && [[ ",$only," != *",$id,"* ]]; then continue; fi
  total=$((total+1))
  case $f in GW) file=$GW;; DEC) file=$DEC;; CTL) file=$CTL;; CAP) file=$CAP;; esac
  src="$ROOT/$file"; bak="$HERE/.state-mut.orig"; log="$HERE/.state-mutation-$id.log"
  cp "$src" "$bak"
  trap 'cp "$bak" "$src"' EXIT
  if ! ORIG="$orig" REPL="$repl" python3 -c 'import os,sys
p=sys.argv[1]; s=open(p).read(); o=os.environ["ORIG"]; r=os.environ["REPL"]
assert s.count(o)==1, "target must occur exactly once"
open(p,"w").write(s.replace(o,r))' "$src"; then
    echo "mutation $id: target not found in $file" >&2; cp "$bak" "$src"; exit 2
  fi
  echo "mutation $id ($what): $file"; diff "$bak" "$src" | sed 's/^/    /'
  bash "$HERE/demo.sh" >"$log" 2>&1; rc=$?
  cp "$bak" "$src"; trap - EXIT
  if grep -q "stack failed to start" "$log"; then
    echo "mutation $id: INVALID (mutant did not build or the stack did not start; see $log)" >&2
  elif [ "$rc" -ne 0 ] && grep -q "STEP $want FAILED" "$log"; then
    echo "mutation $id: KILLED at step $want ($(grep -m1 "FAIL \[" "$log" | cut -c1-160))"; killed=$((killed+1))
  else
    echo "mutation $id: SURVIVED or failed elsewhere (rc=$rc; first failure: $(grep -m1 'FAILED' "$log" | cut -c1-120))" >&2
  fi
done <<<"$MUTANTS_TABLE"
echo "mutation: $killed/$total killed"
[ "$killed" -eq "$total" ]
