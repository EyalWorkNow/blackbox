#!/usr/bin/env bash
# Scoped cargo audit with EXPIRING, justified exceptions (docs/security/e2ee-proto-advisories.md).
#   infra/ops/cargo-audit-scoped.sh <crate-dir>
# - Exceptions come only from infra/ops/audit-exceptions.txt and only for dirs in EXCEPTION_DIRS
#   (non-shipped prototypes). Any exception for another dir (e.g. the desktop app) fails the job.
# - An exception past its expiry date fails the job (no silent extension), as does a missing
#   justification file.
# - For an exception dir, the crate must be isolated: not a workspace member of, path/git dependency
#   of, or package in the lock file of any shipped Rust artifact (SHIPPED_DIRS).
# Test hooks: BB_TODAY (YYYY-MM-DD), CARGO_AUDIT (command, default "cargo audit"), BB_AUDIT_EXCEPTIONS (file).
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"
dir=${1:?usage: cargo-audit-scoped.sh <crate-dir>}
EXCEPTION_DIRS="crates/e2ee-proto"
SHIPPED_DIRS=${BB_SHIPPED_DIRS:-apps/desktop/src-tauri}   # test hook: BB_SHIPPED_DIRS
today=${BB_TODAY:-$(date -u +%Y-%m-%d)}
ignores=() fail=0
while read -r d id exp just; do
  [ -z "${d:-}" ] || [ "${d#\#}" != "$d" ] && continue
  case " $EXCEPTION_DIRS " in *" $d "*) ;; *) echo "EXCEPTION REFUSED: $id for $d (exceptions are allowed only for: $EXCEPTION_DIRS)"; fail=1; continue ;; esac
  [ "$d" = "$dir" ] || continue
  [ -f "$just" ] || { echo "EXCEPTION INVALID: $id justification file $just missing"; fail=1; continue; }
  if [[ "$today" > "$exp" ]]; then
    echo "EXCEPTION EXPIRED: $id for $d expired on $exp (today $today) — upgrade the dependency or get a new owner decision"; fail=1; continue
  fi
  echo "EXCEPTION ACTIVE: $id for $d until $exp (justification: $just)"
  ignores+=(--ignore "$id")
done < "${BB_AUDIT_EXCEPTIONS:-infra/ops/audit-exceptions.txt}"
if [ ${#ignores[@]} -gt 0 ]; then
  name=$(sed -n 's/^name *= *"\(.*\)"/\1/p' "$dir/Cargo.toml" | head -1)
  for s in $SHIPPED_DIRS; do
    [ -f Cargo.toml ] && grep -q '^\[workspace\]' Cargo.toml && { echo "ISOLATION: a root Cargo workspace exists"; fail=1; }
    if grep -qE "^name = \"$name\"" "$s/Cargo.lock" || grep -qE "(path|git) *=.*$(basename "$dir")" "$s/Cargo.toml"; then
      echo "ISOLATION BROKEN: $name is part of the shipped artifact $s — exception refused"; fail=1
    else
      echo "isolation: $name is not in $s/Cargo.lock nor a path/git dependency of $s"
    fi
  done
fi
[ "$fail" = 0 ] || exit 1
cd "$dir"
${CARGO_AUDIT:-cargo audit} ${ignores[@]+"${ignores[@]}"}
