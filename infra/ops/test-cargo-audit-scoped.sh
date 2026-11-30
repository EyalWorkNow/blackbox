#!/usr/bin/env bash
# Offline tests of cargo-audit-scoped.sh (stubbed cargo audit, date override).
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
fail=0
run() { BB_TODAY=$1 CARGO_AUDIT="echo STUB-AUDIT" BB_AUDIT_EXCEPTIONS="${BB_AUDIT_EXCEPTIONS:-$here/audit-exceptions.txt}" bash "$here/cargo-audit-scoped.sh" "$2" 2>&1; echo "exit $?"; }
expect() { if grep -qF -- "$2" <<<"$3"; then echo "PASS $1"; else echo "FAIL $1: want '$2' got: $3"; fail=1; fi; }
out=$(run 2026-12-01 crates/e2ee-proto)
expect "before expiry: ignore passed, isolation checked" "STUB-AUDIT --ignore RUSTSEC-2026-0620" "$out"
expect "before expiry: isolation line" "isolation: e2ee-proto is not in apps/desktop/src-tauri/Cargo.lock" "$out"
out=$(run 2026-12-13 crates/e2ee-proto); expect "on expiry day still active" "STUB-AUDIT --ignore RUSTSEC-2026-0620" "$out"
out=$(run 2026-12-14 crates/e2ee-proto); expect "after expiry fails" "EXCEPTION EXPIRED: RUSTSEC-2026-0620" "$out"; expect "after expiry exit 1" "exit 1" "$out"
out=$(run 2026-12-01 apps/desktop/src-tauri); expect "desktop: audit runs" "STUB-AUDIT" "$out"; expect "desktop: exit 0" "exit 0" "$out"
grep -q -- "--ignore" <<<"$out" && { echo "FAIL desktop got an ignore"; fail=1; } || echo "PASS desktop audited with no ignores"
# An exception entry for the shipped desktop app is refused outright.
tmp=$(mktemp); cp "$here/audit-exceptions.txt" "$tmp"
echo "apps/desktop/src-tauri RUSTSEC-2099-0001 2099-01-01 docs/security/e2ee-proto-advisories.md" >>"$tmp"
out=$(BB_AUDIT_EXCEPTIONS="$tmp" run 2026-12-01 apps/desktop/src-tauri); rm -f "$tmp"
expect "exception for desktop refused" "EXCEPTION REFUSED: RUSTSEC-2099-0001" "$out"; expect "exception for desktop exit 1" "exit 1" "$out"
# Expiry validation: format, "never", far future (> 30 days), and a valid date within 30 days.
bad() { # name expiry want
  local f; f=$(mktemp); printf 'crates/e2ee-proto RUSTSEC-2026-0620 %s docs/security/e2ee-proto-advisories.md\n' "$2" >"$f"
  local o; o=$(BB_AUDIT_EXCEPTIONS="$f" run 2026-12-01 crates/e2ee-proto); rm -f "$f"
  expect "$1" "$3" "$o"; expect "$1 exit 1" "exit 1" "$o"; }
bad "expiry 'never' refused" never "not a YYYY-MM-DD date"
bad "expiry malformed refused" 2026-1-1 "not a YYYY-MM-DD date"
bad "expiry impossible date refused" 2026-02-30 "not a YYYY-MM-DD date"
bad "expiry ISO basic format refused" 20261213 "not a YYYY-MM-DD date"
bad "expiry ISO week format refused" 2026-W50-7 "not a YYYY-MM-DD date"
bad "expiry far future refused" 2099-01-01 "days ahead (max 30)"
bad "expiry 31 days ahead refused" 2027-01-01 "days ahead (max 30)"
f=$(mktemp); printf 'crates/e2ee-proto RUSTSEC-2026-0620 2026-12-31 docs/security/e2ee-proto-advisories.md\n' >"$f"
out=$(BB_AUDIT_EXCEPTIONS="$f" run 2026-12-01 crates/e2ee-proto); rm -f "$f"; expect "expiry 30 days ahead accepted" "STUB-AUDIT --ignore RUSTSEC-2026-0620" "$out"
# A shipped dir whose Cargo.lock/Cargo.toml is missing makes isolation unverifiable: refused.
out=$(BB_SHIPPED_DIRS="does/not/exist" run 2026-12-01 crates/e2ee-proto)
expect "missing shipped lock refuses the exception" "ISOLATION UNVERIFIABLE" "$out"; expect "missing shipped lock exit 1" "exit 1" "$out"
# If the prototype ever becomes part of a shipped artifact, the exception is refused.
root=$(git -C "$here" rev-parse --show-toplevel)
fake="$root/.bb-isolation-test-$$"; mkdir -p "$fake"; trap 'rm -rf "$fake"' EXIT
printf '[package]\nname = "fake-shipped"\n' >"$fake/Cargo.toml"; printf '[[package]]\nname = "e2ee-proto"\nversion = "0.0.0"\n' >"$fake/Cargo.lock"
out=$(BB_SHIPPED_DIRS="${fake#"$root"/}" run 2026-12-01 crates/e2ee-proto)
expect "prototype inside a shipped lock refuses the exception" "ISOLATION BROKEN" "$out"; expect "isolation broken exit 1" "exit 1" "$out"
exit $fail
