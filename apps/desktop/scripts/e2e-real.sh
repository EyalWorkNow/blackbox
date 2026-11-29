#!/usr/bin/env bash
# Real desktop decrypt end-to-end on this machine (macOS verified; DEV ONLY):
#   upload (bbhelper protect) -> login (PKCE, loopback) -> decrypt via KAS through the
#   gateway -> revoke -> decrypt denied, driven through the viewer's open pipeline
#   (src-tauri/examples/e2e_real_helper.rs) with the OS keystore as session cache.
#
# The OpenTDF stack (infra/dev/opentdf) is started from a generated copy with ports
# shifted to 56500-56599 and containers/images/network named bb-d-* so it cannot collide
# with other stacks (the TLS client identities bb-ent-gateway/bb-ent-admin are kept: the
# control plane authorises those names). The copy lives in apps/desktop/.e2e-stack/
# (gitignored, removed at the end with the stack). BB_E2E_KEEP=1 leaves the stack up.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd -P)"
root="$(cd "$here/../.." && pwd -P)"
stack="$here/.e2e-stack"
step() { printf '\n[e2e] %s\n' "$*"; }

step "generating port-shifted stack copy (18100->56500 ... 18180->56580, bb-ent-* -> bb-d-*)"
rm -rf "$stack"; mkdir -p "$stack"
cp "$root"/infra/dev/opentdf/{compose.yaml,up.sh,down.sh,opentdf.yaml,provision-keycloak.sh} "$stack/"
for f in "$stack"/*; do
  sed -i.bak -e 's/18100/56500/g; s/18101/56501/g; s/18102/56502/g; s/18103/56503/g; s/18180/56580/g; s/18181/56581/g; s/18199/56599/g' \
    -e 's/container_name: bb-ent-/container_name: bb-d-/; s/bb-ent-\([a-z]*\):dev/bb-d-\1:dev/g; s/"bb-ent-\$i:dev"/"bb-d-$i:dev"/' \
    -e 's/bb-ent-net/bb-d-net/; s/bb-ent-gw-state/bb-d-gw-state/; s/-p bb-ent/-p bb-d/; s/^name: bb-ent$/name: bb-d/' \
    -e "s#ROOT=\$(cd \"\$HERE/../../..\" && pwd)#ROOT='$root'#" "$f"
  rm -f "$f.bak"
done
# The Docker VM is shared with other workstreams; Keycloak's first start can take minutes.
sed -i.bak 's/for _ in $(seq 120)/for _ in $(seq 600)/' "$stack/up.sh" && rm -f "$stack/up.sh.bak"
chmod +x "$stack"/*.sh
if grep -nE '181[0-9]{2}' "$stack"/compose.yaml "$stack"/up.sh "$stack"/opentdf.yaml; then echo "unshifted port left" >&2; exit 1; fi

cleanup() {
  local rc=$?
  if [ "${BB_E2E_KEEP:-0}" != 1 ]; then
    step "tearing down bb-d stack"
    BB_ENT_PURGE=1 bash "$stack/down.sh" >/dev/null 2>&1 || true
    rm -rf "$stack"
  fi
  exit "$rc"
}
trap cleanup EXIT
BB_ENT_PURGE=1 bash "$stack/down.sh" >/dev/null 2>&1 || true

# Colima's port forwarder can hold a host port for a while after a teardown.
for p in 56500 56501 56502 56503 56580; do
  for _ in $(seq 60); do lsof -nP -iTCP:$p -sTCP:LISTEN >/dev/null 2>&1 || break; sleep 2; done
done
step "starting stack"
bash "$stack/up.sh"
# shellcheck disable=SC1091
source "$stack/.state/env"

work="$(mktemp -d)"
bin="$work/bin"; mkdir -p "$bin" "$work/tmp" "$work/audit"
step "building real bbhelper, bbent-browser (test browser), e2e harness"
(cd "$root/services/bbhelper" && go build -trimpath -o "$bin/bbhelper" . && go build -tags ent -trimpath -o "$bin/bbent-browser" ./cmd/bbent-browser)
(cd "$here/src-tauri" && cargo build --locked --example e2e_real_helper --example forensic_scan)
tdir="${CARGO_TARGET_DIR:-$here/src-tauri/target}"
export BB_AUDIT_LOG="$work/audit/client-audit.jsonl"

# Plays the user's browser for the CLI protect step (same tool the harness uses).
login_agent() {
  local l
  while IFS= read -r l; do
    if [[ "$l" == "BB_LOGIN_URL "* ]]; then "$bin/bbent-browser" "${l#BB_LOGIN_URL }"; else echo "  helper: $l"; fi
  done
}
step "upload: protect a synthetic PDF with a unique plaintext marker (alice logs in via PKCE)"
marker="BBE2EMARKER-$(openssl rand -hex 8)"
printf '%%PDF-1.4\n%% %s\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]>>endobj\ntrailer<</Root 1 0 R>>\n%%%%EOF\n' "$marker" >"$work/fixture.pdf"
plain_sha="$(shasum -a 256 "$work/fixture.pdf" | cut -d' ' -f1)"
box="$work/fixture.pdf.blackbox"
BB_E2E_USER=alice BB_E2E_PASSWORD="$BB_ALICE_PASSWORD" "$bin/bbhelper" protect --in "$work/fixture.pdf" --out "$box" \
  --tenant "$BB_TENANT_A" --asset-id "$BB_ASSET_A" --classification confidential \
  2> >(login_agent)
echo "  plaintext sha256=$plain_sha; container $(wc -c <"$box" | tr -d ' ') bytes"
if grep -q "$marker" "$box"; then echo "marker visible in container" >&2; exit 1; fi
echo "  marker not present in the container bytes (encrypted)"
rm -f "$work/fixture.pdf" # from here on the plaintext must exist nowhere on disk

step "viewer open pipeline end-to-end"
TMPDIR="$work/tmp" BB_E2E_HELPER="$bin/bbhelper" BB_E2E_BROWSER="$bin/bbent-browser" BB_E2E_ADMIN="$BB_ENT_STATE/bin/bbent-admin" \
BB_E2E_BOX="$box" BB_E2E_PLAIN_SHA="$plain_sha" BB_E2E_MARKER="$marker" BB_E2E_WORK="$work" \
  "$tdir/debug/examples/e2e_real_helper" 2>"$work/harness-stderr.log"
echo "== harness stderr (viewer event lines only):"; cat "$work/harness-stderr.log"
if grep -q "$marker" "$work/harness-stderr.log"; then echo "marker in logs" >&2; exit 1; fi

step "OS-level scan after the run: app/WebKit/cache/crash-report dirs + system temp + run temp"
"$tdir/debug/examples/forensic_scan" --marker "$marker" --extra-dir "$work/tmp"
if [ "$(uname)" = Darwin ]; then
  step "unified log (last 10 min) for the marker"
  n="$(log show --last 10m --style compact 2>/dev/null | grep -c "$marker" || true)"
  echo "  unified-log lines containing marker: $n"; test "$n" = 0
  step "Spotlight: mdfind for the marker"
  m="$( { mdfind "$marker" 2>/dev/null || true; } | wc -l | tr -d ' ')"
  echo "  Spotlight hits (fixture already deleted): $m"; test "$m" = 0
fi
rm -rf "$work"
echo; echo "e2e-real: PASS"
