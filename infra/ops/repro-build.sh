#!/usr/bin/env bash
# Reproducible-build check (docs/ops/supply-chain.md §Reproducible builds): builds each Go
# release binary twice from two separate copies of the committed tree (git archive HEAD),
# at different paths, with empty build caches, and compares SHA-256.
# Flags: -trimpath (no local paths), -buildvcs=false (no VCS stamp; git archive has no .git),
# CGO_ENABLED=0 (no host C toolchain in the output). Go embeds no timestamps, so
# SOURCE_DATE_EPOCH is not needed for these binaries.
# Usage: infra/ops/repro-build.sh [workdir]     (exit 1 if any pair differs)
set -euo pipefail
root=$(git rev-parse --show-toplevel)
work=${1:-$(mktemp -d)}
mkdir -p "$work"
targets=(".:services/control/cmd/control" ".:services/control/cmd/bbkasdecide" ".:services/control/cmd/bbauditverify" "services/bbhelper:." "services/bbhelper:cmd/bbkasgw")
rc=0
for i in 1 2; do
  mkdir -p "$work/src$i/tree-$i" "$work/cache$i" "$work/out$i"
  git -C "$root" archive HEAD | tar -x -C "$work/src$i/tree-$i"
done
for t in "${targets[@]}"; do
  mod=${t%%:*} pkg=${t#*:}
  n=$(basename "$mod/${pkg%.}")
  for i in 1 2; do
    (cd "$work/src$i/tree-$i/$mod" && GOCACHE="$work/cache$i" CGO_ENABLED=0 GOFLAGS=-mod=readonly \
      go build -trimpath -buildvcs=false -o "$work/out$i/$n" "./$pkg")
  done
  h1=$(shasum -a 256 "$work/out1/$n" | cut -d' ' -f1); h2=$(shasum -a 256 "$work/out2/$n" | cut -d' ' -f1)
  if [ "$h1" = "$h2" ]; then echo "REPRODUCIBLE $n $h1"; else echo "DIFFERS $n $h1 $h2"; rc=1; fi
done
echo "go: $(go version)  commit: $(git -C "$root" rev-parse HEAD)"
exit $rc
