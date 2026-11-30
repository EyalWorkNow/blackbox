#!/usr/bin/env bash
# Clean-environment installation test (docs/ops/install.md §Clean-environment test).
# Starts a FRESH debian:bookworm container (pinned by digest) that has only what install.md lists, copies
# the committed tree into it (git archive HEAD; no bind mount of the host checkout), installs the documented
# prerequisites, then: make build, the real-binary smoke test, `control config check`, unit tests of the
# control plane, and the integration subset (restore drill, migration guards, readiness) against sibling
# PostgreSQL 18.7 + RustFS 1.0.6 containers on a private Docker network (no host ports).
# Every container/network is prefixed bb-e2-clean and removed at the end.
#   infra/ops/clean-env-test.sh [log-file]
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"
n=${CLEAN_NAME:-bb-e2-clean}
DEBIAN=debian:bookworm@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75
PG=$(sed -n 's/^PG_IMAGE := //p' Makefile) S3=$(sed -n 's/^S3_IMAGE := //p' Makefile)
GO_VERSION=$(sed -n 's/^go //p' go.mod)
cleanup() { docker rm -f "$n" "$n-pg" "$n-s3" >/dev/null 2>&1 || true; docker network rm "$n-net" >/dev/null 2>&1 || true; }
cleanup
# Throwaway credentials travel in 0600 env files, never on a command line.
envd=$(mktemp -d); chmod 700 "$envd"; trap 'cleanup; rm -rf "$envd"' EXIT
pw=$(openssl rand -hex 16) s3pw=$(openssl rand -hex 16)
(umask 077; printf 'POSTGRES_USER=bb_owner\nPOSTGRES_PASSWORD=%s\nPOSTGRES_DB=blackbox\n' "$pw" >"$envd/pg.env"
 printf 'RUSTFS_ACCESS_KEY=bb-it-access\nRUSTFS_SECRET_KEY=%s\n' "$s3pw" >"$envd/s3.env"
 printf 'GO_VERSION=%s\nPGPW=%s\nS3PW=%s\nPGH=%s\nS3H=%s\n' "$GO_VERSION" "$pw" "$s3pw" "$n-pg" "$n-s3" >"$envd/test.env")
docker network create "$n-net" >/dev/null
docker run -d --name "$n-pg" --network "$n-net" --env-file "$envd/pg.env" "$PG" >/dev/null
docker run -d --name "$n-s3" --network "$n-net" --env-file "$envd/s3.env" "$S3" /data >/dev/null
echo "== clean container $DEBIAN (Go $GO_VERSION from go.dev, verified by SHA-256)"
git archive HEAD | docker run -i --name "$n" --network "$n-net" \
  --env-file "$envd/test.env" \
  "$DEBIAN" bash -euo pipefail -c '
mkdir -p /src && tar -x -C /src
step() { printf "\n== %s\n" "$*"; }
step "documented prerequisites (docs/ops/install.md)"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends ca-certificates curl git make gcc libc6-dev openssl python3 postgresql-common >/dev/null
/usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y >/dev/null 2>&1
apt-get install -y -qq --no-install-recommends postgresql-client-18 >/dev/null
arch=$(dpkg --print-architecture)
f=go$GO_VERSION.linux-$arch.tar.gz
want=$(curl -fsSL "https://go.dev/dl/?mode=json&include=all" | python3 -I -c "import json,sys; f=sys.argv[1]; print(next(x[\"sha256\"] for r in json.load(sys.stdin) for x in r[\"files\"] if x[\"filename\"]==f))" "$f")
curl -fsSL -o /tmp/go.tgz "https://go.dev/dl/$f"
echo "$want  /tmp/go.tgz" | sha256sum -c -
tar -C /usr/local -xzf /tmp/go.tgz && export PATH=/usr/local/go/bin:$PATH
go version; pg_dump --version; python3 --version; make --version | sed -n 1p
cd /src
step "go mod download (retried: network only)"
for i in 1 2 3 4 5; do go mod download && (cd services/bbhelper && go mod download) && break; echo "download attempt $i failed; retrying"; sleep 10; done
step "make build"
make build
step "make smoke (real binary: refuses bad config, serves /v1/healthz, graceful stop)"
make smoke
step "control config check (dev, data pool off)"
BLACKBOX_ENV=dev BLACKBOX_LISTEN_ADDR=127.0.0.1:8080 ./bin/control config check
step "control config check refuses an unsafe prod setting"
set +e; BLACKBOX_ENV=prod BLACKBOX_LISTEN_ADDR=:8080 BLACKBOX_ROLLBACK_ANCHOR=disabled-dev-only ./bin/control config check; rc=$?; set -e
echo "exit $rc"; test "$rc" = 2
step "unit tests (services/control, packages/contracts)"
go test -count=1 ./services/control/... ./packages/... 2>&1 | grep -v "no test files"
step "integration subset (real PostgreSQL 18.7 + RustFS 1.0.6)"
export BLACKBOX_TEST_PG_OWNER_DSN="postgres://bb_owner:$PGPW@$PGH:5432/blackbox?sslmode=disable"
(umask 077; printf "%s:5432:*:bb_owner:%s\n" "$PGH" "$PGPW" >/root/.pgpass)   # password via PGPASSFILE, not argv
export PGPASSFILE=/root/.pgpass BLACKBOX_TEST_PG_EXEC="env PGHOST=$PGH"
export BLACKBOX_TEST_S3_ENDPOINT=http://$S3H:9000 BLACKBOX_TEST_S3_ACCESS_KEY=bb-it-access BLACKBOX_TEST_S3_SECRET_KEY=$S3PW
for i in $(seq 60); do pg_isready -q -h "$PGH" -U bb_owner && break; sleep 1; done
for i in $(seq 60); do curl -s -o /dev/null "http://$S3H:9000/" && break; sleep 1; done
go test -count=1 -tags integration -timeout 40m -v -run "TestOpsBackupRestoreDrill|TestMigrateOrderingGuards|TestReadyzReflectsDependencies" \
  ./services/control/internal/db/ ./services/control/cmd/control/ 2>&1 | grep -E "^(---|ok|FAIL|PASS)|_test.go:[0-9]+: (after|no resurrection|ledger restored|newer schema|out of order|readyz|reconciled after)"
step "CLEAN-ENV TEST PASSED"
'
