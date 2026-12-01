#!/usr/bin/env bash
# LOCAL PROOF of the pilot kit (deploy/pilot) on a developer machine: the SAME compose file, images, ship.sh and
# smoke.sh, in PRODUCTION mode, against local stand-ins for what the owner provides:
#   Supabase x2  -> two PostgreSQL 17 containers, TLS only (verify-full certificates from a stand-in root CA), an admin
#                   role shaped like Supabase's "postgres" (NOSUPERUSER, CREATEROLE, CREATEDB, BYPASSRLS), pgcrypto in
#                   schema "extensions"; no pooler (user suffix empty)
#   Backblaze B2 -> RustFS with Object Lock behind HTTPS (one key for runtime/reader/bootstrap: key scoping NOT emulated)
#   shared Caddy -> a Caddy container with this kit's site blocks (stand-in certificates instead of Let's Encrypt)
#   DNS          -> blackbox.pilot.test, kas.blackbox.pilot.test (container network only; the host uses --resolve)
#   PILOT_HOME=<dir> deploy/pilot/local/proof.sh up|down
# Nothing here is used on the pilot host.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd -P); KIT=$(cd "$HERE/.." && pwd -P)
H=${PILOT_HOME:?}; ST="$H/standins"; P=bbpilot
PG=postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73
RUSTFS=rustfs/rustfs:1.0.6@sha256:ee717072290bec9b11abfc0365f8310b00df1cd9b3639943edae47bdef05044a
CADDY=caddy:2.10.2-alpine@sha256:4c6e91c6ed0e2fa03efd5b44747b625fec79bc9cd06ac5235a779726618e530d
CADDY_IP=172.31.250.250
say() { printf '[proof] %s\n' "$*"; }

down() {
  local c; for c in platform gateway control kasdecide reconciler keycloak openbao sb-main sb-ledger b2 caddy; do docker rm -f "$P-$c" >/dev/null 2>&1 || true; done
  for v in $(docker volume ls -q --filter name=^$P-); do docker volume rm "$v" >/dev/null; done
  docker network rm $P-net >/dev/null 2>&1 || true
  rm -rf "${H:?}/run" "${H:?}/secrets" "${H:?}/public" # the next run starts from a fresh host (stand-in CA kept)
  say "down"
}

up() {
  umask 077; mkdir -p "$ST" "$H/secrets"
  # stand-in root CA: plays Supabase's root CA, Let's Encrypt and Backblaze's public CA
  if [ ! -f "$ST/ca.pem" ]; then
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$ST/ca-key.pem" 2>/dev/null
    openssl req -x509 -new -key "$ST/ca-key.pem" -sha256 -days 30 -subj "/CN=BLACKBOX pilot LOCAL stand-in root" \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$ST/ca.pem" 2>/dev/null
    for n in pg-main.pilot.test pg-ledger.pilot.test s3.pilot.test blackbox.pilot.test kas.blackbox.pilot.test; do
      openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$ST/$n-key.pem" 2>/dev/null
      openssl req -new -key "$ST/$n-key.pem" -subj "/CN=$n" -out "$ST/$n.csr" 2>/dev/null
      printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$n" >"$ST/$n.ext"
      openssl x509 -req -in "$ST/$n.csr" -CA "$ST/ca.pem" -CAkey "$ST/ca-key.pem" -CAcreateserial -days 30 -sha256 -extfile "$ST/$n.ext" -out "$ST/$n.pem" 2>/dev/null
      rm -f "$ST/$n.csr" "$ST/$n.ext"
    done
    openssl rand -hex 16 >"$ST/sb-main.pw"; openssl rand -hex 16 >"$ST/sb-ledger.pw"; openssl rand -hex 10 >"$ST/b2.id"; openssl rand -hex 20 >"$ST/b2.pw"
  fi
  # the owner-provided files, from the stand-ins
  cp "$ST/ca.pem" "$H/secrets/supabase-ca.pem"
  cp "$ST/sb-main.pw" "$H/secrets/main-admin.pw"; cp "$ST/sb-ledger.pw" "$H/secrets/ledger-admin.pw"
  cat >"$H/pilot.env" <<E
PILOT_HOST=blackbox.pilot.test
PILOT_KAS_HOST=kas.blackbox.pilot.test
PILOT_PROJECT=$P
PILOT_BIND_IP=127.0.0.1
PILOT_PORT_WEB=19530
PILOT_PORT_IDP=19580
PILOT_PORT_KAS=19500
PILOT_SUBNET=172.31.250.0/24
PILOT_PUBLIC_ADDR=$CADDY_IP
PILOT_MAIN_DB_HOST=pg-main.pilot.test
PILOT_MAIN_DB_PORT=5432
PILOT_MAIN_DB_USER_SUFFIX=
PILOT_MAIN_DB_ADMIN=supa_admin
PILOT_LEDGER_DB_HOST=pg-ledger.pilot.test
PILOT_LEDGER_DB_PORT=5432
PILOT_LEDGER_DB_USER_SUFFIX=
PILOT_LEDGER_DB_ADMIN=supa_admin
PILOT_WORM_ENDPOINT=https://s3.pilot.test
PILOT_WORM_REGION=us-east-1
PILOT_WORM_BUCKET=bb-pilot-anchor
PILOT_WORM_BASE=ledger
PILOT_OBJECT_ENDPOINT=https://s3.pilot.test
PILOT_OBJECT_REGION=us-east-1
PILOT_OBJECT_BUCKET=bb-pilot-documents
PILOT_EXTRA_CA_FILE='$ST/ca.pem'
PILOT_PROOF_ONLY=1
PILOT_PROXY_ADDR=$CADDY_IP
E
  PILOT_HOME="$H" bash "$KIT/gen-secrets.sh" >/dev/null
  # network (owned by the pilot compose project), then the stand-ins on it
  docker network inspect $P-net >/dev/null 2>&1 || docker network create --driver bridge --subnet 172.31.250.0/24 $P-net >/dev/null
  running() { [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ]; }
  for db in main ledger; do
    running $P-sb-$db && continue
    local d; d=$(mktemp -d "$H/img.XXXXXX")
    cp "$ST/pg-$db.pilot.test.pem" "$d/server.pem"; cp "$ST/pg-$db.pilot.test-key.pem" "$d/server-key.pem"
    printf 'local all all trust\nhostssl all all all scram-sha-256\nhostnossl all all all reject\n' >"$d/pg_hba.conf"
    cat >"$d/supabase.sql" <<E
-- shaped like Supabase's "postgres" role: NOT a superuser
CREATE ROLE supa_admin LOGIN PASSWORD '$(cat "$ST/sb-$db.pw")' NOSUPERUSER CREATEROLE CREATEDB REPLICATION BYPASSRLS;
CREATE SCHEMA extensions; CREATE EXTENSION pgcrypto SCHEMA extensions;
ALTER DATABASE postgres SET search_path = "\$user", public, extensions;
E
    printf 'FROM %s\nCOPY --chown=postgres:postgres server.pem server-key.pem pg_hba.conf /bb/\nRUN chmod 0755 /bb && chmod 0600 /bb/server-key.pem\nCOPY supabase.sql /docker-entrypoint-initdb.d/\n' "$PG" >"$d/Dockerfile"
    chmod -R a+rX "$d"; chmod 0644 "$d"/*
    docker build -q -t $P-sb-$db:local "$d" >/dev/null; rm -rf "$d"
    docker rm -f $P-sb-$db >/dev/null 2>&1 || true
    docker run -d --name $P-sb-$db --network $P-net --network-alias pg-$db.pilot.test -e POSTGRES_PASSWORD="$(openssl rand -hex 16)" \
      $P-sb-$db:local postgres -c ssl=on -c ssl_cert_file=/bb/server.pem -c ssl_key_file=/bb/server-key.pem -c hba_file=/bb/pg_hba.conf \
      -c password_encryption=scram-sha-256 >/dev/null
  done
  running $P-b2 || docker rm -f $P-b2 >/dev/null 2>&1 || true
  running $P-b2 || docker run -d --name $P-b2 --network $P-net --env-file <(printf 'RUSTFS_ACCESS_KEY=%s\nRUSTFS_SECRET_KEY=%s\n' "$(cat "$ST/b2.id")" "$(cat "$ST/b2.pw")") "$RUSTFS" /data >/dev/null
  # Caddy: this kit's site blocks; upstreams by service name (a container cannot reach the host's loopback ports)
  local c; c=$(mktemp -d "$H/img.XXXXXX")
  sed -e 's/blackbox\.tevel\.space/blackbox.pilot.test/; s/kas\.blackbox\.tevel\.space/kas.blackbox.pilot.test/' \
      -e 's|https://127.0.0.1:19580|https://keycloak:8443|; s|127.0.0.1:19530|control:8080|; s|https://127.0.0.1:19500|https://gateway:8443|' \
      -e 's|/opt/blackbox/public/internal-ca.pem|/bb/internal-ca.pem|' "$KIT/caddy/blackbox.caddy" >"$c/Caddyfile"
  printf '\ns3.pilot.test {\n\ttls /bb/s3.pilot.test.pem /bb/s3.pilot.test-key.pem\n\treverse_proxy %s-b2:9000\n}\n' $P >>"$c/Caddyfile"
  python3 -I - "$c/Caddyfile" <<'PY'
import sys
p=sys.argv[1]; s=open(p).read()
for h in ("blackbox.pilot.test", "kas.blackbox.pilot.test"):
    s=s.replace(h+" {\n", h+" {\n\ttls /bb/"+h+".pem /bb/"+h+"-key.pem\n",1)
open(p,"w").write("{\n\tauto_https disable_redirects\n}\n"+s)
PY
  cp "$ST"/*.pilot.test*.pem "$c/"; cp "$H/secrets/tls/ca.pem" "$c/internal-ca.pem"; chmod -R a+rX "$c"
  printf 'FROM %s\nCOPY Caddyfile /etc/caddy/Caddyfile\nCOPY *.pem /bb/\n' "$CADDY" >"$c/Dockerfile"
  docker build -q -t $P-caddy:local "$c" >/dev/null; rm -rf "$c"
  docker rm -f $P-caddy >/dev/null 2>&1 || true
  docker run -d --name $P-caddy --network $P-net --ip $CADDY_IP --network-alias s3.pilot.test -p 127.0.0.1:19443:443 $P-caddy:local >/dev/null
  # Object Lock bucket (the owner creates it in B2; here via the S3 API)
  for _ in $(seq 30); do curl -s -o /dev/null --cacert "$ST/ca.pem" --resolve s3.pilot.test:19443:127.0.0.1 https://s3.pilot.test:19443/ && break; sleep 1; done
  curl -sS -o /dev/null -w 'bucket create: %{http_code}\n' --cacert "$ST/ca.pem" --resolve s3.pilot.test:19443:127.0.0.1 \
    --aws-sigv4 "aws:amz:us-east-1:s3" -K <(printf 'user = "%s:%s"\n' "$(cat "$ST/b2.id")" "$(cat "$ST/b2.pw")") -X PUT -H 'x-amz-bucket-object-lock-enabled: true' \
    https://s3.pilot.test:19443/bb-pilot-anchor
  curl -sS -o /dev/null -w 'documents bucket create: %{http_code}\n' --cacert "$ST/ca.pem" --resolve s3.pilot.test:19443:127.0.0.1 \
    --aws-sigv4 "aws:amz:us-east-1:s3" -K <(printf 'user = "%s:%s"\n' "$(cat "$ST/b2.id")" "$(cat "$ST/b2.pw")") -X PUT https://s3.pilot.test:19443/bb-pilot-documents
  printf 'access_key_id=%s\nsecret_access_key=%s\n' "$(cat "$ST/b2.id")" "$(cat "$ST/b2.pw")" >"$H/secrets/objects.cred"
  for db in main ledger; do
    for _ in $(seq 60); do docker exec $P-sb-$db pg_isready -q && break; sleep 1; done
  done
  say "stand-ins up: Supabase x2 (TLS), B2 (Object Lock, HTTPS), Caddy ($CADDY_IP, host 127.0.0.1:19443)"
}
# all: stand-ins, then the kit's own one-time sequence (the head is approved here as the human would), then smoke
all() {
  up
  local S="$KIT/ship.sh"
  export PILOT_HOME="$H"
  bash "$S" build && bash "$S" bao-init && bash "$S" db-init
  # the owner creates the B2 keys now (their prefix is the ledger id); here: the stand-in's one key
  for k in runtime reader bootstrap; do printf 'access_key_id=%s\nsecret_access_key=%s\n' "$(cat "$ST/b2.id")" "$(cat "$ST/b2.pw")" >"$H/secrets/worm-$k.cred"; done
  local head; head=$(echo x | bash "$S" anchor-bootstrap 2>&1 | sed -En 's/.*head = ([0-9a-f]+|empty) .*/\1/p') || true
  echo "$head" | bash "$S" anchor-bootstrap
  bash "$S" up
  PILOT_SMOKE_RESOLVE=127.0.0.1:19443 bash "$KIT/smoke.sh"
  roundtrip
}
# roundtrip: the Desktop's flow against the running pilot stack (services/control/e2e/pilot_roundtrip_test.go):
# two users, a company, opaque upload, OpenTDF policy, device approval in the web console, KAS key release, revoke.
roundtrip() {
  local S="$KIT/ship.sh" ROOT; ROOT=$(cd "$KIT/../.." && pwd -P); export PILOT_HOME="$H"
  local o=owner.pilot@example.test v=viewer.pilot@example.test
  bash "$S" user $o >/dev/null && bash "$S" user $v >/dev/null
  local t; t=$(bash "$S" tenant "rt-$(openssl rand -hex 3)" $o 2>/dev/null | grep -E '^[0-9a-f-]{36}$')
  bash "$S" member "$t" $v member >/dev/null 2>&1
  local d; d=$(mktemp -d "$H/rt.XXXXXX")
  (cd "$ROOT" && export CGO_ENABLED=0 GOOS=linux GOARCH="$(docker info --format '{{.Architecture}}' | sed 's/aarch64/arm64/;s/x86_64/amd64/')" &&
    go test -c -tags 'e2e pilot' -o "$d/roundtrip.test" ./services/control/e2e && cd services/bbhelper && go build -o "$d/bbent-fixture" ./cmd/bbent-fixture)
  cp "$ST/ca.pem" "$d/ca.pem"; chmod -R a+rX "$d"
  printf 'FROM %s\nCOPY roundtrip.test ca.pem /t/\nCOPY bbent-fixture /bb/\nENTRYPOINT ["/t/roundtrip.test","-test.v","-test.run","TestPilotRoundTrip","-test.timeout","15m"]\n' "$P-tools:$(cat "$H/run/tag")" >"$d/Dockerfile"
  docker build -q -t $P-roundtrip:local "$d" >/dev/null; rm -rf "$d"
  local u; u() { cat "$H/run/user-$(printf '%s' "$1" | tr -c 'A-Za-z0-9' _).tmppw"; }
  docker run --rm --network $P-net --add-host blackbox.pilot.test:$CADDY_IP --add-host kas.blackbox.pilot.test:$CADDY_IP \
    --env-file <(printf 'PILOT_HOST=blackbox.pilot.test\nPILOT_KAS_HOST=kas.blackbox.pilot.test\nPILOT_CA=/t/ca.pem\nPILOT_TOOLS=/bb\nPILOT_TENANT=%s\nPILOT_OWNER_EMAIL=%s\nPILOT_OWNER_PW=%s\nPILOT_VIEWER_EMAIL=%s\nPILOT_VIEWER_PW=%s\nBB_ADMIN_CLIENT_SECRET=%s\n' \
      "$t" $o "$(u $o)" $v "$(u $v)" "$(cat "$H/secrets/pw/kc-ent-admin")") \
    --tmpfs /tmp $P-roundtrip:local
}
case ${1:-} in up) up ;; all) all ;; roundtrip) roundtrip ;; down) down ;; *) echo "usage: proof.sh up|all|roundtrip|down" >&2; exit 2 ;; esac
