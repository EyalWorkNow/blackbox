# Single entry point. Every target works from a clean checkout (FOUND-02).
.PHONY: all build lint test vuln smoke ci clean integration vault-it secrets-broker-it secrets-broker-it-one brokerauth-two-uid-it e2e e2e-mutation
GO ?= go
EXE := $(if $(filter Windows_NT,$(OS)),.exe,)
BIN := bin/control$(EXE)

all: ci

build:
	$(GO) build -trimpath -o $(BIN) ./services/control/cmd/control

lint:
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)
	$(GO) vet ./...
	$(GO) tool staticcheck ./...

test:
	$(GO) test -count=1 -race ./...

vuln:
	$(GO) tool govulncheck ./...

# Starts the real binary on loopback, checks health, checks that bad config refuses to start.
smoke: build
	bash scripts/smoke.sh $(BIN)

ci: lint test vuln smoke

# Real PostgreSQL and real S3-compatible object storage (RustFS, DATA-04) in
# throwaway loopback containers (Colima/Docker). Nothing is skipped silently.
# Pinned by tag AND multi-arch index digest (resolved 2026-11-30; docs/ops/supply-chain.md).
PG_IMAGE := postgres:18.7-bookworm@sha256:e742a2668255221388004f3a42b6150a2103f5054ab3a4a93ae9e4f01e551c35
S3_IMAGE := rustfs/rustfs:1.0.6@sha256:ee717072290bec9b11abfc0365f8310b00df1cd9b3639943edae47bdef05044a
# Override to run several suites side by side: make integration IT=bb-x-it IT_PG_PORT=56432 IT_S3_PORT=56434 IT_BAO_PORT=56436
IT ?= bb-it
IT_PG_PORT ?= 55432
IT_S3_PORT ?= 55434
IT_BAO_PORT ?= 55436
# go test's default -timeout (10m) is per package binary; internal/db alone can
# exceed it on a loaded host. A hung test still fails, with a goroutine dump.
IT_TIMEOUT ?= 60m
integration:
	@docker rm -f $(IT)-pg $(IT)-s3 $(IT)-bao >/dev/null 2>&1 || true
	docker run -d --name $(IT)-pg --rm -p 127.0.0.1:$(IT_PG_PORT):5432 -e POSTGRES_USER=bb_owner -e POSTGRES_PASSWORD=local-test-only -e POSTGRES_DB=blackbox $(PG_IMAGE) >/dev/null
	docker run -d --name $(IT)-s3 --rm -p 127.0.0.1:$(IT_S3_PORT):9000 -e RUSTFS_ACCESS_KEY=bb-it-access -e RUSTFS_SECRET_KEY=local-test-only-secret $(S3_IMAGE) /data >/dev/null
	docker run -d --name $(IT)-bao --rm -p 127.0.0.1:$(IT_BAO_PORT):8200 $(BAO_IMAGE) server -dev -dev-root-token-id=local-test-only-root -dev-listen-address=0.0.0.0:8200 >/dev/null
	@for i in $$(seq 60); do docker exec $(IT)-pg pg_isready -h 127.0.0.1 -U bb_owner -d blackbox >/dev/null 2>&1 && break; sleep 1; done
	@for i in $$(seq 60); do curl -s -o /dev/null http://127.0.0.1:$(IT_S3_PORT)/ && break; sleep 1; done
	@for i in $$(seq 60); do curl -sf -o /dev/null http://127.0.0.1:$(IT_BAO_PORT)/v1/sys/health && break; sleep 1; done
	BLACKBOX_TEST_PG_OWNER_DSN='postgres://bb_owner:local-test-only@127.0.0.1:$(IT_PG_PORT)/blackbox?sslmode=disable' \
	BLACKBOX_TEST_PG_EXEC='docker exec -i $(IT)-pg' BLACKBOX_TEST_S3_ENDPOINT=http://127.0.0.1:$(IT_S3_PORT) BLACKBOX_TEST_S3_ACCESS_KEY=bb-it-access BLACKBOX_TEST_S3_SECRET_KEY=local-test-only-secret \
	BLACKBOX_TEST_BAO_ADDR=http://127.0.0.1:$(IT_BAO_PORT) BLACKBOX_TEST_BAO_TOKEN=local-test-only-root \
	$(GO) test -count=1 -timeout $(IT_TIMEOUT) -tags integration $(IT_ARGS) ./... ; rc=$$?; docker rm -f $(IT)-pg $(IT)-s3 $(IT)-bao >/dev/null; exit $$rc

# VAULT prototype: real OpenBao dev server (pinned by digest) on loopback 18300.
# The root token is generated per run and lives only in this shell and the
# throwaway --rm container. See docs/security/secrets-architecture.md.
BAO_IMAGE := openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9
vault-it:
	@docker stop bb-vault-it >/dev/null 2>&1 || true
	@tok=$$(openssl rand -hex 24); \
	docker run -d --name bb-vault-it --rm -p 127.0.0.1:18300:8200 -e BAO_DEV_ROOT_TOKEN_ID=$$tok $(BAO_IMAGE) server -dev -dev-listen-address=0.0.0.0:8200 >/dev/null || exit 1; \
	for i in $$(seq 30); do curl -sf http://127.0.0.1:18300/v1/sys/health >/dev/null && break; sleep 1; done; \
	BLACKBOX_TEST_BAO_ADDR=http://127.0.0.1:18300 BLACKBOX_TEST_BAO_ROOT_TOKEN=$$tok $(GO) test -count=1 -race -tags vault -v -run TestOpenBao ./prototypes/vault/ ; rc=$$?; \
	docker stop bb-vault-it >/dev/null; exit $$rc

# Secrets Broker (services/secretsbroker): real OpenBao 2.7.3 + PostgreSQL 18.7
# on a private docker network, published on loopback only. Root token and DB
# owner password are generated per run and live only in this shell and the
# throwaway --rm containers. Override SB_IT / SB_BAO_PORT / SB_PG_PORT to avoid
# collisions; IT_ARGS is passed to go test. SB_PKGS lists the packages; each
# runs against fresh containers (each provisions the same OpenBao mounts and
# refuses unexpected pre-existing state). brokerauth is the VAULT F1 binding of
# the broker to the Security Supervisor.
SB_IT ?= bb-f
SB_BAO_PORT ?= 56600
SB_PG_PORT ?= 56601
SB_PKGS ?= ./services/secretsbroker/ ./services/control/internal/brokerauth/
SB_PKG ?= ./services/secretsbroker/
secrets-broker-it:
	@rc=0; for p in $(SB_PKGS); do $(MAKE) --no-print-directory secrets-broker-it-one SB_PKG=$$p || rc=1; done; exit $$rc

secrets-broker-it-one:
	@docker stop $(SB_IT)-bao $(SB_IT)-pg >/dev/null 2>&1 || true
	@for i in $$(seq 60); do [ -z "$$(docker ps -aq --filter name=^$(SB_IT)-bao$$ --filter name=^$(SB_IT)-pg$$)" ] && break; sleep 1; done # --rm removal is asynchronous
	@docker network rm $(SB_IT)-net >/dev/null 2>&1 || true
	@docker network create $(SB_IT)-net >/dev/null
	@tok=$$(openssl rand -hex 24); pgpw=$$(openssl rand -hex 16); \
	docker run -d --name $(SB_IT)-pg --rm --network $(SB_IT)-net -p 127.0.0.1:$(SB_PG_PORT):5432 -e POSTGRES_USER=bb_owner -e POSTGRES_PASSWORD=$$pgpw -e POSTGRES_DB=blackbox $(PG_IMAGE) >/dev/null || exit 1; \
	docker run -d --name $(SB_IT)-bao --rm --network $(SB_IT)-net -p 127.0.0.1:$(SB_BAO_PORT):8200 -e BAO_DEV_ROOT_TOKEN_ID=$$tok $(BAO_IMAGE) server -dev -dev-listen-address=0.0.0.0:8200 >/dev/null || exit 1; \
	for i in $$(seq 60); do docker exec $(SB_IT)-pg pg_isready -h 127.0.0.1 -U bb_owner -d blackbox >/dev/null 2>&1 && curl -sf http://127.0.0.1:$(SB_BAO_PORT)/v1/sys/health >/dev/null && break; sleep 1; done; \
	BLACKBOX_TEST_BAO_ADDR=http://127.0.0.1:$(SB_BAO_PORT) BLACKBOX_TEST_BAO_ROOT_TOKEN=$$tok \
	BLACKBOX_TEST_PG_OWNER_DSN="postgres://bb_owner:$$pgpw@127.0.0.1:$(SB_PG_PORT)/blackbox?sslmode=disable" BLACKBOX_TEST_PG_NET_ADDR=$(SB_IT)-pg:5432 \
	$(GO) test -count=1 -race -timeout 600s -tags vault -v -run TestOpenBao $(SB_PKG) $(IT_ARGS); rc=$$?; \
	docker stop $(SB_IT)-bao $(SB_IT)-pg >/dev/null 2>&1; docker network rm $(SB_IT)-net >/dev/null 2>&1; exit $$rc

# VAULT F1 deployment check: issuer and broker as different OS users. Builds
# the brokerauth test binary for Linux into bin/ and runs it as root in a
# throwaway container (the test creates the users and re-executes itself as each).
brokerauth-two-uid-it:
	GOOS=linux GOARCH=$$($(GO) env GOARCH) CGO_ENABLED=0 $(GO) test -c -tags twouid -o bin/brokerauth-twouid.test ./services/control/internal/brokerauth
	@docker create --rm --name $(SB_IT)-twouid --network none --entrypoint /usr/local/bin/brokerauth-twouid.test postgres:18.7-bookworm \
	  -test.run '^TestTwoUID$$' -test.v $(IT_ARGS) >/dev/null
	@docker cp bin/brokerauth-twouid.test $(SB_IT)-twouid:/usr/local/bin/brokerauth-twouid.test
	docker start -a $(SB_IT)-twouid

# ONE end-to-end run of steps 1-13 against real local components (infra/dev/e2e/run.sh).
# BB_E2E_NAME / BB_E2E_PORT_BASE override names and ports (default bb-x, 571xx).
e2e:
	bash infra/dev/e2e/run.sh

# Mutations that the e2e run must catch (infra/dev/e2e/mutation.sh); MUTANTS=E1,E4 runs a subset.
e2e-mutation:
	bash infra/dev/e2e/mutation.sh

clean:
	$(GO) clean
	rm -f $(BIN)

# Enterprise slice targets (ent-up, ent-down, ent-build, ent-demo, ent-mutation)
include infra/dev/opentdf/ent.mk

# The WHOLE local system as one stack (infra/dev/full/full.sh): web app + control API, desktop-app backend
# (key gateway, KAS, key-release authority), one identity provider, one database + ledger + rollback anchor.
# DEV ONLY, synthetic data, loopback only. demo-status prints URLs and readiness.
.PHONY: demo-up demo-down demo-status demo-invitee pool-demo-up pool-demo-down
demo-up:
	bash infra/dev/full/full.sh up

demo-down:
	bash infra/dev/full/full.sh down

demo-status:
	bash infra/dev/full/full.sh status

# A sign-in for your own address (e-mail verified, authenticator at first sign-in) to accept a demo invitation.
demo-invitee:
	bash infra/dev/full/full.sh invitee "$(EMAIL)"

# The Data Pool-only demonstration environment (deploy/dev-demo/demo.sh), unchanged.
pool-demo-up:
	bash deploy/dev-demo/demo.sh up

pool-demo-down:
	bash deploy/dev-demo/demo.sh down
