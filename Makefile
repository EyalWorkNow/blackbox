# Single entry point. Every target works from a clean checkout (FOUND-02).
.PHONY: all build lint test vuln smoke ci clean integration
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
PG_IMAGE := postgres:18.7-bookworm
S3_IMAGE := rustfs/rustfs:1.0.6
integration:
	@docker rm -f bb-pg-it bb-s3-it >/dev/null 2>&1 || true
	docker run -d --name bb-pg-it --rm -p 127.0.0.1:55432:5432 -e POSTGRES_USER=bb_owner -e POSTGRES_PASSWORD=local-test-only -e POSTGRES_DB=blackbox $(PG_IMAGE) >/dev/null
	docker run -d --name bb-s3-it --rm -p 127.0.0.1:55434:9000 -e RUSTFS_ACCESS_KEY=bb-it-access -e RUSTFS_SECRET_KEY=local-test-only-secret $(S3_IMAGE) /data >/dev/null
	@for i in $$(seq 60); do docker exec bb-pg-it pg_isready -U bb_owner -d blackbox >/dev/null 2>&1 && break; sleep 1; done
	@for i in $$(seq 60); do curl -s -o /dev/null http://127.0.0.1:55434/ && break; sleep 1; done
	BLACKBOX_TEST_PG_OWNER_DSN='postgres://bb_owner:local-test-only@127.0.0.1:55432/blackbox?sslmode=disable' \
	BLACKBOX_TEST_PG_EXEC='docker exec -i bb-pg-it' BLACKBOX_TEST_S3_ENDPOINT=http://127.0.0.1:55434 BLACKBOX_TEST_S3_ACCESS_KEY=bb-it-access BLACKBOX_TEST_S3_SECRET_KEY=local-test-only-secret \
	$(GO) test -count=1 -tags integration $(IT_ARGS) ./... ; rc=$$?; docker rm -f bb-pg-it bb-s3-it >/dev/null; exit $$rc

clean:
	$(GO) clean
	rm -f $(BIN)

# Enterprise slice targets (ent-up, ent-down, ent-build, ent-demo, ent-mutation)
include infra/dev/opentdf/ent.mk
