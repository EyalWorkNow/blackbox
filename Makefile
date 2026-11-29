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

# Real PostgreSQL in a throwaway loopback container (Colima/Docker).
integration:
	@docker rm -f bb-pg-it >/dev/null 2>&1 || true
	docker run -d --name bb-pg-it --rm -p 127.0.0.1:55432:5432 -e POSTGRES_USER=bb_owner -e POSTGRES_PASSWORD=local-test-only -e POSTGRES_DB=blackbox postgres:18.7-bookworm >/dev/null
	@for i in $$(seq 60); do docker exec bb-pg-it pg_isready -U bb_owner -d blackbox >/dev/null 2>&1 && break; sleep 1; done
	BLACKBOX_TEST_PG_OWNER_DSN='postgres://bb_owner:local-test-only@127.0.0.1:55432/blackbox?sslmode=disable' $(GO) test -count=1 -tags integration ./... ; rc=$$?; docker rm -f bb-pg-it >/dev/null; exit $$rc

clean:
	$(GO) clean
	rm -f $(BIN)
