# Single entry point. Every target works from a clean checkout (FOUND-02).
.PHONY: all build lint test vuln smoke ci clean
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

clean:
	$(GO) clean
	rm -f $(BIN)
