# Enterprise vertical slice (included from the root Makefile). DEV ONLY.
.PHONY: ent-up ent-down ent-build ent-demo ent-mutation
ENT_DIR := infra/dev/opentdf

ent-up:
	bash $(ENT_DIR)/up.sh

ent-down:
	bash $(ENT_DIR)/down.sh

# Unit tests and static checks of the bbhelper module (no stack needed).
ent-build:
	cd services/bbhelper && test -z "$$(gofmt -l .)" && $(GO) build ./... && $(GO) vet -tags ent ./... && $(GO) test -count=1 -race ./...

# Real end-to-end demo from a clean state (steps 0-10 + E1-E6). Never skips.
ent-demo:
	bash $(ENT_DIR)/demo.sh

# Mutation checks M1-M12 (see mutation.sh): each must be killed at its guarding demo step.
ent-mutation:
	bash $(ENT_DIR)/mutation.sh
