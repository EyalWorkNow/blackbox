# BLACKBOX pilot images (deploy/pilot). Build context: a `git archive` of the repository (ship.sh build).
# Targets: control (Data Pool API + web app), kasdecide (key-release authority + reconciler), gateway (KAS gateway),
# tools (operator: bbent-admin for the OpenTDF policy; bbhelper, the desktop helper, for checks).
# Every base is pinned by digest; images are built ON the host (linux/arm64 on the pilot VM).
ARG GO_IMAGE=golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34
ARG NODE_IMAGE=node:24.5.0-bookworm-slim@sha256:ac365b72b69807f4b0f73bcddccffbed7307cc6e296fddf778f3c6ffd6be2381
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

FROM ${GO_IMAGE} AS go
WORKDIR /src
COPY go.mod go.sum ./
COPY services/bbhelper/go.mod services/bbhelper/go.sum services/bbhelper/
RUN go mod download && cd services/bbhelper && go mod download
COPY . .
ENV CGO_ENABLED=0 GOOS=linux GOFLAGS=-trimpath
RUN go build -o /out/control ./services/control/cmd/control && \
    go build -o /out/bbkasdecide ./services/control/cmd/bbkasdecide && \
    cd services/bbhelper && go build -o /out/bbkasgw ./cmd/bbkasgw && \
    go build -o /out/bbent-admin ./cmd/bbent-admin && go build -o /out/bbhelper . && go build -o /out/bbent-fixture ./cmd/bbent-fixture

FROM ${NODE_IMAGE} AS web
WORKDIR /web
COPY apps/datapool-web/package.json apps/datapool-web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY apps/datapool-web/ ./
RUN npm run build

FROM ${RUNTIME_IMAGE} AS control
COPY --from=go /out/control /bb/control
COPY --from=web /web/dist /bb/web
ENTRYPOINT ["/bb/control"]

FROM ${RUNTIME_IMAGE} AS kasdecide
COPY --from=go /out/bbkasdecide /bb/bbkasdecide
ENTRYPOINT ["/bb/bbkasdecide"]

FROM ${RUNTIME_IMAGE} AS gateway
COPY --from=go /out/bbkasgw /bb/bbkasgw
ENTRYPOINT ["/bb/bbkasgw"]

FROM ${RUNTIME_IMAGE} AS tools
COPY --from=go /out/bbent-admin /out/bbhelper /out/bbent-fixture /bb/
ENTRYPOINT ["/bb/bbent-admin"]
