# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# possessio-gate (BK-H10, BK-H11): binário estático compilado no builder golang da versão do go.mod (1.27.5, fixado em
# images.lock; o chainguard/go fixado era anterior e dependia de baixar o toolchain no build) e copiado para uma base sem
# shell nem gerenciador de pacotes, usuário 65532, nada gravável. Bases fixadas por digest (images.lock); troque a
# base por gcr.io/distroless/static-debian12:nonroot com --build-arg BASE=... se o cgr.dev não for alcançável.
#
#   docker build -f deploy/hardening/images/gate-go.Dockerfile -t registry.example.com/possessio/gate .
ARG BUILDER=golang:1.27.5@sha256:136941523eae697a27517a6ecc060bdb3638096779dc6159a0760eb4f784a0cd
ARG BASE=cgr.dev/chainguard/static:latest@sha256:599c3cd7597b84aa149c4282beecc8c6d4e1cb5c95dc8d982e70cd0a2a9147a2

FROM --platform=$BUILDPLATFORM ${BUILDER} AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go/go.mod go/go.sum ./
RUN go mod download
COPY go/ ./
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags='-s -w -buildid=' \
      -o /out/possessio-gate ./cmd/possessio-gate

FROM ${BASE}
LABEL org.opencontainers.image.title="possessio-gate" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      possessio.component="gate"
COPY --from=build --chown=0:0 --chmod=0555 /out/possessio-gate /possessio-gate
USER 65532:65532
EXPOSE 9191 9003
ENTRYPOINT ["/possessio-gate"]
