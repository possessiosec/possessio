# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# possessio-waf (S-0021): Coraza com OWASP CRS em Go nativo, chamado pelo Envoy por ext_proc antes do gate.
# Compila com Go 1.27.5 ou maior, fixado por digest: abaixo disso há CVEs altas alcançáveis no net/http, no
# encoding/json e no mime/multipart (GO-2026-7037..7052, além de GO-2026-6859 e GO-2026-6809). Binário estático (CGO desligado), -tags
# no_fs_access (regras só do conjunto embutido), imagem final sem nada além dele, usuário não root.
#
#   docker build -f deploy/waf/Dockerfile -t possessio-waf .
FROM golang:1.27.5@sha256:136941523eae697a27517a6ecc060bdb3638096779dc6159a0760eb4f784a0cd AS build
WORKDIR /src/go
COPY go/go.mod go/go.sum ./
RUN go mod download
COPY go/ ./
RUN CGO_ENABLED=0 GOTOOLCHAIN=local go build -tags no_fs_access -trimpath -ldflags='-s -w -buildid=' -o /out/possessio-waf ./cmd/possessio-waf

FROM scratch
COPY --from=build /out/possessio-waf /possessio-waf
USER 65532:65532
EXPOSE 9192 9004
ENTRYPOINT ["/possessio-waf", "serve", "-listen", "127.0.0.1:9192", "-health", "127.0.0.1:9004", "-mode-file", "/etc/possessio/possessio-waf.json"]
