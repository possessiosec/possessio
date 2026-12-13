# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Gate: binário estático (CGO desligado), imagem sem nada além dele, usuário não root.
#
#   (cd go && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o build/possessio-gate ./cmd/possessio-gate)
#   docker build -f deploy/gate-go/Dockerfile -t possessio-gate-go .
FROM scratch
COPY go/build/possessio-gate /possessio-gate
USER 65532:65532
EXPOSE 9191 9003
ENTRYPOINT ["/possessio-gate"]
