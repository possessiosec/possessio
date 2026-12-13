# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# possessio-enroll: binário estático (CGO desligado), imagem sem nada além dele, usuário não root.
#
#   (cd go && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o build/possessio-enroll ./cmd/possessio-enroll)
#   docker build -f deploy/enroll/Dockerfile -t possessio-enroll .
FROM scratch
COPY go/build/possessio-enroll /possessio-enroll
USER 65532:65532
EXPOSE 9443
ENTRYPOINT ["/possessio-enroll"]
