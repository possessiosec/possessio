# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Serviços Go da suíte para linux/amd64 e linux/arm64 (S-0040 BK-CD01; BK-H10, BK-H11): compilados uma vez por CPU
# no builder da plataforma de build (compilação cruzada, sem QEMU) e copiados para uma base sem shell nem
# gerenciador de pacotes, usuário 65532, nada gravável. Go 1.27.5 fixado por digest: o go.mod pede 1.27.5 e abaixo
# disso há CVEs altas alcançáveis no net/http, no encoding/json e no mime/multipart (GO-2026-7037..7052, além de
# GO-2026-6859 e GO-2026-6809); GOTOOLCHAIN=local
# impede baixar outra toolchain durante o build. Um alvo por serviço:
#
#   docker buildx build --platform linux/amd64,linux/arm64 -f deploy/container/images/go-service.Dockerfile \
#     --target waf -t registry.example.com/possessio/waf .          # gate | waf | telemetry | trap | enroll
ARG BUILDER=golang:1.27.5@sha256:136941523eae697a27517a6ecc060bdb3638096779dc6159a0760eb4f784a0cd
ARG BASE=cgr.dev/chainguard/static:latest@sha256:599c3cd7597b84aa149c4282beecc8c6d4e1cb5c95dc8d982e70cd0a2a9147a2

FROM --platform=$BUILDPLATFORM ${BUILDER} AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src/go
COPY go/go.mod go/go.sum ./
RUN go mod download
COPY go/ ./
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags='-s -w -buildid=' -o /out/possessio-gate ./cmd/possessio-gate \
 && GOOS=$TARGETOS GOARCH=$TARGETARCH go build -tags no_fs_access -trimpath -ldflags='-s -w -buildid=' -o /out/possessio-waf ./cmd/possessio-waf \
 && GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags='-s -w -buildid=' -o /out/possessio-telemetry ./cmd/possessio-telemetry \
 && GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags='-s -w -buildid=' -o /out/possessio-advisor ./cmd/possessio-advisor \
 && GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags='-s -w -buildid=' -o /out/possessio-history ./cmd/possessio-history \
 && GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags='-s -w -buildid=' -o /out/possessio-csp ./cmd/possessio-csp \
 && GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags='-s -w -buildid=' -o /out/possessio-egress ./cmd/possessio-egress \
 && GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags='-s -w -buildid=' -o /out/possessio-keys ./cmd/possessio-keys \
 && GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags='-s -w -buildid=' -o /out/possessio-trap ./cmd/possessio-trap \
 && GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags='-s -w -buildid=' -o /out/possessio-agents ./cmd/possessio-agents \
 && GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags='-s -w -buildid=' -o /out/possessio-relay ./cmd/possessio-relay \
 && GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags='-s -w -buildid=' -o /out/possessio-enroll ./cmd/possessio-enroll

# Caminhos dos binários iguais aos das políticas do Tetragon (tetragon/standalone) e dos perfis AppArmor.
FROM ${BASE} AS gate
LABEL org.opencontainers.image.title="possessio-gate" org.opencontainers.image.licenses="AGPL-3.0-only" possessio.component="gate"
COPY --from=build --chown=0:0 --chmod=0555 /out/possessio-gate /possessio-gate
# possessio-keys (S-0045): administração das chaves, rodado pelo admin com docker run --rm --entrypoint /possessio-keys
COPY --from=build --chown=0:0 --chmod=0555 /out/possessio-keys /possessio-keys
# possessio-agents (S-0058): diretório de chaves dos agentes assinados, por agendamento com docker run --rm
# --entrypoint /possessio-agents; o gate só lê o arquivo, nunca busca chave pela rede
COPY --from=build --chown=0:0 --chmod=0555 /out/possessio-agents /possessio-agents
# possessio-relay (BK-RY30): o segundo salto na frente de cada aplicação legada, com a mesma assinatura e o mesmo
# digest do gate; o compose do relay (gerado por apps.sh) usa esta imagem com --entrypoint /possessio-relay.
COPY --from=build --chown=0:0 --chmod=0555 /out/possessio-relay /possessio-relay
USER 65532:65532
EXPOSE 9191 9003
ENTRYPOINT ["/possessio-gate"]

FROM ${BASE} AS waf
LABEL org.opencontainers.image.title="possessio-waf" org.opencontainers.image.licenses="AGPL-3.0-only" possessio.component="waf"
COPY --from=build --chown=0:0 --chmod=0555 /out/possessio-waf /possessio-waf
USER 65532:65532
EXPOSE 9192 9004
ENTRYPOINT ["/possessio-waf", "serve", "-listen", "127.0.0.1:9192", "-health", "127.0.0.1:9004", "-mode-file", "/etc/possessio/possessio-waf.json"]

FROM ${BASE} AS telemetry
LABEL org.opencontainers.image.title="possessio-telemetry" org.opencontainers.image.licenses="AGPL-3.0-only" possessio.component="telemetry"
COPY --from=build --chown=0:0 --chmod=0555 /out/possessio-telemetry /possessio-telemetry
# possessio-advisor (S-0067): conselheira de IA opcional, plano de controle; deploy/container/advisor.sh roda com
# docker run --rm --entrypoint /possessio-advisor, de hora em hora, nunca no caminho do pedido.
COPY --from=build --chown=0:0 --chmod=0555 /out/possessio-advisor /possessio-advisor
# possessio-history (S-0043, BK-DH21): serviço history do compose, com --entrypoint /possessio-history.
COPY --from=build --chown=0:0 --chmod=0555 /out/possessio-history /possessio-history
# possessio-csp (S-0054, BK-CP74): serviços csp e csp-auto do compose, com --entrypoint /possessio-csp.
COPY --from=build --chown=0:0 --chmod=0555 /out/possessio-csp /possessio-csp
# possessio-egress (S-0038, BK-CD84): serviço egress do compose, opcional, com --entrypoint /possessio-egress.
COPY --from=build --chown=0:0 --chmod=0555 /out/possessio-egress /possessio-egress
USER 65532:65532
ENTRYPOINT ["/possessio-telemetry", "run", "-config", "/etc/possessio/telemetry.json"]

# Jaula do subdomínio isca (S-0066, compose.trap.yaml): a zona de engano para quem chega pelo nome isca. Só escuta;
# o diretório de estado (chave de engano e indicadores) é o único lugar gravável, montado pelo Compose.
FROM ${BASE} AS trap
LABEL org.opencontainers.image.title="possessio-trap" org.opencontainers.image.licenses="AGPL-3.0-only" possessio.component="trap"
COPY --from=build --chown=0:0 --chmod=0555 /out/possessio-trap /possessio-trap
USER 65532:65532
EXPOSE 9195
ENTRYPOINT ["/possessio-trap"]

# Matrícula de aparelhos (compose.devices.yaml, compose-enroll fase A): o possessio-enroll, único escritor do cadastro.
# Só sobe com POSSESSIO_ENROLL_DEVICES=on; a CA de aparelhos e as senhas chegam como segredos do Compose, nunca na imagem.
FROM ${BASE} AS enroll
LABEL org.opencontainers.image.title="possessio-enroll" org.opencontainers.image.licenses="AGPL-3.0-only" possessio.component="enroll"
COPY --from=build --chown=0:0 --chmod=0555 /out/possessio-enroll /possessio-enroll
USER 65532:65532
EXPOSE 9443
ENTRYPOINT ["/possessio-enroll"]

# Console de gerenciamento (S-0041, go/cmd/possessio-console) e coletor de referência do sensor
# (go/sensor/cmd/possessio-collector): estágios próprios, para o BuildKit só compilar o alvo pedido. Os dois rodam
# com o mesmo usuário 65532: o coletor grava o JSONL com 0600 e a console o lê pelo volume (somente leitura).
FROM --platform=$BUILDPLATFORM ${BUILDER} AS build-console
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src/go
COPY go/go.mod go/go.sum ./
RUN go mod download
COPY go/ ./
RUN CGO_ENABLED=0 GOTOOLCHAIN=local GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags='-s -w -buildid=' -o /out/possessio-console ./cmd/possessio-console \
 && CGO_ENABLED=0 GOTOOLCHAIN=local GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags='-s -w -buildid=' -o /out/possessio-cfban ./cmd/possessio-cfban \
 && cd sensor && CGO_ENABLED=0 GOTOOLCHAIN=local GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags='-s -w -buildid=' -o /out/possessio-collector ./cmd/possessio-collector

FROM ${BASE} AS console
LABEL org.opencontainers.image.title="possessio-console" org.opencontainers.image.licenses="AGPL-3.0-only" possessio.component="console"
COPY --from=build-console --chown=0:0 --chmod=0555 /out/possessio-console /possessio-console
# Ação do fail2ban (S-0052): não roda no contêiner; deploy/container/ban.sh copia para o host, saindo desta imagem
# assinada e fixada por digest, em vez de um binário baixado à parte.
COPY --from=build-console --chown=0:0 --chmod=0555 /out/possessio-cfban /possessio-cfban
USER 65532:65532
EXPOSE 9440
ENTRYPOINT ["/possessio-console"]
# Padrão; o compose de produção troca pelo conjunto completo (log do gate, mapa, postura).
CMD ["-listen", "0.0.0.0:9440", "-origin", "http://localhost:9440", "-collector-log", "/var/log/possessio/collector.jsonl", "-state", "/var/lib/possessio-console", "-heartbeat", "60s"]

FROM ${BASE} AS collector
LABEL org.opencontainers.image.title="possessio-collector" org.opencontainers.image.licenses="AGPL-3.0-only" possessio.component="collector"
COPY --from=build-console --chown=0:0 --chmod=0555 /out/possessio-collector /possessio-collector
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/possessio-collector"]
