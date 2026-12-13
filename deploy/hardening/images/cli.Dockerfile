# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# CLI possessio (init, doctor) para rodar em CI ou num job do cluster, sem shell (BK-H10).
#   docker run --rm --read-only -v "$PWD:/work:ro" -w /work registry.example.com/possessio/cli doctor --json
# Builder com JDK 17 (toolchain do Gradle); só no estágio de build, fora da imagem final.
ARG BUILDER=eclipse-temurin:17-jdk@sha256:7a0b2bc7e1372bb05ee361fb79e8a9e822df47343b8716253b3bbaa75060653e
ARG BASE=cgr.dev/chainguard/jre:latest@sha256:6f5c4b996a64b33985a75fb4c2dde91643faa29f64eef9293f37a208ac8de111

FROM --platform=$BUILDPLATFORM ${BUILDER} AS build
USER root
WORKDIR /src
COPY . .
RUN ./gradlew --no-daemon -q :possessio-cli:installDist && cp -r java/cli/build/install/possessio/lib /out-lib

FROM ${BASE}
LABEL org.opencontainers.image.title="possessio-cli" org.opencontainers.image.licenses="AGPL-3.0-only" possessio.component="cli"
COPY --from=build --chown=0:0 /out-lib/ /app/lib/
USER 65532:65532
ENTRYPOINT ["java", "-XX:+ExitOnOutOfMemoryError", "-cp", "/app/lib/*", "dev.possessio.cli.Main"]
