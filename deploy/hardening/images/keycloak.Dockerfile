# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Keycloak com o possessio-keycloak (BK-H10, BK-H11, BK-H23): o provider é compilado num JDK Wolfi, o servidor é
# otimizado (kc.sh build) sobre a imagem oficial fixada por digest e o resultado roda num JRE Chainguard sem shell,
# chamando o QuarkusEntryPoint direto, como o kc.sh faria depois de `kc.sh build`. Usuário 65532, raiz só leitura
# (data/ e tmp em volume ou tmpfs).
#
#   docker build -f deploy/hardening/images/keycloak.Dockerfile -t registry.example.com/possessio/keycloak .
#
# Alvo `official`: mesma otimização em cima da imagem oficial (tem bash e microdnf; use só se o JRE sem shell não
# servir ao seu operador): docker build --target official ...
# Builder com JDK 17 (toolchain do Gradle); só no estágio de build, fora da imagem final.
ARG BUILDER=eclipse-temurin:17-jdk@sha256:7a0b2bc7e1372bb05ee361fb79e8a9e822df47343b8716253b3bbaa75060653e
ARG KEYCLOAK=quay.io/keycloak/keycloak:26.8.4@sha256:2fb894a2f22d48cecaf538fa7c552e6cbd8958dbd4f39f5c2718fbdf37778b17
ARG BASE=cgr.dev/chainguard/jre:latest@sha256:6f5c4b996a64b33985a75fb4c2dde91643faa29f64eef9293f37a208ac8de111

FROM --platform=$BUILDPLATFORM ${BUILDER} AS provider
USER root
WORKDIR /src
COPY . .
RUN ./gradlew --no-daemon -q :possessio-keycloak:providerJar \
 && cp java/keycloak/build/libs/*-provider.jar /possessio-keycloak.jar

# kc.sh build gera só bytecode e configuração: roda na plataforma de build, sem QEMU (S-0040 BK-CD01).
FROM --platform=$BUILDPLATFORM ${KEYCLOAK} AS kc
COPY --from=provider --chown=1000:0 /possessio-keycloak.jar /opt/keycloak/providers/possessio-keycloak.jar
ENV KC_DB=postgres KC_FEATURES=dpop KC_HEALTH_ENABLED=true KC_METRICS_ENABLED=true
RUN /opt/keycloak/bin/kc.sh build

FROM ${KEYCLOAK} AS official
COPY --from=kc /opt/keycloak/ /opt/keycloak/
LABEL possessio.component="keycloak"
USER 1000
ENTRYPOINT ["/opt/keycloak/bin/kc.sh", "start", "--optimized"]

FROM ${BASE}
LABEL org.opencontainers.image.title="possessio-keycloak" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      possessio.component="keycloak"
COPY --from=kc --chown=0:0 /opt/keycloak/ /opt/keycloak/
USER 65532:65532
WORKDIR /opt/keycloak
ENTRYPOINT ["java", "-Dkc.config.built=true", \
  "-Djava.util.concurrent.ForkJoinPool.common.threadFactory=io.quarkus.bootstrap.forkjoin.QuarkusForkJoinWorkerThreadFactory", \
  "-XX:MetaspaceSize=96M", "-XX:MaxMetaspaceSize=256m", "-Dfile.encoding=UTF-8", "-XX:+ExitOnOutOfMemoryError", \
  "-Djava.security.egd=file:/dev/urandom", "-XX:+UseG1GC", "-Djdk.tls.rejectClientInitiatedRenegotiation=true", \
  "-XX:MaxRAMPercentage=70", "-XX:InitialRAMPercentage=50", \
  "--add-opens=java.base/java.util=ALL-UNNAMED", "--add-opens=java.base/java.util.concurrent=ALL-UNNAMED", \
  "--add-opens=java.base/java.security=ALL-UNNAMED", "--add-opens=java.base/java.lang=ALL-UNNAMED", \
  "--enable-native-access=ALL-UNNAMED", "-Duser.language=en", "-Duser.country=US", \
  "-Dkc.home.dir=/opt/keycloak", "-Djboss.server.config.dir=/opt/keycloak/conf", \
  "-Djava.util.logging.manager=org.jboss.logmanager.LogManager", "-Dpicocli.disable.closures=true", \
  "-Dquarkus-log-max-startup-records=10000", "-cp", "/opt/keycloak/lib/quarkus-run.jar", \
  "io.quarkus.bootstrap.runner.QuarkusEntryPoint"]
CMD ["start", "--optimized"]
