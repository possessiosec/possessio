#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-H21: referência só por tag é recusada em Dockerfile, Compose e Kubernetes.
. "$(dirname "$0")/lib.sh"
h_sandbox
S="$H_DIR/check-digests.sh"
F="$H_TEST/fixtures/digests"

h_run "$S" "$F/good.Dockerfile"; h_expect "FROM com digest, estágio nomeado e scratch passam" 0
h_run "$S" "$F/bad-tag.Dockerfile"; h_expect "FROM só com tag é recusado" 1 "alpine:3.20"
h_run "$S" "$F/bad-arg.Dockerfile"; h_expect "ARG padrão com tag é recusado" 1 "cgr.dev/chainguard/jre:latest"
h_run "$S" "$F/bad-noarg.Dockerfile"; h_expect "FROM com ARG não declarado é recusado" 1 "UNDECLARED"
h_run "$S" "$F/compose-good.yaml"; h_expect "Compose com digest e variável obrigatória passa" 0
h_run "$S" "$F/compose-bad.yaml"; h_expect "Compose com tag é recusado" 1 "redis:7.4"
case "$H_OUT" in *"envoyproxy/envoy:v1.36.2"*) h_pass "valor padrão de variável com tag é recusado" ;; *) h_failed "valor padrão de variável com tag é recusado" "$H_OUT" ;; esac
case "$H_OUT" in *"chainguard/redis@"*) h_failed "imagem com digest não aparece como recusa" "$H_OUT" ;; *) h_pass "imagem com digest não aparece como recusa" ;; esac
h_run "$S" "$F/k8s-bad.yaml"; h_expect "Kubernetes com tag é recusado" 1 "nginx:1.27"
h_run "$S" "$F/k8s-good.yaml"; h_expect "digest de espaço reservado passa fora do release" 0
h_run "$S" --release "$F/k8s-good.yaml"; h_expect "digest zerado é recusado com --release" 1 "espaço reservado"
h_run "$S" "$F"; h_expect "diretório é varrido inteiro" 1 "bad-tag.Dockerfile"

printf 'cgr.dev/chainguard/static@sha256:%064d\nalpine:3\n' 0 >"$H_TMP/refs"
h_run "$S" --refs "$H_TMP/refs"; h_expect "lista de referências (saída do compose config) é conferida" 1 "alpine:3"

h_run "$S" /nao/existe; h_expect "arquivo inexistente é erro" 1 "não encontrado"
h_run "$S"; h_expect "o que o repositório entrega em deploy/hardening passa" 0
h_done
