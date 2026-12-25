#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-H22: imagem sem assinatura ou atestação válida não passa; política por prefixo.
. "$(dirname "$0")/lib.sh"
h_sandbox
S="$H_DIR/verify.sh"
P="$H_TEST/fixtures/trust-policy.txt"
SUITE=registry.example.com/possessio/gate@sha256:1111111111111111111111111111111111111111111111111111111111111111
CG=cgr.dev/chainguard/redis:latest@sha256:2222222222222222222222222222222222222222222222222222222222222222
ENVOY=envoyproxy/envoy:distroless-v1.36.2@sha256:2222222222222222222222222222222222222222222222222222222222222222
export POSSESSIO_SIGNER_ISSUER=https://token.actions.githubusercontent.com
export POSSESSIO_SIGNER_IDENTITY='^https://github\.com/example/possessio/\.github/workflows/release\.yml@refs/tags/v.*$'

h_run "$S" --policy "$P" registry.example.com/possessio/gate:1.0; h_expect "tag é recusada" 1 "digest"
h_run "$S" --policy "$P" "$SUITE" "$CG" "$ENVOY"; h_expect "imagens assinadas e fixadas passam" 0
h_called "identidade do CI na verificação" "cosign verify --certificate-identity-regexp ^https://github"
h_called "emissor OIDC na verificação" "--certificate-oidc-issuer https://token.actions.githubusercontent.com"
h_called "SBOM conferido" "cosign verify-attestation --type cyclonedx"
h_called "provenance conferida" "cosign verify-attestation --type slsaprovenance1"
h_not_called "digest-pinned não chama cosign" "envoyproxy/envoy"

STUB_COSIGN_UNSIGNED="$SUITE" h_run "$S" --policy "$P" "$SUITE"; h_expect "imagem sem assinatura é recusada" 1 "assinatura"
STUB_COSIGN_NOATTEST="$SUITE" h_run "$S" --policy "$P" "$SUITE"; h_expect "imagem sem atestação é recusada" 1 "atestação"
# Hora só no carimbo assinado (Redis e Postgres da Chainguard): passa, com a mesma identidade e o mesmo emissor, e sem
# desligar o log. Sem hora nenhuma, ou assinada por outro, continua recusada.
: >"$STUB_LOG"
STUB_COSIGN_TSA="$CG" h_run "$S" --policy "$P" "$SUITE" "$CG"; h_expect "hora só no carimbo assinado: passa, ao lado de uma com a hora no log" 0
h_called "o carimbo é conferido com a identidade" "cosign verify --use-signed-timestamps --certificate-identity-regexp ^https://github"
h_not_called "sem afrouxar a conferência" "insecure"
STUB_COSIGN_TSA="$SUITE" h_run "$S" --policy "$P" "$SUITE"; h_expect "atestações com a hora só no carimbo: passam" 0
STUB_COSIGN_UNSIGNED="$CG" h_run "$S" --policy "$P" "$CG"; h_expect "sem hora provada ou sem a assinatura esperada: recusada nas duas tentativas" 1 "assinatura válida"
STUB_COSIGN_TSA="$CG" STUB_COSIGN_UNSIGNED="$CG" h_run "$S" --policy "$P" "$CG"; h_expect "carimbo de tempo não salva assinatura de outro" 1 "assinatura válida"
# O carimbo certo não dispensa o log nem a identidade: fora do log, ou assinada por outra identidade, recusa nas duas
# tentativas, na imagem e na atestação; e nenhuma tentativa desliga o log, o SCT ou a infraestrutura pública.
: >"$STUB_LOG"
STUB_COSIGN_TSA="$CG" STUB_COSIGN_NOTLOG="$CG" h_run "$S" --policy "$P" "$CG"; h_expect "carimbo de tempo não salva assinatura fora do log" 1 "transparency log"
[ "$(grep -c "^cosign verify .*$CG" "$STUB_LOG")" = 2 ] && h_pass "fora do log: as duas tentativas foram feitas e recusaram" || h_failed "tentativas fora do log" "$(cat "$STUB_LOG")"
STUB_COSIGN_TSA="$CG" STUB_COSIGN_OTHERID="$CG" h_run "$S" --policy "$P" "$CG"; h_expect "carimbo de tempo não salva identidade diferente" 1 "expected identities"
STUB_COSIGN_TSA="$SUITE" STUB_COSIGN_NOTLOG="$SUITE" h_run "$S" --policy "$P" "$SUITE"; h_expect "atestação fora do log recusada também com o carimbo" 1 "assinatura válida"
h_not_called "nenhuma tentativa desliga a infraestrutura pública" "private-infrastructure"
h_not_called "nenhuma tentativa ignora o log ou o SCT" "--insecure-ignore"
# Homologação na Magalu: imagens da release privadas no registro. A mensagem tem de dizer isso, não "sem assinatura".
STUB_COSIGN_PRIVATE="$SUITE" h_run "$S" --policy "$P" "$SUITE"; h_expect "registro que exige login é dito como imagem privada" 1 "imagem não é pública"
POSSESSIO_SIGNER_IDENTITY='' h_run "$S" --policy "$P" "$SUITE"; h_expect "sem identidade configurada falha fechado" 1 "POSSESSIO_SIGNER_IDENTITY"
h_run "$S" --policy "$P" quay.io/outro/img@sha256:1111111111111111111111111111111111111111111111111111111111111111; h_expect "imagem fora da política é recusada" 1 "sem política"

# S-0040: rede isolada com chave fixada (sem Rekor); chave ausente falha fechado.
LOCAL=127.0.0.1:5000/possessio/gate@sha256:3333333333333333333333333333333333333333333333333333333333333333
: >"$H_TMP/lab.pub"
printf '127.0.0.1:5000/possessio/ key-offline %s -\n' "$H_TMP/lab.pub" >"$H_TMP/policy-key.txt"
: >"$STUB_LOG"
h_run "$S" --policy "$H_TMP/policy-key.txt" "$LOCAL"; h_expect "key-offline verifica pela chave fixada" 0 "sem log de transparência"
h_called "cosign verify --key sem tlog" "cosign verify --key $H_TMP/lab.pub --insecure-ignore-tlog=true"
STUB_COSIGN_UNSIGNED="$LOCAL" h_run "$S" --policy "$H_TMP/policy-key.txt" "$LOCAL"; h_expect "key-offline sem assinatura recusada" 1 "sem assinatura válida da chave"
printf '127.0.0.1:5000/possessio/ key-offline /nao/existe.pub -\n' >"$H_TMP/policy-key.txt"
h_run "$S" --policy "$H_TMP/policy-key.txt" "$LOCAL"; h_expect "key-offline sem a chave falha fechado" 1 "exige a chave pública"

printf '%s\n%s\n' "$SUITE" "$CG" >"$H_TMP/images"
export STUB_DOCKER_IMAGES="$H_TMP/images"
h_run "$S" --policy "$P" --compose "$H_TMP/compose.yaml"; h_expect "--compose verifica as imagens resolvidas" 0
h_called "lê as imagens do compose" "compose -f $H_TMP/compose.yaml config --images"
h_run "$S" --policy "$H_DIR/trust-policy.txt" --list-policy; h_expect "política do repositório é legível" 0 "registry.example.com/possessio/"
# Unidade systemd do sistema não tem HOME: com set -u, a busca do cosign morria em "HOME: unbound variable" e o
# start.sh recusava a pilha no boot ("cosign ausente"), antes até de desselar o Vault local (o gate não subia).
# Achado ao religar a VM do ensaio amd64.
: >"$STUB_LOG"
h_run env -u HOME -u POSSESSIO_CI_TOOLS PATH="$PATH" POSSESSIO_SIGNER_ISSUER="$POSSESSIO_SIGNER_ISSUER" \
  POSSESSIO_SIGNER_IDENTITY="$POSSESSIO_SIGNER_IDENTITY" bash "$S" --policy "$P" "$SUITE"
h_expect "sem HOME (unidade systemd no boot): acha o cosign no PATH" 0
printf '%s\n' "$H_OUT" | grep -q "unbound variable" && h_failed "sem HOME: variável não definida" "$H_OUT" || h_pass "sem HOME: nenhuma variável não definida"
h_done
