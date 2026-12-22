#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-CD75, BK-CD76, BK-CD78; ST-1172, ST-1175, ST-1177: o compose.devices.yaml (matrícula de aparelhos, compose-enroll
# fase A) sobe o possessio-enroll endurecido, só nas redes devices (com a borda), registry (com o PostgreSQL) e na saída
# própria do JWKS; listener do operador só em loopback e sem porta publicada; chave da CA só no segredo dele; nada do
# cliente com valor padrão.
# shellcheck disable=SC2015,SC2016  # cond && h_pass || h_failed (h_pass nunca falha); ${...} literal do Compose
. "$(dirname "$0")/lib.sh"
h_sandbox
O="$H_DIR/compose/compose.devices.yaml" P="$H_DIR/compose/compose.production.yaml"

# svc <serviço>: o bloco do serviço no overlay
svc() { awk -v s="  $1:" '$0 == s {f=1; next} f && /^  [a-z]/ {f=0} /^[a-z]/ {f=0} f' "$O"; }
en=$(svc enroll) ev=$(svc envoy) pg=$(svc postgres)

h_run "$H_DIR/check-runtime.sh" "$O"; h_expect "overlay endurecido (check-runtime: user, read_only, cap_drop, no-new-privileges)" 0 "3 unidade(s)"
printf '%s\n' "$en" | grep -q '<<: \*hardening' && printf '%s\n' "$en" | grep -q 'user: "65532:65532"' && grep -q 'security_opt: \["no-new-privileges:true", "${POSSESSIO_SECOPT_DEFAULT:-apparmor=possessio-default}"\]' "$O" \
  && h_pass "possessio-enroll com a âncora, 65532 e AppArmor padrão" || h_failed "endurecimento do possessio-enroll"
h_run "$H_DIR/check-edge-isolation.sh" "$P" "$O"; h_expect "borda sem caminho até o PostgreSQL com o overlay" 0
# Mutação: borda na rede do PostgreSQL é recusada.
sed 's/^    networks: \[devices\]$/    networks: [devices, registry]/' "$O" >"$H_TMP/bad.yaml"
h_run "$H_DIR/check-edge-isolation.sh" "$P" "$H_TMP/bad.yaml"; h_expect "borda na rede registry é recusada" 1 "registry"

printf '%s\n' "$en" | grep -q 'networks: \[devices, registry, enroll-egress\]' && h_pass "possessio-enroll só em devices, registry e na saída do JWKS" || h_failed "redes do possessio-enroll" "$en"
printf '%s\n' "$ev" | grep -q 'networks: \[devices\]' && printf '%s\n' "$pg" | grep -q 'networks: \[registry\]' && h_pass "borda ganha só devices; PostgreSQL só registry" || h_failed "redes da borda e do banco"
grep -q '^  devices: { internal: true }' "$O" && grep -q '^  registry: { internal: true }' "$O" && h_pass "devices e registry internas" || h_failed "redes internas"
grep -v '^ *#' "$O" | grep -Eq 'networks: .*\b(core|edge|kms|ops|console|telemetry)\b' && h_failed "overlay em rede da pilha" || h_pass "overlay fora de core, edge, kms, ops, console e telemetry"
printf '%s\n' "$en" | grep -q 'ports:' && h_failed "possessio-enroll publica porta" || h_pass "possessio-enroll não publica porta no host"
printf '%s\n' "$en" | grep -q 'POSSESSIO_ENROLL_OPERATOR_LISTEN: 127.0.0.1:9444$' && h_pass "listener do operador só no loopback" || h_failed "listener do operador"
printf '%s\n' "$en" | grep -q 'POSSESSIO_ENROLL_CA: file$' && printf '%s\n' "$en" | grep -q 'POSSESSIO_ENROLL_DEVICE_CA_KEY_FILE: /run/secrets/enroll-device-ca-key$' \
  && ! printf '%s\n' "$en" | grep -q 'POSSESSIO_ENROLL_LAB' && h_pass "CA de aparelhos em arquivo, sem modo de laboratório" || h_failed "modo da CA"
printf '%s\n' "$en" | grep -q 'POSSESSIO_ENROLL_EDGE_CALLER: spiffe://example.org/possessio/envoy$' && h_pass "listener público só para o SPIFFE ID da borda" || h_failed "chamador da borda"
grep -q 'enroll-device-ca-key: { file: "${POSSESSIO_SECRETS_DIR:-/run/possessio-secrets}/enroll-device-ca.key" }' "$O" \
  && [ "$(grep -v '^ *#' "$O" | grep -c 'enroll-device-ca-key')" = 3 ] && h_pass "chave da CA só no segredo do possessio-enroll" || h_failed "segredo da CA"
for k in TOKEN_ISSUER TOKEN_AUDIENCE JWKS_URI DEVICES_HOST; do
  grep -q "\${POSSESSIO_ENROLL_$k:?" "$O" && h_pass "POSSESSIO_ENROLL_$k obrigatório, sem padrão" || h_failed "POSSESSIO_ENROLL_$k com padrão"
done
grep -q 'POSSESSIO_ENROLL_APPATTEST_TEAM_ID: ${POSSESSIO_ENROLL_APPATTEST_TEAM_ID:-}$' "$O" && grep -q 'POSSESSIO_ENROLL_APPATTEST_BUNDLE_ID: ${POSSESSIO_ENROLL_APPATTEST_BUNDLE_ID:-}$' "$O" \
  && h_pass "Team ID e bundle id da Apple sem valor no repositório" || h_failed "plataforma com valor no repositório"
printf '%s\n' "$en" | grep -q 'POSSESSIO_REGISTRY_URL: postgres://possessio_enroll@postgres:5432/possessio?sslmode=verify-full' \
  && printf '%s\n' "$en" | grep -q 'POSSESSIO_REGISTRY_PASSWORD_FILE: /run/secrets/postgres-enroll-password$' \
  && ! printf '%s\n' "$en" | grep -Eq 'possessio_enroll:[^@]+@' && h_pass "banco por mTLS e senha em arquivo, nunca na URL" || h_failed "conexão ao banco"
grep -q 'possessio_enroll' "$H_DIR/mtls/pg_hba.conf" && h_pass "pg_hba aceita o possessio_enroll só por TLS com certificado" || h_failed "pg_hba"
awk '/^services:/{f=1} /^networks:/{f=0} f && /^  [a-z]/' "$P" | grep -q '^  enroll:' && h_failed "compose de produção sobe o enroll por padrão" || h_pass "compose de produção sem o possessio-enroll"
h_done
