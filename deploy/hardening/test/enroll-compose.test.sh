#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-AE11, ST-1083: matrícula de servidores pela console em produção (agent-enrollment.md): o compose.enroll.yaml repete os comandos do
# compose.production.yaml e só soma a matrícula; deploy/container/enroll.sh setup prepara CA mínima, segredo,
# diretórios e host.env, sem refazer o que já existe.
. "$(dirname "$0")/lib.sh"
h_sandbox
B="$H_DIR/compose/compose.production.yaml" O="$H_DIR/compose/compose.enroll.yaml" E="$H_ROOT/deploy/container/enroll.sh"

# cmd <arquivo> <serviço>: a linha command do serviço
cmd() { awk -v s="  $2:" '$0 == s {f=1; next} f && /^  [a-z]/ {f=0} f && /^    command:/ {sub(/^    command: \[/, ""); sub(/\]$/, ""); print; exit}' "$1"; }
bc=$(cmd "$B" collector | sed 's#"/etc/possessio/sensor-keys.json"#"/var/lib/possessio/keys/sensor-keys.json"#') oc=$(cmd "$O" collector)
[ -n "$bc" ] && case "$oc" in "$bc, \"-enroll-dir\""*) true ;; *) false ;; esac && h_pass "coletor: mesmo comando da produção + matrícula" \
  || h_failed "coletor: comando divergiu da produção" "$bc
$oc"
bk=$(cmd "$B" console) ok=$(cmd "$O" console)
[ -n "$bk" ] && case "$ok" in "$bk, \"-enroll-dir\""*) true ;; *) false ;; esac && h_pass "console: mesmo comando da produção + matrícula" \
  || h_failed "console: comando divergiu da produção" "$bk
$ok"
grep -q 'collector-enroll-ca-key: { file:' "$O" && ! grep -A3 '^  console:' "$O" | grep -q collector-enroll-ca-key && h_pass "chave da CA mínima só no coletor" || h_failed "chave da CA mínima"
h_run "$H_DIR/check-runtime.sh" "$O"; h_expect "compose.enroll.yaml endurecido" 0

# enroll.sh setup em diretórios de teste
T="$H_TMP/host"; mkdir -p "$T/etc/pki/collector" "$T/sec" "$T/data"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=collector -keyout "$T/k" -out "$T/etc/pki/collector/collector.crt" 2>/dev/null
printf '{"web-01":"AAAA"}\n' >"$T/etc/sensor-keys.json"
printf '%s\n' "POSSESSIO_SECRETS_DIR=$T/sec" "POSSESSIO_DATA_DIR=$T/data" "POSSESSIO_PKI_DIR=$T/etc/pki" "POSSESSIO_BASE=shirudo" >"$T/etc/host.env"
POSSESSIO_ENROLL_OWNER=$(id -u)
export POSSESSIO_CONFIG_DIR="$T/etc" POSSESSIO_HOST_ROOT=1 POSSESSIO_ENROLL_OWNER
h_run sh "$E" setup --collector-url "http://10.0.0.5:9443"; h_expect "endereço sem https é recusado" 2 "inválido"
h_run sh "$E" setup --collector-url "https://10.0.0.5:9443/x"; h_expect "endereço com caminho é recusado" 2 "inválido"
h_run sh "$E" setup --collector-url "https://10.0.0.5:9443"; h_expect "setup liga a matrícula" 0 "matrícula ligada"
ca1=$(cat "$T/etc/ca/enroll/enroll-ca.crt")
[ "$(stat -c %a "$T/sec/collector-enroll-ca.key" 2>/dev/null || stat -f %Lp "$T/sec/collector-enroll-ca.key")" = 400 ] && h_pass "segredo da CA 0400" || h_failed "segredo da CA 0400"
openssl x509 -in "$T/etc/pki/collector/enroll-ca.crt" -noout -text | grep -q 'CA:TRUE, pathlen:0' && h_pass "CA mínima: raiz própria, pathlen 0" || h_failed "CA mínima"
cmp -s "$T/etc/sensor-keys.json" "$T/data/collector-keys/sensor-keys.json" && h_pass "mapa de chaves antigo copiado" || h_failed "mapa de chaves"
[ -d "$T/data/enroll" ] && grep -qx 'POSSESSIO_ENROLL=1' "$T/etc/host.env" && grep -qx 'POSSESSIO_COLLECTOR_URL=https://10.0.0.5:9443' "$T/etc/host.env" \
  && grep -qx 'POSSESSIO_BASE=shirudo' "$T/etc/host.env" && h_pass "host.env com matrícula, resto intacto" || h_failed "host.env" "$(cat "$T/etc/host.env")"
printf '{"web-02":"BBBB"}\n' >"$T/data/collector-keys/sensor-keys.json"
h_run sh "$E" setup; h_expect "setup de novo (endereço do host.env)" 0 "https://10.0.0.5:9443"
[ "$(cat "$T/etc/ca/enroll/enroll-ca.crt")" = "$ca1" ] && h_pass "CA mínima não é refeita" || h_failed "CA refeita"
grep -q web-02 "$T/data/collector-keys/sensor-keys.json" && h_pass "chaves aprovadas não são sobrescritas" || h_failed "chaves sobrescritas"
[ "$(grep -c '^POSSESSIO_ENROLL=' "$T/etc/host.env")" = 1 ] && h_pass "host.env sem linhas repetidas" || h_failed "linhas repetidas"
h_run sh "$E" status; h_expect "status mostra endereço e pin" 0 "pin: "
h_done
