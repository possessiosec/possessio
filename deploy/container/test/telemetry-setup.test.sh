#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-T83, BK-T84, ST-1143: telemetry-setup.sh cria uma vez as chaves, os certificados e o telemetry.json, não troca o que
# existe e, sem como criar, diz o que falta. Sem rede e sem Docker (stub que responde ao gen-audit-key).
. "$(cd "$(dirname "$0")" && pwd)/../../hardening/test/lib.sh"
h_sandbox
E="$H_ROOT/deploy/container/telemetry-setup.sh"
mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
fresh() { # fresh <nome>: host vazio com a CA do instalador
  T="$H_TMP/$1"; mkdir -p "$T/etc" "$T/sec" "$T/data"
  POSSESSIO_CERT_DAYS=365 bash "$H_DIR/mtls/lab-ca.sh" "$T/etc/ca" gate >/dev/null 2>&1 # como o assistente
  export POSSESSIO_CONFIG_DIR="$T/etc" POSSESSIO_SECRETS_DIR="$T/sec" POSSESSIO_DATA_DIR="$T/data"
}
POSSESSIO_TELEMETRY_OWNER=$(id -u):$(id -g)
export POSSESSIO_HOST_ROOT=1 POSSESSIO_TELEMETRY_OWNER STUB_TELEMETRY=1
IMG=registry.example.com/possessio/telemetry@sha256:2222222222222222222222222222222222222222222222222222222222222222

h_run sh "$E"; h_expect "sem comando mostra o uso" 2 "telemetry-setup.sh ensure"
fresh a
h_run sh "$E" prepare; h_expect "prepare (assistente) sem a imagem" 0
[ -s "$T/sec/telemetry-tls.key" ] && [ -s "$T/sec/console-telemetry.key" ] && [ ! -s "$T/sec/telemetry-audit.key" ] && h_pass "prepare deixa a chave da trilha para depois" || h_failed "prepare" "$(ls -la "$T/sec")"
h_run sh "$E" ensure; h_expect "ensure sem imagem por digest não fica pronto" 1 "telemetry-audit.key"
POSSESSIO_TELEMETRY_IMAGE=registry.example.com/possessio/telemetry:latest h_run sh "$E" ensure; h_expect "imagem por tag é recusada" 1 "por digest"
h_not_called "nada roda com a imagem por tag" "gen-audit-key"
export POSSESSIO_TELEMETRY_IMAGE=$IMG
h_run sh "$E" ensure; h_expect "ensure com a imagem verificada" 0 "telemetria preparada"
h_called "chave da trilha: sem rede, sem capability, sem root" "run --rm --pull never --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user $(id -u):$(id -g)"
for f in telemetry-pseudonym-key telemetry-audit.key telemetry-tls.key telemetry-tls.crt telemetry-client-ca.crt console-telemetry.key; do
  [ -s "$T/sec/$f" ] && [ "$(mode "$T/sec/$f")" = 400 ] || h_failed "$f 0400 e preenchido"
done; h_pass "segredos preenchidos e 0400 conferidos"
for f in siem-ca siem-client-cert siem-client-key; do [ -e "$T/sec/$f" ] && [ ! -s "$T/sec/$f" ] || h_failed "$f vazio"; done; h_pass "siem-* vazios até o operador preencher"
[ -z "$(find "$T/sec" -name '.telemetry*')" ] && h_pass "sem temporário com chave para trás" || h_failed "sobrou temporário" "$(ls -la "$T/sec")"
openssl verify -CAfile "$T/etc/ca/ca.crt" "$T/sec/telemetry-tls.crt" "$T/etc/pki/console/console.crt" >/dev/null 2>&1 && h_pass "certificados emitidos pela CA interna" || h_failed "certificados"
openssl x509 -in "$T/sec/telemetry-tls.crt" -noout -text | grep -q 'DNS:telemetry' && openssl x509 -in "$T/etc/pki/console/console.crt" -noout -subject | grep -q 'CN *= *console' \
  && h_pass "nome da telemetria e CN da console" || h_failed "nomes nos certificados"
J="$T/etc/telemetry.json"
grep -q '"lab": false' "$J" && grep -q '"allowed_hosts": \[\]' "$J" && grep -q '"delegating_clients": \["console"\]' "$J" && ! grep -q 'file:\|PRIVATE' "$J" \
  && h_pass "telemetry.json fora do laboratório, só com referências" || h_failed "telemetry.json" "$(cat "$J")"
# cada secret:<nome> do telemetry.json é um segredo que o serviço declara no compose
CP="$H_DIR/compose/compose.production.yaml"; lack=""
decl=$(awk '/^  telemetry:$/ {f=1; next} f && /^  [a-z]/ {exit} f && /^    secrets:/' "$CP" | tr -d '[],')
for r in $(grep -o 'secret:[a-z0-9-]*' "$J" | cut -d: -f2); do case " $decl " in *" $r "*) ;; *) lack="$lack $r" ;; esac; done
[ -n "$decl" ] && [ -z "$lack" ] && h_pass "referências do telemetry.json declaradas no compose" || h_failed "referências sem segredo no compose:$lack"
sum() { (cd "$T" && find sec etc -type f -exec openssl dgst -sha256 -r {} + | sort); }
b=$(sum); h_run sh "$E" ensure; h_expect "ensure de novo" 0
[ "$(sum)" = "$b" ] && h_pass "de novo não muda nenhum arquivo" || h_failed "arquivos mudaram"
# BK-DH18: telemetry.json gerado antes da história do aparelho ganha a entrada dela; o editado pelo operador, não
J="$T/etc/telemetry.json"; cp "$J" "$H_TMP/tj"
grep -v '"history"' "$H_TMP/tj" | sed 's/tetragon.log",$/tetragon.log"/' >"$J"
h_run sh "$E" ensure; h_expect "telemetry.json de antes da história" 0; cmp -s "$J" "$H_TMP/tj" && h_pass "ganha a entrada, e só ela" || h_failed "telemetry.json" "$(cat "$J")"
printf '{"inputs":{"tetragon":"/outro"}}\n' >"$J"; h_run sh "$E" ensure; grep -qx '{"inputs":{"tetragon":"/outro"}}' "$J" && h_pass "telemetry.json do operador fica como está" || h_failed "mexeu no do operador"
cp "$H_TMP/tj" "$J"
# o que o operador mudou fica
printf 'CA-DO-SIEM' >"$H_TMP/x"; rm -f "$T/sec/siem-ca"; cp "$H_TMP/x" "$T/sec/siem-ca"; rm -f "$T/sec/telemetry-tls.crt"
k=$(cat "$T/sec/telemetry-pseudonym-key") a=$(cat "$T/sec/telemetry-audit.key")
h_run sh "$E" ensure; h_expect "repõe só o que sumiu" 0
[ -s "$T/sec/telemetry-tls.crt" ] && [ "$(cat "$T/sec/siem-ca")" = CA-DO-SIEM ] && [ "$(cat "$T/sec/telemetry-pseudonym-key")" = "$k" ] && [ "$(cat "$T/sec/telemetry-audit.key")" = "$a" ] \
  && h_pass "chaves e siem-ca intactos" || h_failed "trocou o que existia"
# --- par que não casa (o certs.sh refaz o que é da CA interna; o resto fica de fora) ---
fresh r; h_run sh "$E" ensure; h_expect "instalação" 0
POSSESSIO_CERT_DAYS=5 bash "$H_DIR/mtls/lab-ca.sh" "$H_TMP/outra" telemetry >/dev/null 2>&1
rm -f "$T/sec/telemetry-tls.key"; cp "$H_TMP/outra/telemetry/telemetry.key" "$T/sec/telemetry-tls.key"
h_run sh "$E" ensure; h_expect "par que não casa: telemetria fica de fora" 1 "certificado e chave da telemetria não casam"
h_run sh "$H_ROOT/deploy/container/certs.sh" renew --files; h_run sh "$E" ensure; h_expect "refeito pelo certs.sh, a telemetria volta" 0
# --- cópia do Tetragon (BK-T86, ST-1146) ---
TL="$H_ROOT/deploy/container/tetragon-log.sh"
cat >"$H_TMP/tetra" <<'JSON'
{"process_kprobe":{"process":{"binary":"/possessio-gate"},"policy_name":"possessio-gate-exec-monitor"}}
{"process_kprobe": {"policy_name": "possessio-waf-egress-monitor"}}
{"process_exec":{"process":{"binary":"/bin/sh"},"parent":{"binary":"/usr/local/bin/envoy"}}}
{"process_exec":{"process":{"binary":"/usr/bin/x","arguments":"marca-canario \"policy_name\":\"possessio-x"},"parent":{"binary":"/bin/bash"}}}
{"process_kprobe":{"policy_name":"outra"}}
{"process_exec":{"process":{"binary":"/possessio-gate","arguments":"healthcheck-canario"},"parent":{"binary":"/usr/bin/runc"}}}
{"process_exec":{"process":{"binary":"/usr/bin/y"},"parent":{"binary":"/usr/bin/z","parent_exec_id":"x"},"ancestors":[{"binary":"/usr/local/bin/envoy"}]}}
{"process_exit":{"process":{"binary":"/possessio-gate"}}}
JSON
sh "$TL" --filter <"$H_TMP/tetra" >"$H_TMP/tetra.out"
[ "$(wc -l <"$H_TMP/tetra.out" | tr -d ' ')" = 3 ] && ! grep -q 'marca-canario\|healthcheck-canario\|/usr/bin/y' "$H_TMP/tetra.out" \
  && h_pass "só os eventos da suíte passam; linha de comando de outro processo fica" || h_failed "filtro do Tetragon" "$(cat "$H_TMP/tetra.out")"
# sem a CA do instalador (SPIRE)
T="$H_TMP/b"; mkdir -p "$T/etc" "$T/sec" "$T/data"; export POSSESSIO_CONFIG_DIR="$T/etc" POSSESSIO_SECRETS_DIR="$T/sec" POSSESSIO_DATA_DIR="$T/data"
h_run sh "$E" ensure; h_expect "sem CA interna diz o que falta" 1 "sem a CA interna"
[ -e "$T/etc/telemetry.json" ] && h_failed "telemetry.json sem chaves" || h_pass "nada pela metade"
h_run sh "$E" placeholders; h_expect "placeholders" 0
[ -e "$T/sec/console-telemetry.key" ] && [ ! -s "$T/sec/console-telemetry.key" ] && h_pass "arquivos vazios para o Compose" || h_failed "placeholders" "$(ls -la "$T/sec")"
[ -d "$T/etc/pki/console" ] && [ -d "$T/data/tetragon-log" ] && [ "$(mode "$T/data/tetragon-log")" = 700 ] \
  && h_pass "pastas que o compose monta existem (o Podman recusa montar pasta ausente)" || h_failed "pastas montadas" "$(ls -la "$T/etc" "$T/data")"
h_run sh "$E" ensure; h_expect "arquivo vazio conta como ausente" 1 "console-telemetry.key"
# imagem que falha
fresh c
printf '#!/bin/sh\nexit 1\n' >"$H_TMP/docker"; chmod +x "$H_TMP/docker"
PATH="$H_TMP:$PATH" h_run sh "$E" ensure; h_expect "imagem que falha não deixa chave" 1 "não gerou a chave da trilha"
[ -s "$T/sec/telemetry-audit.key" ] || [ -n "$(find "$T/sec" -name '.telemetry*')" ] && h_failed "restou chave" || h_pass "sem chave nem temporário"
h_done
