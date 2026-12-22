#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# S-0067 BK-LLM41, BK-LLM43, BK-CO33: advisor.sh grava a chave da API sem eco e sem argumento, com dono e permissão
# fechados; apply confere com a conselheira antes de instalar e liga o timer; run roda só o que está ligado; o valor
# da chave nunca aparece na saída nem nos argumentos do docker. Sem rede, sem root de verdade (id, chown, docker e
# systemctl são stubs).
. "$(dirname "$0")/../../hardening/test/lib.sh"
C="$H_ROOT/deploy/container"
T=$(mktemp -d "${TMPDIR:-/tmp}/possessio-advisor.XXXXXX")
B="$T/bin"; mkdir -p "$B"
printf '#!/bin/sh\necho 0\n' >"$B/id"
printf '#!/bin/sh\nexit 0\n' >"$B/chown"
printf '#!/bin/sh\nexit 0\n' >"$B/systemctl"
# docker: guarda os argumentos; "run ... check" responde como o binário; ps não acha contêiner nenhum.
cat >"$B/docker" <<STUB
#!/bin/sh
echo "\$*" >>"$T/docker.log"
case "\$1" in
  ps) exit 0 ;;
  run) case "\$*" in *" check "*) [ -n "\${STUB_CHECK_FAIL:-}" ] && exit 1
         printf 'perfil: local\nmodelo: m\nroutes           ligada=true dado=shape LLM\nsummary          ligada=true dado=shape LLM\nvpatch           ligada=false dado=redacted sem LLM\n' ;; esac ;;
esac
exit 0
STUB
chmod +x "$B"/*
export PATH="$B:$PATH" POSSESSIO_CONFIG_DIR="$T/etc" POSSESSIO_DATA_DIR="$T/srv" POSSESSIO_SYSTEMD_DIR="$T/systemd" \
  POSSESSIO_ADVISOR_IMAGE="registry.example.com/possessio/telemetry@sha256:0123456789abcdef"
mkdir -p "$T/systemd"
K='sk-proj-AbCdEf0123456789_xyz-TEST'

H_OUT=$(sh "$C/advisor.sh" --help 2>&1); H_RC=$?; h_expect "ajuda lista os comandos" 2 "advisor.sh key"

H_OUT=$(printf '%s\n' "$K" | sh "$C/advisor.sh" key 2>&1); H_RC=$?; h_expect "key grava a chave lida da entrada" 0 "chave gravada"
case "$H_OUT" in *"$K"*) h_failed "a saída mostrou a chave" ;; *) h_pass "a chave não aparece na saída" ;; esac
[ "$(cat "$T/etc/secrets/advisor-api-key")" = "$K" ] && h_pass "chave no arquivo de segredo" || h_failed "conteúdo da chave"
m=$(stat -c %a "$T/etc/secrets/advisor-api-key" 2>/dev/null || stat -f %Lp "$T/etc/secrets/advisor-api-key")
[ "$m" = 400 ] && h_pass "chave com permissão 0400" || h_failed "permissão da chave: $m"
grep -Eq '^[0-9a-f]{64}$' "$T/etc/secrets/advisor-pseudonym" && h_pass "chave de pseudônimo criada (32 bytes aleatórios)" || h_failed "pseudônimo"
grep -q 'key=set pseudonym=set' "$T/etc/advisor/advisor.status" && h_pass "advisor.status diz key=set, sem o valor" || h_failed "status" "$(cat "$T/etc/advisor/advisor.status")"
! grep -q "$K" "$T/etc/advisor/advisor.status" && h_pass "status sem a chave" || h_failed "status com a chave"

H_OUT=$(printf 'curta\n' | sh "$C/advisor.sh" key 2>&1); H_RC=$?; h_expect "chave com formato estranho é recusada" 1 "formato inesperado"
[ "$(cat "$T/etc/secrets/advisor-api-key")" = "$K" ] && h_pass "a recusa não mexe na chave gravada" || h_failed "chave trocada na recusa"
H_OUT=$(printf '%0513d\n' 0 | sh "$C/advisor.sh" key 2>&1); H_RC=$?; h_expect "chave com 513 caracteres é recusada" 1 "formato inesperado"
H_OUT=$(printf 'abcdefghijklmnopqrstu;vwxyz\n' | sh "$C/advisor.sh" key 2>&1); H_RC=$?; h_expect "chave com caractere fora do alfabeto é recusada" 1 "formato inesperado"
[ "$(cat "$T/etc/secrets/advisor-api-key")" = "$K" ] && h_pass "as recusas de tamanho e alfabeto não mexem na chave" || h_failed "chave trocada na recusa de tamanho ou alfabeto"

H_OUT=$(printf '\n' | sh "$C/advisor.sh" key --optional 2>&1); H_RC=$?; h_expect "key --optional vazio sai com 3" 3 ""
H_OUT=$(printf '\n' | sh "$C/advisor.sh" key 2>&1); H_RC=$?; h_expect "key vazio sem --optional é erro" 1 "nada lido"
[ "$(cat "$T/etc/secrets/advisor-api-key")" = "$K" ] && h_pass "vazio não mexe na chave gravada" || h_failed "chave trocada por vazio"
H_OUT=$(printf '%s' "$K" | sh "$C/advisor.sh" key --optional 2>&1); H_RC=$?; h_expect "chave de arquivo sem quebra de linha no fim é aceita" 0 "chave gravada"
[ "$(cat "$T/etc/secrets/advisor-api-key")" = "$K" ] && h_pass "chave inteira sem a quebra de linha" || h_failed "chave cortada"
cat >"$T/advisor.json" <<'JSON'
{
  "format": "possessio-advisor/1",
  "provider": {"api_key_ref": "secret:advisor-api-key", "base_url": "https://api.openai.com/v1", "model": "gpt-6-luna"},
  "features": {"routes": {"enabled": true, "tokens_per_day": 100000}}
}
JSON
H_OUT=$(sh "$C/advisor.sh" apply "$T/advisor.json" --yes 2>&1); H_RC=$?; h_expect "apply instala depois do check" 0 "advisor.json aplicado"
cmp -s "$T/advisor.json" "$T/etc/advisor/advisor.json" && h_pass "advisor.json instalado" || h_failed "advisor.json"
[ -f "$T/systemd/possessio-advisor.timer" ] && grep -q 'OnCalendar=hourly' "$T/systemd/possessio-advisor.timer" && h_pass "timer de hora em hora" || h_failed "timer"
grep -q 'timer=on' "$T/etc/advisor/advisor.status" && h_pass "status timer=on" || h_failed "timer no status"
run=$(grep '^run ' "$T/docker.log" | head -1)
for want in '--read-only' '--cap-drop ALL' 'no-new-privileges:true' '/run/secrets/advisor-api-key:ro' '/run/secrets/advisor-pseudonym:ro' '@sha256:' ' check '; do
  case "$run" in *"$want"*) h_pass "docker run com $want" ;; *) h_failed "docker run sem $want" "$run" ;; esac
done
! grep -q "$K" "$T/docker.log" && h_pass "a chave nunca vai em argumento do docker" || h_failed "chave em argumento"

H_OUT=$(STUB_CHECK_FAIL=1 sh "$C/advisor.sh" apply "$T/advisor.json" --yes 2>&1); H_RC=$?; h_expect "arquivo recusado pela conselheira não é instalado" 2 "recusado"

mkdir -p "$T/srv/gate-log"; echo '{}' >"$T/srv/gate-log/decisions.log"
: >"$T/docker.log"
H_OUT=$(sh "$C/advisor.sh" run 2>&1); H_RC=$?; h_expect "run roda o lote" 0 ""
grep -q ' routes -config ' "$T/docker.log" && grep -q ' summary -config ' "$T/docker.log" && h_pass "run roda rotas e resumo (ligados)" || h_failed "run" "$(cat "$T/docker.log")"
! grep -q ' vpatch ' "$T/docker.log" && h_pass "run não roda o que está desligado ou sem entrada" || h_failed "vpatch rodou"
grep -q 'last_result=ok' "$T/etc/advisor/advisor.status" && grep -q 'last_run=20' "$T/etc/advisor/advisor.status" && h_pass "status com o último lote" || h_failed "último lote"

H_OUT=$(sh "$C/advisor.sh" off 2>&1); H_RC=$?; h_expect "off desliga a rodada" 0 "desligada"
grep -q 'timer=off' "$T/etc/advisor/advisor.status" && h_pass "status timer=off" || h_failed "timer=off"

H_OUT=$(sh "$C/advisor.sh" key --remove 2>&1); H_RC=$?; h_expect "key --remove apaga" 0 "apagada"
H_OUT=$(sh "$C/advisor.sh" apply "$T/advisor.json" --yes 2>&1); H_RC=$?; h_expect "provedor com chave sem chave gravada é recusado" 2 "advisor.sh key"
! grep -Eq 'Bearer|curl |api\.openai\.com' "$C/advisor.sh" && h_pass "advisor.sh não chama o provedor nem monta cabeçalho" || h_failed "advisor.sh toca na API"

rm -rf "$T"
printf '%s: %d/%d\n' "$(basename "$0")" $((H_COUNT - H_FAILS)) "$H_COUNT"
[ "$H_FAILS" -eq 0 ]
