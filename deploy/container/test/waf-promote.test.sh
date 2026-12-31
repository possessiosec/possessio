#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# S-0021 BK-WAF30..WAF37: waf-promote.sh, a promoção agendada monitor -> enforce, de ponta a ponta com o
# possessio-waf evaluate de verdade (go build) e logs sintéticos no lugar do journal. O docker e o journalctl são
# stubs: o docker run executa o binário local com os mesmos argumentos, o journalctl entrega o log de cada etiqueta.
# Sem rede, sem root, sem Docker.
. "$(dirname "$0")/../../hardening/test/lib.sh"
C="$H_ROOT/deploy/container"
H_TMP=$(mktemp -d "${TMPDIR:-/tmp}/possessio-wafpromote.XXXXXX")
trap 'rm -rf "$H_TMP"' EXIT
export STUB_LOG="$H_TMP/calls.log"
WAF="$H_TMP/possessio-waf"
(cd "$H_ROOT/go" && go build -o "$WAF" ./cmd/possessio-waf) || { echo "go build falhou" >&2; exit 1; }
export WAF

# Stubs: journalctl entrega $LOGS/<etiqueta>.log; docker run troca /eval pelo diretório montado e roda o binário.
B="$H_TMP/bin"; mkdir -p "$B"
cat >"$B/journalctl" <<'EOF'
#!/bin/sh
echo "journalctl $*" >>"$STUB_LOG"
for a in "$@"; do case "$a" in CONTAINER_TAG=*) cat "$LOGS/${a#CONTAINER_TAG=}.log" 2>/dev/null ;; esac; done
exit 0
EOF
cat >"$B/docker" <<'EOF'
#!/bin/sh
echo "docker $*" >>"$STUB_LOG"
case "$1" in
  ps) [ -n "${STUB_NO_WAF:-}" ] || echo c0ffee ;;
  inspect) echo sha256:feedface ;;
  run)
    [ -z "${STUB_RUN_FAIL:-}" ] || exit 1
    src=""; while [ $# -gt 0 ]; do
      case "$1" in -v) src=${2%%:/eval:ro}; shift ;; evaluate) break ;; esac; shift
    done
    [ -n "$src" ] || exit 99
    args=""; for a in "$@"; do args="$args $(printf '%s' "$a" | sed "s|^/eval/|$src/|")"; done
    # shellcheck disable=SC2086
    exec "$WAF" $args ;;
esac
EOF
chmod +x "$B/journalctl" "$B/docker"

R="$H_TMP/root"
export POSSESSIO_HOST_ROOT="$R" LOGS="$H_TMP/logs"
RULES=$(cd "$H_ROOT/go" && sed -n 's/^const RuleSetVersion = "\(.*\)"$/\1/p' waf/readiness.go)

ago() { date -u -d "-$1 hours" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v-"$1"H +%Y-%m-%dT%H:%M:%SZ; }
ahead() { date -u -d "+$1 hours" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+"$1"H +%Y-%m-%dT%H:%M:%SZ; }

# reset <modo> <horas em monitor> [rule_set] [hold_until]: raiz falsa com o arquivo de modo e o estado.
reset() {
  rm -rf "$R" "$LOGS"; mkdir -p "$R/etc/possessio" "$R/var/lib/possessio-waf-eval" "$LOGS"
  printf '{"mode":"%s"}\n' "$1" >"$R/etc/possessio/possessio-waf.json"
  printf '{"mode":"%s","monitor_since":"%s","rule_set":"%s","hold_until":"%s"}\n' "$1" "$(ago "$2")" "${3:-$RULES}" "${4:-}" \
    >"$R/var/lib/possessio-waf-eval/state.json"
  : >"$STUB_LOG"
}

# traffic <pedidos> <fontes> <bloqueados permitidos>: linhas da borda (JSON) e do WAF como o journal as entrega. Há
# também recusas do gate com bloqueio do WAF (ataque), que nunca contam como falso positivo.
traffic() {
  awk -v n="$1" -v s="$2" -v fp="$3" -v logs="$LOGS" 'BEGIN {
    e = logs "/possessio-edge.log"; w = logs "/possessio-waf.log"
    print "2026-12-14T00:00:00Z possessio-edge refused ip=203.0.113.9 peer=203.0.113.9 code=403 by=possessio_waf rid=x" > e
    print "2026/12/14 00:00:00 possessio-waf: mode=monitor rule_set=x" > w
    for (i = 0; i < n; i++) {
      printf "{\"request_id\":\"r%d\",\"code\":200,\"flags\":\"-\",\"upstream\":\"10.0.0.5:8000\",\"source\":\"198.51.100.%d\"}\n", i, i % s > e
      if (i % 97 == 0) printf "2026/12/14 00:00:00 possessio-waf rule=920350 severity=warning disruptive=false tx=\"r%d\" path=\"/\"\n", i > w
    }
    for (i = 0; i < fp; i++) {
      printf "2026/12/14 00:00:00 possessio-waf rule=942100 severity=critical disruptive=false tx=\"r%d\" path=\"/busca\"\n", i * 7 > w
      printf "2026/12/14 00:00:00 possessio-waf rule=949110 severity=critical disruptive=true tx=\"r%d\" path=\"/busca\"\n", i * 7 > w
    }
    for (i = 0; i < 3000; i++) {
      printf "{\"request_id\":\"a%d\",\"code\":403,\"flags\":\"-\",\"upstream\":null,\"source\":\"203.0.113.9\"}\n", i > e
      printf "2026/12/14 00:00:00 possessio-waf rule=949110 severity=critical disruptive=true tx=\"a%d\" path=\"/x\"\n", i > w
    }
  }'
}

mode() { tr -d ' \n' <"$R/etc/possessio/possessio-waf.json"; }
state() { cat "$R/var/lib/possessio-waf-eval/state.json"; }
run() { H_OUT=$(env PATH="$B:$PATH" sh "$C/waf-promote.sh" "$@" 2>&1); H_RC=$?; }

echo "== waf-promote.sh"
[ -n "$RULES" ] && h_pass "versão do conjunto de regras lida ($RULES)" || h_failed "sem RuleSetVersion"

# 1. 72 h de tráfego limpo de 60 fontes: promove pelo arquivo de modo, com registro e cópia para voltar atrás.
reset monitor 73; traffic 12000 60 0; run run
h_expect "72 h limpas de 60 fontes promovem" 0 "PROMOTED monitor -> enforce"
[ "$(mode)" = '{"mode":"enforce"}' ] && h_pass "arquivo de modo em enforce" || h_failed "arquivo de modo" "$(mode)"
grep -q '"mode":"monitor"' "$R/etc/possessio/possessio-waf.json.prev" && h_pass "modo anterior guardado para voltar atrás" || h_failed "sem .prev"
grep -q '"mode":"enforce"' <<<"$(state)" && h_pass "estado em enforce" || h_failed "estado" "$(state)"
grep -q 'PROMOTED monitor -> enforce.*"Reason":"ready".*"Allowed":12000,"Sources":60' "$R/var/lib/possessio-waf-eval/history.log" \
  && h_pass "histórico com a decisão e as contagens (3000 recusas do gate fora)" || h_failed "histórico" "$(cat "$R/var/lib/possessio-waf-eval/history.log")"
grep -q '/busca\|/x"' "$R/var/lib/possessio-waf-eval/history.log" && h_failed "caminho de pedido no histórico" || h_pass "histórico sem caminho de pedido"
h_called "journal da borda lido desde o início do monitor" "CONTAINER_TAG=possessio-edge _UID=0 PRIORITY=6"
grep -Eq "journalctl .*--since [0-9-]+ [0-9:]+ UTC .*CONTAINER_TAG=possessio-waf _UID=0" "$STUB_LOG" && h_pass "journal do WAF com --since em UTC" || h_failed "since" "$(cat "$STUB_LOG")"
grep -q 'docker run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true --user 65532:65532' "$STUB_LOG" \
  && grep -q 'sha256:feedface evaluate' "$STUB_LOG" && h_pass "evaluate na mesma imagem do WAF em execução, sem rede e sem privilégio" || h_failed "docker run" "$(cat "$STUB_LOG")"
ls "$R/var/lib/possessio-waf-eval" | grep -q '^run\.' && h_failed "diretório temporário ficou" || h_pass "diretório temporário removido"

# 2. Em enforce, nem uma enxurrada de bloqueios volta para monitor (BK-WAF35).
traffic 100 5 0; run run
h_expect "enforce fica em enforce com enxurrada de bloqueios" 0 "enforcing"
[ "$(mode)" = '{"mode":"enforce"}' ] && h_pass "nenhum rebaixamento automático" || h_failed "rebaixou" "$(mode)"

# 3. Falso positivo acima de 0,1 %: fica em monitor e nomeia a regra.
reset monitor 80; traffic 12000 60 120; run run
h_expect "1 % de falso positivo não promove" 0 '"Reason":"false_positives"'
[ "$(mode)" = '{"mode":"monitor"}' ] && h_pass "arquivo de modo intocado" || h_failed "promoveu com falso positivo" "$(mode)"
printf '%s' "$H_OUT" | grep -q '"TopRules":\[942100' && h_pass "regra que contribuiu nomeada" || h_failed "TopRules" "$H_OUT"
[ ! -e "$R/etc/possessio/possessio-waf.json.prev" ] && h_pass "sem cópia quando não troca" || h_failed ".prev sem troca"

# 4. Poucas fontes e cedo demais.
reset monitor 80; traffic 12000 5 0; run run
h_expect "5 fontes não promovem" 0 '"Reason":"too_few_sources"'
[ "$(mode)" = '{"mode":"monitor"}' ] && h_pass "monitor com poucas fontes" || h_failed "promoveu com poucas fontes"
reset monitor 10; traffic 12000 60 0; run run
h_expect "10 h não promovem" 0 '"Reason":"too_early"'
reset monitor 80; traffic 900 60 0; run run
h_expect "poucos pedidos não promovem" 0 '"Reason":"too_few_requests"'
[ "$(mode)" = '{"mode":"monitor"}' ] && h_pass "monitor com poucos pedidos" || h_failed "promoveu com poucos pedidos"

# 5. Conjunto de regras novo reinicia o relógio com a versão que o WAF roda.
reset monitor 80 "coraza-0+crs-0+possessio-0"; traffic 12000 60 0; run run
h_expect "regras novas reiniciam o relógio" 0 "clock restarted"
grep -q "\"rule_set\":\"$RULES\"" <<<"$(state)" && h_pass "estado com a versão nova" || h_failed "rule_set" "$(state)"
[ "$(mode)" = '{"mode":"monitor"}' ] && h_pass "monitor depois do reinício" || h_failed "modo depois do reinício"
run run; h_expect "logo depois do reinício é cedo demais" 0 '"Reason":"too_early"'

# 6. Expiração de 30 dias promove mesmo com falso positivo, com alarme (S-0003, BK-WAF34).
reset monitor 721; traffic 12000 60 120; run run
h_expect "30 dias em monitor promovem com alarme" 0 "ALARM"
printf '%s' "$H_OUT" | grep -q '"Reason":"monitor_expired"' && [ "$(mode)" = '{"mode":"enforce"}' ] && h_pass "expiração vira enforce" || h_failed "expiração" "$H_OUT"

# 7. Rebaixamento humano: demote volta a monitor e segura a promoção 7 dias (BK-WAF35).
reset enforce 100; run demote
h_expect "demote rebaixa" 0 "DEMOTED enforce -> monitor"
[ "$(mode)" = '{"mode":"monitor"}' ] && h_pass "arquivo de modo em monitor" || h_failed "demote" "$(mode)"
grep -Eq '"hold_until":"20[0-9-]+T' <<<"$(state)" && h_pass "promoção segura no estado" || h_failed "hold" "$(state)"
traffic 12000 60 0; run run
h_expect "segura depois do rebaixamento" 0 '"Reason":"held_after_demotion"'
[ "$(mode)" = '{"mode":"monitor"}' ] && h_pass "não promove durante a espera" || h_failed "promoveu na espera"
# Arquivo de modo trocado à mão para monitor: conta como rebaixamento humano.
reset enforce 100; traffic 12000 60 0; printf '{"mode":"monitor"}\n' >"$R/etc/possessio/possessio-waf.json"; run run
h_expect "monitor à mão segura a promoção" 0 '"Reason":"held_after_demotion"'
[ "$(mode)" = '{"mode":"monitor"}' ] && h_pass "monitor à mão respeitado" || h_failed "repromoveu" "$(mode)"

# 8. Falhas não mudam nada.
reset monitor 80; traffic 12000 60 0; h_env STUB_RUN_FAIL=1 run run
h_expect "evaluate que falha é erro" 1 "nothing changed"
[ "$(mode)" = '{"mode":"monitor"}' ] && h_pass "falha não promove" || h_failed "promoveu na falha"
reset monitor 80; h_env STUB_NO_WAF=1 run run; h_expect "sem contêiner do WAF é erro" 1 "nothing changed"
reset monitor 80; printf '{"mode":"off"}' >"$R/etc/possessio/possessio-waf.json"; run run
h_expect "arquivo de modo inválido é erro" 1 "nothing changed"
[ "$(tr -d '\n' <"$R/etc/possessio/possessio-waf.json")" = '{"mode":"off"}' ] && h_pass "arquivo inválido intocado" || h_failed "arquivo inválido mexido"
reset monitor 80; rm -f "$R/var/lib/possessio-waf-eval/state.json"; traffic 12000 60 0; run run
h_expect "sem estado, cria e começa o relógio" 0 "state created"
grep -q '"mode":"monitor"' <<<"$(state)" && [ "$(mode)" = '{"mode":"monitor"}' ] && h_pass "estado novo em monitor, sem promover" || h_failed "estado novo" "$(state)"
run bogus; h_expect "comando desconhecido é erro de uso" 2 "use"

# 9. Promoção humana agora (BK-WAF68, ST-1195): mede antes, pergunta, recusa --yes acima do teto, e o demote é a volta.
reset monitor 2; traffic 900 60 0; run now --yes
h_expect "now --yes promove antes da janela quando não há falso positivo" 0 "PROMOTED monitor -> enforce by hand --yes"
[ "$(mode)" = '{"mode":"enforce"}' ] && grep -q '"mode":"enforce"' <<<"$(state)" && h_pass "modo e estado em enforce" || h_failed "now" "$(mode) $(state)"
grep -q '"mode":"monitor"' "$R/etc/possessio/possessio-waf.json.prev" && h_pass "now guarda o modo anterior" || h_failed "now sem .prev"
printf '%s' "$H_OUT" | grep -q '900 pedidos aceitos pelo gate, de 60 origens; 0 seriam recusados' && h_pass "now mostra o que a observação mediu" || h_failed "números do now" "$H_OUT"
run run; h_expect "o timer não desfaz a promoção humana" 0 '"Reason":"enforcing"'
run now --yes; h_expect "now em enforce não muda nada" 0 "já está em bloqueio"
run demote; h_expect "demote é a volta do now" 0 "DEMOTED enforce -> monitor"
[ "$(mode)" = '{"mode":"monitor"}' ] && h_pass "monitor depois da volta" || h_failed "volta" "$(mode)"
reset monitor 2; traffic 900 60 120; run now --yes
h_expect "now --yes recusa acima do teto de falsos positivos" 1 "nada mudou"
[ "$(mode)" = '{"mode":"monitor"}' ] && [ ! -e "$R/etc/possessio/possessio-waf.json.prev" ] && h_pass "recusa não toca no modo" || h_failed "recusa mexeu" "$(mode)"
run now --force; h_expect "now --force promove assim mesmo" 0 "by hand --force"
[ "$(mode)" = '{"mode":"enforce"}' ] && h_pass "--force em enforce" || h_failed "--force" "$(mode)"
reset monitor 2; h_env STUB_NO_WAF=1 run now --yes
h_expect "sem medida, --yes não promove" 1 "não consegui medir"
[ "$(mode)" = '{"mode":"monitor"}' ] && h_pass "sem medida fica em monitor" || h_failed "promoveu sem medida"
# Sem opção, pergunta no terminal; sem terminal (setsid), a resposta é não.
reset monitor 2; traffic 900 60 0
H_OUT=$(env PATH="$B:$PATH" python3 -c 'import os,sys; os.setsid(); os.execvp("sh", sys.argv[1:])' sh "$C/waf-promote.sh" now 2>&1 </dev/null); H_RC=$?
h_expect "sem terminal, now sem --yes não promove" 1 "nada mudou"
[ "$(mode)" = '{"mode":"monitor"}' ] && h_pass "a pergunta sem resposta é não" || h_failed "promoveu sem resposta"

# 10. A volta exata (ST-1195): undo devolve o arquivo de modo e o estado de antes, byte a byte; o demote segura 7 dias.
reset monitor 30 "$RULES" "$(ahead 5)"; traffic 900 60 0
cp "$R/etc/possessio/possessio-waf.json" "$H_TMP/mode.before"; cp "$R/var/lib/possessio-waf-eval/state.json" "$H_TMP/state.before"
run now --force; h_expect "now diz como voltar" 0 "waf-promote.sh undo"
run undo; h_expect "undo volta" 0 "UNDO enforce -> monitor"
cmp -s "$R/etc/possessio/possessio-waf.json" "$H_TMP/mode.before" && cmp -s "$R/var/lib/possessio-waf-eval/state.json" "$H_TMP/state.before" \
  && h_pass "undo do now: modo e estado byte a byte (relógio da observação e trava de antes)" || h_failed "undo do now" "$(mode) $(state)"
run undo; h_expect "segundo undo seguido não faz nada" 0 "nada a desfazer"
cmp -s "$R/var/lib/possessio-waf-eval/state.json" "$H_TMP/state.before" && h_pass "o segundo undo não mexe no estado" || h_failed "segundo undo" "$(state)"
reset enforce 30; cp "$R/etc/possessio/possessio-waf.json" "$H_TMP/mode.before"; cp "$R/var/lib/possessio-waf-eval/state.json" "$H_TMP/state.before"
run demote; h_expect "demote diz como voltar" 0 "waf-promote.sh undo"
run undo; cmp -s "$R/etc/possessio/possessio-waf.json" "$H_TMP/mode.before" && cmp -s "$R/var/lib/possessio-waf-eval/state.json" "$H_TMP/state.before" \
  && h_pass "undo do demote devolve o enforce exato" || h_failed "undo do demote" "$(mode) $(state)"
reset monitor 30; traffic 900 60 0; run now --force; printf '{ "mode": "enforce" }\n' >"$R/etc/possessio/possessio-waf.json" # trocado à mão depois
run undo; h_expect "undo recusa se o arquivo de modo mudou depois" 1 "mudou depois"
grep -q '{ "mode": "enforce" }' "$R/etc/possessio/possessio-waf.json" && h_pass "a recusa não mexe no modo" || h_failed "a recusa mexeu" "$(mode)"
run undo --force; h_expect "undo não tem opção" 2 "use"
run now --bogus; h_expect "opção desconhecida do now é erro de uso" 2 "use"
run run --force; h_expect "--force só existe no now" 2 "use"

# 11. Modelo positivo em uso (BK-WAF75): vai para o evaluate; desligado ou ausente, não vai; ilegível, tudo conta.
P="$R/srv/possessio/positive"
reset monitor 80; traffic 12000 60 120; run run
grep -q 'positive-model' "$STUB_LOG" && h_failed "sem modelo, a opção foi passada" || h_pass "sem modelo, o evaluate roda como antes"
reset monitor 80; mkdir -p "$P"; printf '{' >"$P/model.json"; traffic 12000 60 120; h_env POSSESSIO_POSITIVE=observe run run
h_expect "modelo ilegível não desculpa nenhuma recusa" 0 '"Reason":"false_positives"'
grep -q -- '-positive-model /eval/model.json' "$STUB_LOG" && h_pass "modelo em uso passado ao evaluate" || h_failed "modelo não passado" "$(cat "$STUB_LOG")"
reset monitor 80; mkdir -p "$P"; printf '{' >"$P/model.json"; traffic 12000 60 0; h_env POSSESSIO_POSITIVE=off run run
h_expect "modelo desligado não atrapalha a promoção" 0 "PROMOTED monitor -> enforce"
grep -q 'positive-model' "$STUB_LOG" && h_failed "modelo desligado foi passado" || h_pass "modelo desligado não é passado"

echo "waf-promote.test.sh: $((H_COUNT - H_FAILS))/$H_COUNT"
[ "$H_FAILS" -eq 0 ]
