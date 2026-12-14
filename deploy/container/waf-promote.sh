#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Promoção agendada do possessio-waf de monitor para enforce (S-0021, spec/suite/waf.md BK-WAF30..WAF37).
#
#   waf-promote.sh run      # o timer possessio-waf-promote roda de hora em hora: avalia e aplica
#   waf-promote.sh demote   # rebaixamento humano: volta a monitor e segura a promoção por 7 dias
#
# run lê do journal, desde o início do monitor, o log do WAF (etiqueta possessio-waf) e a linha JSON de cada pedido
# da borda (etiqueta possessio-edge), roda o possessio-waf evaluate na mesma imagem do WAF em execução (sem rede, sem
# privilégio, só leitura) e aplica a decisão: promote escreve {"mode":"enforce"} no arquivo de modo, que o WAF relê a
# cada 10 s; restart reinicia o relógio com a versão nova das regras; stay não muda nada. Nunca rebaixa: enforce só
# volta a monitor pelo demote ou por um humano trocando o arquivo (BK-WAF35), e isso segura a promoção por 7 dias.
# Cada passo vai para o histórico (/var/lib/possessio-waf-eval/history.log) e para a saída (journal da unidade);
# a troca guarda o arquivo anterior em possessio-waf.json.prev. Qualquer falha sai com 1 e não muda nada.
# POSSESSIO_HOST_ROOT=DIR lê e escreve sob DIR (só para os testes).
set -u
ROOT=${POSSESSIO_HOST_ROOT:-}
MODE_FILE="$ROOT/etc/possessio/possessio-waf.json"
DIR="$ROOT/var/lib/possessio-waf-eval"
STATE="$DIR/state.json"
HIST="$DIR/history.log"
HOST_ENV=${POSSESSIO_HOST_ENV:-$ROOT/etc/possessio/host.env}
RT=docker
grep -qx 'POSSESSIO_RUNTIME=podman' "$HOST_ENV" 2>/dev/null && RT=podman

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
in7d() { date -u -d '+7 days' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+7d +%Y-%m-%dT%H:%M:%SZ; }
record() { line="$(now) possessio-waf-promote: $*"; printf '%s\n' "$line" >>"$HIST"; printf '%s\n' "$line"; }
fail() { record "ALARM $*; nothing changed"; exit 1; }

read_mode() {
  case "$(tr -d ' \t\r\n' <"$MODE_FILE" 2>/dev/null)" in
    '{"mode":"monitor"}') echo monitor ;;
    '{"mode":"enforce"}') echo enforce ;;
    *) return 1 ;;
  esac
}

# O arquivo de modo é montado como arquivo no contêiner do WAF: troca por rename não chegaria lá (o contêiner fica com
# o inode antigo). Escreve no lugar, como o assistente; uma leitura no meio mantém o modo em vigor (BK-WAF30).
write_mode() { printf '{"mode":"%s"}\n' "$1" >"$MODE_FILE"; }

field() { sed -n "s/.*\"$1\":\"\\([^\"]*\\)\".*/\\1/p" "$STATE" | head -1; }

write_state() { # <modo> <monitor_since> <rule_set> <hold_until>
  printf '{"mode":"%s","monitor_since":"%s","rule_set":"%s","hold_until":"%s"}\n' "$1" "$2" "$3" "$4" >"$STATE.tmp" \
    && chmod 0600 "$STATE.tmp" && mv -f "$STATE.tmp" "$STATE"
}

ts_ok() { printf '%s\n' "$1" | grep -Eqx '[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z'; }

load_state() {
  { mkdir -p "$DIR" && chmod 0700 "$DIR"; } || fail "cannot create $DIR"
  if [ ! -f "$STATE" ]; then
    write_state "$mode" "$(now)" "" "" || fail "cannot write $STATE"
    record "state created mode=$mode monitor_since=$(now)"
  fi
  s_mode=$(field mode) since=$(field monitor_since) rules=$(field rule_set) hold=$(field hold_until)
  case "$s_mode" in monitor|enforce) ;; *) fail "state $STATE unreadable" ;; esac
  ts_ok "$since" || fail "state $STATE without monitor_since"
  [ -z "$hold" ] || ts_ok "$hold" || fail "state $STATE with invalid hold_until"
  printf '%s\n' "$rules" | grep -Eqx '[A-Za-z0-9.+_-]{0,128}' || fail "state $STATE with invalid rule_set"
}

cmd=${1:-}
case "$cmd" in run|demote) ;; *) echo "waf-promote: use run ou demote" >&2; exit 2 ;; esac
mode=$(read_mode) || fail "mode file $MODE_FILE unreadable or not exactly {\"mode\":\"monitor\"|\"enforce\"}"
load_state

if [ "$cmd" = demote ]; then
  hold=$(in7d)
  [ "$mode" = enforce ] && cp -p "$MODE_FILE" "$MODE_FILE.prev"
  write_mode monitor || fail "cannot write $MODE_FILE"
  write_state monitor "$(now)" "$rules" "$hold" || fail "cannot write $STATE"
  record "DEMOTED $mode -> monitor by hand; automatic promotion held until $hold"
  exit 0
fi

# Arquivo trocado à mão desde a última rodada: monitor é rebaixamento humano (segura 7 dias); enforce é promoção.
if [ "$s_mode" != "$mode" ]; then
  if [ "$mode" = monitor ]; then
    since=$(now) hold=$(in7d)
    record "demotion by hand seen in the mode file; automatic promotion held until $hold"
  else
    record "promotion by hand seen in the mode file"
  fi
  write_state "$mode" "$since" "$rules" "$hold" || fail "cannot write $STATE"
fi

id=$("$RT" ps -q --filter label=possessio.component=waf 2>/dev/null | head -1)
[ -n "$id" ] || fail "possessio-waf container not running"
img=$("$RT" inspect --format '{{.Image}}' "$id" 2>/dev/null)
printf '%s\n' "$img" | grep -Eqx 'sha256:[0-9a-f]{8,64}' || fail "image of the possessio-waf container unknown"

# Temporário no próprio diretório de estado: o daemon do contêiner monta caminhos do host, e o /tmp da unidade é privado.
tmp=$(mktemp -d "$DIR/run.XXXXXX") || fail "cannot create a temporary directory"
trap 'rm -rf "$tmp"' EXIT
jsince=$(printf '%s\n' "$since" | sed 's/T/ /; s/Z$/ UTC/')
journalctl --no-pager -o cat --since "$jsince" CONTAINER_TAG=possessio-waf _UID=0 >"$tmp/waf.log" || fail "cannot read the WAF journal"
cp "$STATE" "$tmp/state.json" || fail "cannot copy the state"
if [ "$(id -u)" = 0 ]; then chown -R 65532:65532 "$tmp"; fi
chmod 0700 "$tmp"
# Linhas da borda em fluxo (até 30 dias): o evaluate lê o log do WAF primeiro e conta o access log sem guardá-lo.
dec=$(journalctl --no-pager -o cat --since "$jsince" CONTAINER_TAG=possessio-edge _UID=0 PRIORITY=6 \
  | "$RT" run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true --user 65532:65532 \
      --memory 1g --pids-limit 64 -v "$tmp:/eval:ro" --entrypoint /possessio-waf "$img" \
      evaluate -state /eval/state.json -waf-log /eval/waf.log -access-log /dev/stdin)
rc=$?
dec=$(printf '%s\n' "$dec" | tail -1)
printf '%s\n' "$dec" | grep -Eq '^\{"Action":"(stay|promote|restart)"' || fail "evaluate failed (exit $rc)"
alarm=""; printf '%s\n' "$dec" | grep -q '"Alarm":true' && alarm="ALARM "

case "$rc:$dec" in
  '0:{"Action":"stay"'*)
    record "${alarm}stay mode=$mode $dec" ;;
  '10:{"Action":"promote"'*)
    [ "$mode" = monitor ] || fail "promote decision while the mode file says $mode"
    cp -p "$MODE_FILE" "$MODE_FILE.prev" || fail "cannot keep a copy of $MODE_FILE"
    write_mode enforce || { cp -p "$MODE_FILE.prev" "$MODE_FILE"; fail "cannot write $MODE_FILE"; }
    write_state enforce "$since" "$rules" "$hold" || record "ALARM promoted but cannot write $STATE"
    record "${alarm}PROMOTED monitor -> enforce $dec; undo: waf-promote.sh demote (or $MODE_FILE.prev)" ;;
  '11:{"Action":"restart"'*)
    new=$(printf '%s\n' "$dec" | sed -n 's/.*"RuleSet":"\([A-Za-z0-9.+_-]\{1,128\}\)".*/\1/p')
    [ -n "$new" ] || fail "restart decision without the rule set"
    write_state "$mode" "$(now)" "$new" "$hold" || fail "cannot write $STATE"
    record "${alarm}clock restarted rule_set=$new $dec" ;;
  *) fail "evaluate exit $rc does not match the decision $dec" ;;
esac
exit 0
