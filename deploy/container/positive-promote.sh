#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Aprendizado e promoção do modelo positivo do possessio-waf (spec/suite/positive-model.md BK-PM29..PM33), no molde do
# waf-promote.sh.
#
#   positive-promote.sh run                        # o timer possessio-positive-promote roda de hora em hora
#   positive-promote.sh now --reason "texto"       # promoção humana observe -> enforce, sem esperar a próxima rodada:
#                                                  # mede, mostra e pergunta; --yes não pergunta; --force promove também
#                                                  # acima do teto de recusas indevidas ou durante a trava do demote
#   positive-promote.sh demote --reason "texto"    # volta a observe, reinicia o relógio e segura a promoção por 7 dias
#   positive-promote.sh undo                       # desfaz o último now ou demote: o estado de antes, byte a byte, se
#                                                  # ninguém o mudou depois
#
# POSSESSIO_POSITIVE no host.env diz o que o run faz: off (padrão) não faz nada; learn aprende de novo a cada rodada
# (possessio-waf positive-learn, -item-sources 3) e troca o modelo quando ele muda, e nunca promove (o WAF só segue
# registrando formas com modelo em vigor porque o start.sh lhe passa -positive-shapes=true em learn, BK-PM34; sem isso
# toda rodada depois do primeiro modelo daria "learned the same model"); observe não aprende
# e promove quando o possessio-waf positive-evaluate diz promote. Os dois avaliam o modelo em vigor e aplicam restart
# (modelo novo: observe com o relógio reiniciado). Nada aqui baixa um piso: o evaluate decide com a política padrão
# (72 h do mesmo modelo, 10 000 pedidos de 50 origens, 0,1 % de recusas indevidas), o now recusa abaixo dela, e o WAF
# só recusa com 72 h de observação do mesmo modelo, diga o estado o que disser (BK-PM8). Nunca rebaixa sozinho (BK-PM9).
#
# O journal desde o início da janela (WAF: etiqueta possessio-waf; borda: possessio-edge) vai para o possessio-waf da
# mesma imagem do WAF em execução, num contêiner sem rede, sem privilégio, raiz só leitura, que lê a chave só leitura.
# Modelo e estado ficam em $DATA/positive (o WAF os lê só leitura e relê a cada 10 s); histórico e a volta do now e do
# demote em /var/lib/possessio-positive-eval. A promoção à mão registra quem (SUDO_USER) e o motivo. Qualquer falha sai
# com 1 e não muda nada. POSSESSIO_HOST_ROOT=DIR lê e escreve sob DIR (só para os testes).
set -u
ROOT=${POSSESSIO_HOST_ROOT:-}
HOST_ENV=${POSSESSIO_HOST_ENV:-$ROOT/etc/possessio/host.env}
HERE=$(cd "$(dirname "$0")" && pwd)
hv() { [ -f "$HOST_ENV" ] && sed -n "s/^$1=//p" "$HOST_ENV" | tail -1; }
DATA=${POSSESSIO_DATA_DIR:-$(hv POSSESSIO_DATA_DIR)}; DATA=${DATA:-/srv/possessio}
P="$ROOT$DATA/positive"
MODEL="$P/model.json"
STATE="$P/state.json"
DIR="$ROOT/var/lib/possessio-positive-eval"
HIST="$DIR/history.log"
SWITCH=${POSSESSIO_POSITIVE:-$(hv POSSESSIO_POSITIVE)}; SWITCH=${SWITCH:-off}
GROUP=65532
RT=docker
[ "$(hv POSSESSIO_RUNTIME)" = podman ] && RT=podman

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
in7d() { date -u -d '+7 days' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+7d +%Y-%m-%dT%H:%M:%SZ; }
record() { line="$(now) possessio-positive-promote: $*"; printf '%s\n' "$line" >>"$HIST"; printf '%s\n' "$line"; }
fail() { record "ALARM $*; nothing changed"; exit 1; }
ts_ok() { printf '%s\n' "$1" | grep -Eqx '[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z'; }
fp() { openssl dgst -sha256 -r "$1" | cut -c1-16; } # impressão digital do modelo: 64 bits do SHA-256 (BK-PM12)

# Argumentos: comando, depois --reason TEXTO, --yes, --force, conforme o comando.
cmd=${1:-}; [ $# -gt 0 ] && shift
reason="" opt="" bad=""
while [ $# -gt 0 ]; do
  case "$1" in
    --reason) [ $# -ge 2 ] || bad=1; reason=${2:-}; shift ;;
    --yes|--force) [ -z "$opt" ] || bad=1; opt=$1 ;;
    *) bad=1 ;;
  esac
  shift
done
case "$cmd" in
  run|undo) [ -z "$reason$opt" ] || bad=1 ;;
  demote) [ -z "$opt" ] || bad=1; [ -n "$reason" ] || bad=1 ;;
  now) [ -n "$reason" ] || bad=1 ;;
  *) bad=1 ;;
esac
if [ -n "$bad" ]; then
  echo "positive-promote: use run, now --reason \"motivo\" [--yes|--force], demote --reason \"motivo\" ou undo" >&2; exit 2
fi
# Quem e por quê vão para o histórico numa linha só: sem controle, sem aspas duplas, até 200 caracteres.
reason=$(printf '%s' "$reason" | tr -d '\000-\037\177' | tr '"' "'" | cut -c1-200)
who=$(printf '%s' "${SUDO_USER:-${USER:-$(id -un 2>/dev/null)}}" | tr -cd 'A-Za-z0-9._-' | cut -c1-64); who=${who:-unknown}
if [ "$cmd" != run ] && [ "$cmd" != undo ] && [ -z "$(printf '%s' "$reason" | tr -d ' ')" ]; then
  echo "positive-promote: --reason vazio; diga por que, fica no histórico" >&2; exit 2
fi

if [ "$cmd" = run ] && [ "$SWITCH" = off ]; then echo "positive-promote: desligado (POSSESSIO_POSITIVE=off); nada a fazer"; exit 0; fi
{ mkdir -p "$DIR" && chmod 0700 "$DIR"; } || { echo "positive-promote: não consegui criar $DIR" >&2; exit 1; }

# ------------------------------------------------------------------------------------------------ estado
field() { sed -n "s/.*\"$1\":\"\\([^\"]*\\)\".*/\\1/p" "$STATE" | head -1; }

write_state() { # <modo> <modelo> <observe_since> <hold_until>; o WAF (grupo 65532) lê, só o root escreve
  printf '{"mode":"%s","model":"%s","observe_since":"%s","hold_until":"%s"}\n' "$1" "$2" "$3" "$4" >"$STATE.tmp" \
    && chmod 0640 "$STATE.tmp" && { [ "$(id -u)" != 0 ] || chgrp "$GROUP" "$STATE.tmp"; } && mv -f "$STATE.tmp" "$STATE"
}

load_state() {
  [ -d "$P" ] || fail "no $P: the positive model was never turned on (POSSESSIO_POSITIVE and start.sh)"
  if [ ! -f "$STATE" ]; then
    write_state observe "" "" "" || fail "cannot write $STATE"
    record "state created mode=observe (no model observed yet)"
  fi
  s_mode=$(field mode) s_model=$(field model) since=$(field observe_since) hold=$(field hold_until)
  case "$s_mode" in observe|enforce) ;; *) fail "state $STATE unreadable" ;; esac
  printf '%s\n' "$s_model" | grep -Eqx '[0-9a-f]{0,16}' || fail "state $STATE with invalid model"
  [ -z "$since" ] || ts_ok "$since" || fail "state $STATE with invalid observe_since"
  [ -z "$hold" ] || ts_ok "$hold" || fail "state $STATE with invalid hold_until"
}

# ------------------------------------------------------------------------------------------------ a volta
UNDO="$DIR/undo"
keep_undo() { cp -p "$STATE" "$UNDO.state"; }
after_undo() { cp -p "$STATE" "$UNDO.after" || { rm -f "$UNDO.state" "$UNDO.after"; record "ALARM cannot keep the way back"; }; }

if [ "$cmd" = undo ]; then
  if [ ! -f "$UNDO.state" ] || [ ! -f "$UNDO.after" ]; then echo "positive-promote: nada a desfazer"; exit 0; fi
  if cmp -s "$STATE" "$UNDO.state"; then rm -f "$UNDO.state" "$UNDO.after"; echo "positive-promote: nada a desfazer (o estado já é o de antes)"; exit 0; fi
  cmp -s "$STATE" "$UNDO.after" || { echo "positive-promote: o estado mudou depois do último now ou demote (à mão ou pelo timer); nada mudou" >&2; exit 1; }
  m_before=$(field mode)
  { cp -p "$UNDO.state" "$STATE.tmp" && mv -f "$STATE.tmp" "$STATE"; } || fail "cannot restore $STATE"
  rm -f "$UNDO.state" "$UNDO.after"
  record "UNDO $m_before -> $(field mode) by hand by=$who: state as before, byte for byte"
  exit 0
fi

load_state

if [ "$cmd" = demote ]; then
  h=$(in7d)
  keep_undo || fail "cannot keep the way back in $DIR"
  write_state observe "$s_model" "$(now)" "$h" || fail "cannot write $STATE"
  after_undo
  record "DEMOTED $s_mode -> observe: demotion by hand by=$who reason=\"$reason\"; automatic promotion held until $h; undo: positive-promote.sh undo"
  exit 0
fi

# ------------------------------------------------------------------------------------------------ possessio-waf
# KEY: a chave em uso, pelo mesmo caminho que o start.sh montou no WAF.
KEY=$(POSSESSIO_HOST_ENV=$HOST_ENV sh "$HERE/service-setup.sh" key positive 2>/dev/null) && KEY="$ROOT$KEY"
waf_image() {
  id=$("$RT" ps -q --filter label=possessio.component=waf 2>/dev/null | head -1)
  [ -n "$id" ] || { why="possessio-waf container not running"; return 1; }
  img=$("$RT" inspect --format '{{.Image}}' "$id" 2>/dev/null)
  printf '%s\n' "$img" | grep -Eqx 'sha256:[0-9a-f]{8,64}' || { why="image of the possessio-waf container unknown"; return 1; }
  [ -s "$KEY" ] || { why="no positive key ($KEY)"; return 1; }
}

# window <since>: temporário no diretório de estado (o daemon monta caminhos do host; o /tmp da unidade é privado) com o
# log do WAF desde <since>; o da borda vai em fluxo pela entrada padrão do contêiner.
window() {
  tmp=$(mktemp -d "$DIR/run.XXXXXX") || { why="cannot create a temporary directory"; return 1; }
  trap 'rm -rf "$tmp"' EXIT
  jsince=$(printf '%s\n' "$1" | sed 's/T/ /; s/Z$/ UTC/')
  journalctl --no-pager -o cat --since "$jsince" CONTAINER_TAG=possessio-waf _UID=0 >"$tmp/waf.log" || { why="cannot read the WAF journal"; return 1; }
  mkdir "$tmp/out" || { why="cannot create $tmp/out"; return 1; }
  if [ "$(id -u)" = 0 ]; then chown -R 65532:65532 "$tmp"; fi
  chmod 0700 "$tmp"
}

# waf <rw|ro> <subcomando> [args]: possessio-waf da imagem do WAF, sem rede, sem privilégio, com o journal da borda.
waf() {
  m=$1; shift
  journalctl --no-pager -o cat --since "$jsince" CONTAINER_TAG=possessio-edge _UID=0 PRIORITY=6 \
    | "$RT" run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true --user 65532:65532 \
        --memory 1g --pids-limit 64 -v "$tmp:/eval:ro" -v "$tmp/out:/out:$m" -v "$KEY:/key:ro" --entrypoint /possessio-waf "$img" "$@"
}

# learn: modelo novo do journal desde learn_since (o começo do aprendizado), trocado só quando muda.
learn() {
  ls="$DIR/learn_since"
  [ -f "$ls" ] || now >"$ls" || { why="cannot write $ls"; return 1; }
  lsince=$(cat "$ls"); ts_ok "$lsince" || { why="$ls unreadable"; return 1; }
  window "$lsince" || return 1
  out=$(waf rw positive-learn -waf-log /eval/waf.log -access-log /dev/stdin -model /out/model.json -positive-key /key -item-sources 3 2>&1)
  lrc=$?
  if [ "$lrc" != 0 ] || [ ! -s "$tmp/out/model.json" ]; then
    # Poucos pedidos ou origens (BK-PM5): ainda não há modelo, e o que houver continua.
    record "learning since $lsince, no model yet: $(printf '%s\n' "$out" | tail -1 | tr -d '\000-\037' | cut -c1-300)"
    rm -rf "$tmp"; trap - EXIT; return 0
  fi
  new=$(fp "$tmp/out/model.json")
  if [ -f "$MODEL" ] && [ "$(fp "$MODEL")" = "$new" ]; then record "learned the same model $new"; rm -rf "$tmp"; trap - EXIT; return 0; fi
  [ ! -f "$MODEL" ] || cp -p "$MODEL" "$MODEL.prev" || { why="cannot keep $MODEL.prev"; return 1; }
  t=$(mktemp "$P/.model.XXXXXX") || { why="cannot write in $P"; return 1; }
  if cat "$tmp/out/model.json" >"$t" && chmod 0640 "$t" && { [ "$(id -u)" != 0 ] || chgrp "$GROUP" "$t"; } && mv -f "$t" "$MODEL"; then
    record "model learned $new $(printf '%s\n' "$out" | grep '^{"model"' | tail -1)"
  else rm -f "$t"; why="cannot install $MODEL"; return 1; fi
  rm -rf "$tmp"; trap - EXIT
}

# evaluate: decisão do positive-evaluate sobre o modelo em vigor em $dec, código em $rc; falha: motivo em $why.
evaluate() {
  waf_image || return 1
  window "${since:-$(now)}" || return 1
  { cp "$STATE" "$tmp/state.json" && cp "$MODEL" "$tmp/model.json"; } || { why="cannot copy state and model"; return 1; }
  m_fp=$(fp "$tmp/model.json")
  if [ "$(id -u)" = 0 ]; then chown 65532:65532 "$tmp/state.json" "$tmp/model.json"; fi
  dec=$(waf ro positive-evaluate -state /eval/state.json -model /eval/model.json -waf-log /eval/waf.log -access-log /dev/stdin -positive-key /key)
  rc=$?
  dec=$(printf '%s\n' "$dec" | tail -1)
  printf '%s\n' "$dec" | grep -Eq '^\{"action":"(stay|promote|restart)","reason":"[a-z_]+"' || { why="positive-evaluate failed (exit $rc)"; return 1; }
  d_reason=$(printf '%s\n' "$dec" | sed -n 's/.*"reason":"\([a-z_]*\)".*/\1/p')
}

if [ "$cmd" = now ]; then
  [ "$SWITCH" = observe ] || { echo "positive-promote: POSSESSIO_POSITIVE=$SWITCH; a promoção só parte de observe (o modelo de learn muda a cada rodada)" >&2; exit 1; }
  [ "$s_mode" != enforce ] || { echo "positive-promote: o modelo positivo já está em enforce; nada mudou"; exit 0; }
  [ -s "$MODEL" ] || { echo "positive-promote: ainda não há modelo em $MODEL; nada mudou" >&2; exit 1; }
  evaluate || { echo "positive-promote: não consegui medir a observação ($why); nada mudou" >&2; exit 1; }
  dn() { printf '%s\n' "$dec" | sed -n "s/.*\"$1\":\([0-9.e+-]*\).*/\1/p"; }
  echo "positive-promote: modelo $m_fp em observação desde ${since:-nunca}: $(dn allowed) pedidos aceitos pelo gate, de $(dn sources) origens; $(dn false_refusals) seriam recusados pelo modelo (o teto é $(dn ceiling)); decisão: $d_reason"
  # Os pisos não se pulam à mão: observação, pedidos, origens, chave e o mesmo modelo. --force só passa por cima do teto
  # de recusas indevidas e da trava de um demote, que são decisões humanas.
  case "$d_reason:$opt" in
    ready:*) ;;
    false_refusals:--force|held_after_demotion:--force) ;;
    false_refusals:*|held_after_demotion:*) echo "positive-promote: $d_reason; nada mudou. Veja os números e use --force para promover assim mesmo" >&2; exit 1 ;;
    *) echo "positive-promote: recusado, $d_reason: o modelo não cumpre a política de promoção (72 h do mesmo modelo, 10 000 pedidos de 50 origens, a mesma chave); nada mudou" >&2; exit 1 ;;
  esac
  if [ -z "$opt" ]; then
    printf 'pôr o modelo positivo em enforce agora (passa a recusar)? [s/N] ' >&2; { read -r a </dev/tty; } 2>/dev/null || a=n
    case "$a" in s|S|y|Y) ;; *) echo "positive-promote: nada mudou" >&2; exit 1 ;; esac
  fi
  keep_undo || fail "cannot keep the way back in $DIR"
  write_state enforce "$s_model" "$since" "" || fail "cannot write $STATE"
  after_undo
  record "PROMOTED observe -> enforce: promotion by hand by=$who reason=\"$reason\" ${opt:-asked} model=$m_fp $dec; undo: positive-promote.sh undo"
  echo "positive-promote: o WAF relê o estado em até 10 s; para voltar exatamente ao que era: sudo $0 undo"
  exit 0
fi

# ------------------------------------------------------------------------------------------------ run
case "$SWITCH" in
  learn|observe) ;;
  *) fail "POSSESSIO_POSITIVE=$SWITCH unknown (off, learn or observe)" ;;
esac
if [ "$SWITCH" = learn ]; then
  waf_image || fail "$why"
  learn || fail "$why"
fi
[ -s "$MODEL" ] || { record "stay mode=$s_mode: no model yet (POSSESSIO_POSITIVE=$SWITCH)"; exit 0; }
evaluate || fail "$why"
alarm=""; printf '%s\n' "$dec" | grep -q '"alarm":true' && alarm="ALARM "

case "$rc:$dec" in
  '0:{"action":"stay"'*)
    record "${alarm}stay mode=$s_mode model=$m_fp $dec" ;;
  '10:{"action":"promote"'*)
    [ "$s_mode" = observe ] || fail "promote decision while the state says $s_mode"
    if [ "$SWITCH" != observe ]; then record "ready but POSSESSIO_POSITIVE=$SWITCH: promotion only from observe model=$m_fp $dec"; exit 0; fi
    write_state enforce "$s_model" "$since" "$hold" || fail "cannot write $STATE"
    record "${alarm}PROMOTED observe -> enforce model=$m_fp $dec; undo: positive-promote.sh demote --reason ..." ;;
  '11:{"action":"restart"'*)
    write_state observe "$m_fp" "$(now)" "$hold" || fail "cannot write $STATE"
    record "${alarm}clock restarted model=$m_fp (was ${s_model:-none} $s_mode) $dec" ;;
  *) fail "positive-evaluate exit $rc does not match the decision $dec" ;;
esac
exit 0
