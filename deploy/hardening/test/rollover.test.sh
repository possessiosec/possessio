#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-OP61..BK-OP68, ST-1224, ST-1225: o roteiro da troca, sem Docker. A troca de verdade, com tráfego, é medida por rollover.real.sh.
# shellcheck disable=SC2015,SC2034  # cond && h_pass || h_failed: h_pass só imprime; variáveis lidas pelo rollover.sh
. "$(dirname "$0")/lib.sh"
h_sandbox
export POSSESSIO_DATA_DIR="$H_TMP/data" POSSESSIO_CONFIG_DIR="$H_TMP/conf" POSSESSIO_ENVOY_CONFIG="$H_TMP/conf/envoy.yaml"
R="$H_TMP/data/envoy-runtime"; mkdir -p "$R" "$H_TMP/conf"
dc=(docker compose) files=(-f x) edge_pending="$H_TMP/conf/pending"
# shellcheck source=deploy/hardening/compose/rollover.sh
. "$H_DIR/compose/rollover.sh"

# A página troca o link com mv -T (GNU). Fora do Linux, o mv do coreutils (gmv) faz o mesmo papel no teste.
# date -d e stat -c (a data de partida do gate contra a do gate.json) também: gdate e gstat.
if [ "$(uname -s)" != Linux ] && command -v gmv >/dev/null; then
  mkdir -p "$H_TMP/gnu" && ln -s "$(command -v gmv)" "$H_TMP/gnu/mv" && PATH="$H_TMP/gnu:$PATH"
  for g in date stat; do command -v "g$g" >/dev/null && ln -s "$(command -v "g$g")" "$H_TMP/gnu/$g"; done
fi
if [ "$(uname -s)" = Linux ] || [ -x "$H_TMP/gnu/mv" ]; then
  page_on 2>/dev/null
  [ "$(cat "$R/maintenance/envoy/possessio/maintenance/percent")" = 100 ] && h_pass "página ligada: a chave vale 100" || h_failed "página ligada"
  w=$zd_watch; page_off 2>/dev/null
  [ "$(readlink "$R/maintenance")" = maintenance-off ] && [ ! -e "$R/maintenance/envoy/possessio" ] && ! ls -d "$R"/maintenance-on-* >/dev/null 2>&1 \
    && h_pass "página desligada por troca de link, sem sobra" || h_failed "página desligada" "$(ls -la "$R")"
  sleep 0.1; kill -0 "$w" 2>/dev/null && h_failed "vigia da página continua rodando" || h_pass "vigia da página encerrado"
  h_env POSSESSIO_MAINTENANCE_MAX=1 page_on 2>/dev/null; sleep 5
  [ "$(readlink "$R/maintenance")" = maintenance-off ] && h_pass "script morto no meio: a página sai sozinha no teto" || h_failed "teto da página"
fi

# zd_ready (BK-OP61): pronto é no ar, sem reinício e, para o gate, saudável no Docker; WAF e CSP pelo /readyz.
zd_get() { case "$2" in *Running*RestartCount*) echo "${RUN:-true 0}" ;; *Health*) echo "${HEALTH:-healthy}" ;; *IPAddress*) echo 172.18.0.5 ;; esac; }
curl() { [ "${*: -1}" = "http://172.18.0.5:${RPORT:-9004}/readyz" ] && return "${READYZ:-0}"; return 7; }
zd_ready gate id && h_pass "gate saudável: pronto" || h_failed "gate saudável"
h_env HEALTH=starting zd_ready gate id && h_failed "gate ainda não saudável é pronto" || h_pass "gate ainda não saudável: não está pronto"
h_env RUN="true 1" zd_ready gate id && h_failed "gate que reiniciou é pronto" || h_pass "gate que reiniciou: não está pronto"
h_env RUN="false 0" zd_ready waf id && h_failed "waf parado é pronto" || h_pass "waf parado: não está pronto"
zd_ready waf id && READYZ=22 RPORT=9004 && ! zd_ready waf id && RPORT=9005 READYZ=0 zd_ready csp id && ! zd_ready envoy id \
  && h_pass "waf e csp pelo /readyz da porta de cada um; outro serviço nunca" || h_failed "zd_ready de waf e csp"
unset READYZ RPORT

# zd_edge_sees (BK-OP64): o antigo só sai quando o Envoy da porta já escolhe o novo.
zd_ids() { echo id-envoy; }
zd_admin() { case "$2" in /ready) [ -z "${NOADMIN:-}" ] && echo LIVE ;; /clusters) printf '%s\n' "${CLUSTERS:-}" ;; esac; }
CLUSTERS="possessio_gate::172.18.0.5:9191::health_flags::healthy" zd_edge_sees gate id && h_pass "Envoy escolhe o novo: visto" || h_failed "zd_edge_sees saudável"
CLUSTERS="possessio_gate::172.18.0.5:9191::health_flags::/failed_active_hc/pending_active_hc" zd_edge_sees gate id \
  && h_failed "novo ainda não escolhido pelo Envoy é visto" || h_pass "novo ainda pendente no Envoy: não visto"
CLUSTERS="possessio_gate::172.18.0.6:9191::health_flags::healthy
possessio_waf::172.18.0.5:9192::health_flags::healthy
possessio_gate::172.18.005:9191::health_flags::healthy" zd_edge_sees gate id && h_failed "outro host ou outro cluster conta" || h_pass "só o IP do novo, no cluster dele"
h_env NOADMIN=1 zd_edge_sees gate id && h_pass "sem administração do Envoy: fica o que o Docker diz" || h_failed "zd_edge_sees sem admin"
unset -f curl zd_admin

# zd_loaded (BK-OP67): a borda que o Envoy no ar leu, também logo depois de o apps.sh apply a trocar.
E="$H_TMP/conf/envoy.yaml"; P='abort_percent_runtime: possessio.maintenance.percent'
echo "$P" >"$E.prev"; echo "$P" >"$E"
touch -d '2026-01-01T00:00:00Z' "$E.prev"; touch -d '2026-01-01T02:00:00Z' "$E"
zd_get() { echo "$STARTED"; }
STARTED=2026-01-01T03:00:00Z; [ "$(zd_loaded)" = "$E" ] && zd_knows_page && h_pass "Envoy depois da borda: conhece a página" || h_failed "zd_loaded, borda em uso"
STARTED=2026-01-01T01:00:00Z; ! zd_knows_page && h_pass "borda trocada sem marca de pendência: não se sabe o que o Envoy leu" || h_failed "zd_loaded sem pendência"
: >"$edge_pending"; [ "$(zd_loaded)" = "$E.prev" ] && zd_knows_page && h_pass "borda recém-trocada: vale a anterior, que tem a página" || h_failed "zd_loaded com pendência"
echo sem >"$E.prev"; touch -d '2026-01-01T00:00:00Z' "$E.prev"; ! zd_knows_page && h_pass "e a anterior sem a página não a conhece" || h_failed "página da borda errada"
STARTED=2025-12-31T00:00:00Z; ! zd_knows_page && h_pass "Envoy mais velho que as duas: não conhece" || h_failed "zd_loaded velho"
echo "$P" >"$E.prev"; touch -d '2026-01-01T00:00:00Z' "$E.prev"; [ -z "$(zd_loaded)" ] && ! zd_knows_page && h_pass "anterior com a página, mas mais nova que o Envoy: não conhece" || h_failed "zd_loaded aceita .prev mais nova que o Envoy"
rm -f "$edge_pending" "$E" "$E.prev"; unset STARTED

# zd_redirect_off (ST-1225): só as regras marcadas saem, inteiras, de cada cadeia.
IPT="$H_TMP/ipt"
cat >"$H_TMP/ipt.sh" <<'IPT'
#!/usr/bin/env bash
# -w 5 -t <tabela> -S|-D <cadeia> [regra...], sobre o arquivo $IPT
shift 2; tb=$2 op=$3 ch=$4; shift 4
case "$op" in
  -S) grep -- "^$tb -A $ch " "$IPT" | cut -d' ' -f2- ;;
  -D) grep -qxF -- "$tb -A $ch $*" "$IPT" || exit 1; grep -vxF -- "$tb -A $ch $*" "$IPT" >"$IPT.n"; mv "$IPT.n" "$IPT" ;;
esac
IPT
chmod +x "$H_TMP/ipt.sh"; export IPT
printf '%s\n' "nat -A PREROUTING -p tcp -m tcp --dport 8443 -m addrtype --dst-type LOCAL -m comment --comment $zd_mark -j DNAT --to-destination 10.0.0.9:8443" \
  "nat -A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER" "nat -A OUTPUT -d 10.0.0.8/32 -p tcp -m comment --comment $zd_mark -j DNAT --to-destination 10.0.0.9:8443" \
  "filter -A FORWARD -j DOCKER-USER" "filter -A FORWARD -d 10.0.0.9/32 -p tcp -m comment --comment $zd_mark -j ACCEPT" >"$IPT"
h_env POSSESSIO_IPTABLES="$H_TMP/ipt.sh" zd_redirect_off && [ "$(tr '\n' ';' <"$IPT")" = "nat -A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER;filter -A FORWARD -j DOCKER-USER;" ] \
  && h_pass "desvio desfeito: só as regras marcadas saem" || h_failed "zd_redirect_off" "$(cat "$IPT")"

# zd_edge_settle (BK-OP66, ST-1225): desvio e segundo Envoy saem juntos, menos quando o da porta não está pronto.
zd_edge_able() { return 0; }
zd_ids() { case "$1" in gate) cat "$H_TMP/ids" ;; envoy) [ -n "${GONE:-}" ] || echo id-envoy ;; esac; }
zd_get() { case "$1:$2" in "$zd_next":*) echo "${S_NEXT:-true}" ;; *RestartCount*) echo 0 ;; *) echo true ;; esac; }
zd_edge_ready() { if [ "$1" = "$zd_next" ]; then return "${NEXT_RC:-0}"; fi; return "${PORT_RC:-1}"; }
zd_edge_cleanup() { echo limpou; }
settle() { h_env S_NEXT=$1 PORT_RC=$2 zd_edge_settle 1 2>/dev/null; echo "rc=$?"; }
[ "$(settle true 0 | tr '\n' ';')" = "limpou;rc=0;" ] && h_pass "porta pronta: desvio e segundo saem" || h_failed "settle porta pronta"
[ "$(settle false 1 | tr '\n' ';')" = "limpou;rc=0;" ] && h_pass "segundo fora do ar: o desvio sai" || h_failed "settle sem segundo"
[ "$(settle true 1 | tr '\n' ';')" = "rc=1;" ] && h_pass "porta fora e segundo no ar: o desvio fica, com alarme" || h_failed "settle porta fora"

# O contêiner da porta não volta ou não fica pronto: o desvio para o segundo, que passou no teste, fica.
zd_public_ip() { echo 10.0.0.9; }
zd_redirect_on() { echo desvio; }
zd_drain() { :; }
zd_up() { return "${UPRC:-0}"; }
zd_redirect_off() { echo tirou; }
docker() { :; }
zd_edge_settle() { [ "$1" = 1 ] && { echo manteve; return 1; }; return 0; }
edge() { edge_swap 2>/dev/null; echo "rc=$?"; }
[ "$(UPRC=1 edge | tr '\n' ';')" = "desvio;manteve;rc=1;" ] && h_pass "o up do Envoy falha: as conexões seguem no segundo" || h_failed "Envoy da porta não volta" "$(UPRC=1 edge | tr '\n' ';')"
[ "$(edge | tr '\n' ';')" = "desvio;manteve;rc=1;" ] && h_pass "o Envoy da porta não fica pronto: idem" || h_failed "Envoy da porta sem pronto" "$(edge | tr '\n' ';')"
[ "$(PORT_RC=0 edge | tr '\n' ';')" = "desvio;tirou;rc=0;" ] && h_pass "o da porta volta pronto: só então o desvio sai" || h_failed "troca do Envoy" "$(PORT_RC=0 edge | tr '\n' ';')"
[ "$(NEXT_RC=1 edge | tr '\n' ';')" = "limpou;rc=1;" ] && h_pass "o segundo não fica pronto: nenhum desvio, o antigo segue" || h_failed "segundo sem pronto" "$(NEXT_RC=1 edge | tr '\n' ';')"
[ "$(GONE=1 UPRC=0 edge | tr '\n' ';')" = "rc=2;" ] && h_pass "sem Envoy no ar: troca no lugar" || h_failed "Envoy parado"

# rollover de verdade, com o Docker falso (ST-1222, BK-OP66): o que estava no ar só sai quando o novo está pronto para o
# Docker e para o Envoy; em qualquer outra saída, inclusive a morte do start.sh no meio, quem sai é o novo.
RT="$H_TMP/roll"
zd_up() { [ -n "${NONEW:-}" ] || echo new >>"$H_TMP/ids"; echo "up $*" >>"$RT"; }
zd_ready() {
  [ "$2" = old ] && return 0
  local n; n=$(($(cat "$H_TMP/n") + 1)); echo "$n" >"$H_TMP/n"
  [ -n "${BLOCK:-}" ] && { command sleep 30 >/dev/null 2>&1 & wait $!; return 1; }
  [ "$n" = "${FLAP_AT:-}" ] && return 1
  [ "$n" -gt "${READY_AFTER:-1}" ] && { [ -z "${DROP_AT:-}" ] || [ "$n" -lt "$DROP_AT" ]; }
}
zd_edge_sees() { echo "envoy vê $2" >>"$RT"; return "${UNSEEN:-0}"; }
zd_edge_settle() { :; }
docker() { case "$1" in stop|rm) echo "$1 ${*: -1}" >>"$RT"; grep -vx -- "${*: -1}" "$H_TMP/ids" >"$H_TMP/ids.n"; mv "$H_TMP/ids.n" "$H_TMP/ids" ;; esac; }
sleep() { :; }
roll() ( # roll: rollover gate num subshell que sai como o start.sh, com o rastro em $RT
  : >"$RT"; printf 'old\n' >"$H_TMP/ids"; echo 0 >"$H_TMP/n"; echo "$BASHPID" >"$H_TMP/pid"
  trap 'zd_exit 2>/dev/null' EXIT
  h_env POSSESSIO_ROLLOVER_WATCH=3 rollover gate 2>/dev/null; echo "rc=$?" >>"$RT"
)
rwant() { local got; got=$(tr '\n' ';' <"$RT"); [ "$got" = "$2" ] && [ "$(tr '\n' ' ' <"$H_TMP/ids")" = "$3" ] && h_pass "$1" || h_failed "$1" "foi: $got | no ar: $(tr '\n' ' ' <"$H_TMP/ids")"; }
roll; rwant "pronto para o Docker e para o Envoy: o antigo sai" "up --no-recreate --scale gate=2 gate;envoy vê new;stop old;rm old;rc=0;" "new "
h_env READY_AFTER=999 roll; rwant "nunca fica pronto: o novo sai, o antigo fica" "up --no-recreate --scale gate=2 gate;stop new;rm new;rc=1;" "old "
h_env DROP_AT=3 roll; rwant "pronto e depois não: o novo sai antes do antigo" "up --no-recreate --scale gate=2 gate;stop new;rm new;rc=1;" "old "
h_env FLAP_AT=3 roll; rwant "oscila uma vez na observação: o novo sai" "up --no-recreate --scale gate=2 gate;stop new;rm new;rc=1;" "old "
h_env UNSEEN=1 roll; rwant "o Docker diz pronto e o Envoy não o escolhe: o novo sai" "up --no-recreate --scale gate=2 gate;envoy vê new;stop new;rm new;rc=1;" "old "
h_env NONEW=1 roll; rwant "o Compose não cria o segundo: nada muda" "up --no-recreate --scale gate=2 gate;rc=1;" "old "
{ : >"$RT"; BLOCK=1 roll & bp=$!
  for _ in $(seq 50); do grep -q '^up ' "$RT" 2>/dev/null && break; command sleep 0.1; done
  command sleep 0.3; kill -TERM "$(cat "$H_TMP/pid")"; wait "$bp"; } 2>/dev/null
grep -q '^rm new$' "$RT" && ! grep -q 'old$' "$RT" && [ "$(tr '\n' ' ' <"$H_TMP/ids")" = "old " ] \
  && h_pass "start.sh morto no meio da troca: o novo sai na saída, o antigo fica" || h_failed "morte no meio da troca" "$(tr '\n' ';' <"$RT")"
unset -f sleep

# Daqui em diante o que toca o Docker é falso: fica só a ordem das decisões.
T="$H_TMP/trace"
run() { # run <mudaram> <argumentos do up>
  CHANGED=" $1 "; shift; : >"$T"; edge_changed=${EDGE:-} acl_migrated=${ACL:-}
  zd_plan "$@" 2>/dev/null; RC=$?
  GOT=$(tr '\n' ';' <"$T")
}
want() { [ "$RC" = "$2" ] && [ "$GOT" = "$3" ] && h_pass "$1" || h_failed "$1" "rc=$RC, foi: $GOT"; }
zd_ids() { case " ${DOWN:-} " in *" $1 "*) ;; *) echo "id-$1" ;; esac; case " ${TWO:-} " in *" $1 "*) echo "id-$1-b" ;; esac; }
zd_changed() { case "$CHANGED" in *" $1 "*) return 0 ;; *) return 1 ;; esac; }
zd_ready() { return 0; }
zd_get() { case "$2" in *StartedAt*) echo "${STARTED:-2099-01-01T00:00:00Z}" ;; *) echo "${LABEL-1}" ;; esac; }
zd_knows_page() { return "${NOPAGE:-0}"; }
zd_edge_able() { return 1; }
page_on() { echo "página" >>"$T"; }
page_clear() { :; }
zd_up() { echo "no lugar: ${*: -${HELD:-1}}" >>"$T"; return "${UPFAIL:-0}"; }
rollover() { echo "lado a lado: $1" >>"$T"; return "${ROLLFAIL:-0}"; }
edge_swap() { echo "envoy" >>"$T"; return "${SWAP:-0}"; }
docker() { case "$*" in *"config --services"*) printf '%s\n' redis postgres waf gate console envoy ;; esac; }
echo '{}' >"$H_TMP/conf/possessio-gate.json"

run ""; want "nada mudou: nada é trocado" 0 ""
run "console"; want "console fora do caminho: fica para o up" 0 ""
run "waf gate"; want "gate e waf: lado a lado, sem página" 0 "lado a lado: waf;lado a lado: gate;"
run "gate envoy"; want "o Envoy é o último" 0 "lado a lado: gate;envoy;"
h_env HELD=2 run "redis gate"; want "banco mudou: página, e tudo de uma vez" 0 "página;no lugar: redis gate;"
h_env NOPAGE=1 run "redis"; want "Envoy sem a página: troca no lugar" 0 "no lugar: redis;"
h_env TWO=gate run "gate"; want "dois gates no ar: no lugar, com a página" 0 "página;no lugar: gate;"
h_env LABEL="" run "gate"; want "gate que não sabe sair: no lugar, com a página" 0 "página;no lugar: gate;"
h_env ACL=1 run ""; want "ACL migrada: o Redis é recriado sob a página" 0 "página;no lugar: redis;"
[ -z "$acl_migrated" ] && h_pass "e não de novo no fim" || h_failed "acl_migrated"
h_env ROLLFAIL=1 run "waf envoy"; want "o novo não sobe: para antes de mexer no resto" 1 "lado a lado: waf;"
h_env UPFAIL=1 run "postgres envoy"; want "o banco não volta: falha" 1 "página;no lugar: postgres;"
h_env SWAP=1 run "envoy"; want "Envoy novo não sobe: falha, com o antigo no ar" 1 "envoy;"
: >"$edge_pending"; h_env EDGE=1 run ""; want "borda nova sem imagem nova também troca o Envoy" 0 "envoy;"
[ -z "$edge_changed" ] && [ ! -e "$edge_pending" ] && h_pass "borda trocada: a marca de pendência sai" || h_failed "marca de pendência"
: >"$edge_pending"; h_env SWAP=2 EDGE=1 run ""; want "servidor sem troca lado a lado: o up recria" 0 "envoy;"
[ -n "$edge_changed" ] && [ -e "$edge_pending" ] && h_pass "e a pendência continua para o up" || h_failed "pendência"
run "" --force-recreate envoy gate console; want "apps.sh apply: gate e Envoy sem queda" 0 "lado a lado: gate;envoy;"
[ "${up_args[*]}" = "--force-recreate console" ] && [ -z "$up_skip" ] && h_pass "só a console fica para o up" || h_failed "sobra" "${up_args[*]}"
run "" --force-recreate enroll trap gate console; want "matrícula e jaula ficam para o fim, sem página" 0 "lado a lado: gate;"
[ "${up_args[*]}" = "--force-recreate enroll trap console" ] && h_pass "e vão para o up" || h_failed "sobra" "${up_args[*]}"
run "" --no-deps --force-recreate gate; [ "$up_skip" = 1 ] && h_pass "nada sobra: o up não troca outra vez" || h_failed "up_skip" "${up_args[*]}"
# BK-OP125: gate.json gravado depois da partida do gate no ar: ele ainda lê o antigo, então nunca ao lado de um novo.
DATES="$(date -d 2026-12-23T10:00:00Z +%s) 0"; stat() { echo "$DATES"; }
h_env HELD=2 STARTED=2026-12-23T09:59:59Z run "waf gate"; want "gate.json mais novo que o gate no ar: gate no lugar, com a página" 0 "página;no lugar: gate waf;"
h_env STARTED=2026-12-23T10:00:00Z run "gate"; want "gravado no mesmo segundo da partida: também no lugar" 0 "página;no lugar: gate;"
h_env STARTED=lixo run "gate"; want "partida ilegível: no lugar" 0 "página;no lugar: gate;"
h_env STARTED=2026-12-23T10:00:01Z run "gate"; want "gate subiu depois da última gravação: lado a lado" 0 "lado a lado: gate;"
DATES="0 $(date -d 2026-12-23T10:00:00Z +%s)"; h_env STARTED=2026-12-23T09:59:59Z run "gate"; want "arquivo devolvido com a data velha: no lugar" 0 "página;no lugar: gate;"
h_env DATES="" STARTED=2026-12-23T10:00:01Z run "gate"; want "gate.json sem data legível: no lugar" 0 "página;no lugar: gate;"; unset -f stat
h_env STARTED=2026-12-23T09:00:00Z run "waf"; want "o WAF não depende do gate.json" 0 "lado a lado: waf;"
echo '{"reonboard":{"store":{"file":"/x"}}}' >"$H_TMP/conf/possessio-gate.json"
run "gate"; want "cadastro de passkeys em arquivo: nunca dois gates" 0 "página;no lugar: gate;"
h_env DOWN="envoy" run "gate redis"; want "pilha parada: tudo com o up" 0 ""
POSSESSIO_ROLLOVER=off run "gate redis"; want "POSSESSIO_ROLLOVER=off: como antes" 0 ""

grep -qF "trap 'rm -f \"\$refs\"; zd_exit' EXIT" "$H_DIR/compose/start.sh" \
  && h_pass "start.sh desfaz a troca em curso em qualquer saída" || h_failed "trap do start.sh sem zd_exit"

h_cleanup
h_done
