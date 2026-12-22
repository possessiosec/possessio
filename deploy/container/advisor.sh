#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Conselheira de IA opcional (S-0067, spec/suite/llm-advisor.md §12-13). A console prepara o advisor.json; quem
# aplica é um admin, aqui. A chave da API é digitada aqui, sem eco, e nunca passa pela console, por argumento ou
# por log (BK-LLM41): fica em /etc/possessio/secrets/advisor-api-key, legível só pelo usuário do contêiner, e entra
# no contêiner só para leitura em /run/secrets. A conselheira roda de hora em hora num contêiner descartável, fora
# do caminho do pedido; falha dela não muda nada na proteção.
#
#   sudo advisor.sh key [--remove]        grava (ou apaga) a chave da API do provedor, lida sem eco
#                       [--optional]      vazio não é erro: sai com 3 sem gravar nada (o assistente usa)
#   sudo advisor.sh apply ARQ [--yes]     confere o advisor.json com a própria conselheira, mostra a diferença,
#                                         instala e liga a rodada de hora em hora
#   sudo advisor.sh run                   um lote agora (o que o timer roda): rotas caras e resumo pelos logs;
#                                         patch, revisões e vulnerabilidades quando há entrada em advisor/inputs
#   sudo advisor.sh status                chave (sim ou não), modelo, gasto e tetos, último lote
#   sudo advisor.sh off                   desliga a rodada de hora em hora (o advisor.json fica)
#   sudo advisor.sh eval                  conjunto de avaliação embutido; rode antes de trocar de modelo
#
# Saída: 0 ok; 1 falha; 2 uso ou arquivo inválido; 3 key --optional sem chave digitada.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
BUNDLE=$(cd "$HERE/../.." && pwd)
CONF=${POSSESSIO_CONFIG_DIR:-/etc/possessio}
ADIR=$CONF/advisor
SEC=$CONF/secrets
DATA=${POSSESSIO_DATA_DIR:-/srv/possessio}
STATE=$DATA/advisor
SYSTEMD=${POSSESSIO_SYSTEMD_DIR:-/etc/systemd/system}
KEY=$SEC/advisor-api-key
PSEUDO=$SEC/advisor-pseudonym
STATUS=$ADIR/advisor.status
UIDC=65532

die() { echo "advisor: $1" >&2; exit "${2:-1}"; }
usage() { sed -n '11,19p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
need_root() { [ "$(id -u)" = 0 ] || die "rode como root (sudo)"; }

# A imagem da telemetria (plano de controle) leva o binário possessio-advisor; fixada por digest no release.env.
image() {
  img=${POSSESSIO_ADVISOR_IMAGE:-$(sed -n 's/^POSSESSIO_TELEMETRY_IMAGE=//p' "$BUNDLE/release.env" 2>/dev/null | head -1)}
  case "$img" in *@sha256:[0-9a-f]*) printf '%s' "$img" ;; *) die "sem POSSESSIO_TELEMETRY_IMAGE com digest em $BUNDLE/release.env" ;; esac
}

# advisor ARQ_CONFIG ARGS...: roda a conselheira num contêiner descartável, só leitura, sem capacidades. Rede do
# host para alcançar um servidor local (Ollama, vLLM) em 127.0.0.1; o próprio binário só fala com o host do
# advisor.json (perfil local ou allowed_hosts por HTTPS).
advisor() {
  cfg=$1; shift
  set -- --rm --network host --user "$UIDC:$UIDC" --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --memory 256m --pids-limit 64 --tmpfs /tmp:size=16m,noexec,nosuid \
    -v "$cfg:/etc/possessio/advisor.json:ro" -v "$STATE:/var/lib/possessio/advisor" \
    -v "$PSEUDO:/run/secrets/advisor-pseudonym:ro" "$@"
  [ -s "$KEY" ] && set -- -v "$KEY:/run/secrets/advisor-api-key:ro" "$@"
  [ -d "$ADIR/inputs" ] && set -- -v "$ADIR/inputs:/etc/possessio/advisor-inputs:ro" "$@"
  docker run "$@"
}

# Os argumentos depois do -- vão para o binário; antes, para o docker.
adv() { cfg=$1; shift; advisor "$cfg" --entrypoint /possessio-advisor "$(image)" "$@" -config /etc/possessio/advisor.json; }

has() { [ -s "$1" ] && echo set || echo missing; }

write_status() {
  last_run=$(sed -n 's/.*last_run=\([^ ]*\).*/\1/p' "$STATUS" 2>/dev/null | head -1)
  last_result=$(sed -n 's/.*last_result=\([^ ]*\).*/\1/p' "$STATUS" 2>/dev/null | head -1)
  [ -n "${1:-}" ] && { last_run=$(date -u +%Y-%m-%dT%H:%M:%SZ); last_result=$1; }
  timer=off
  [ -f "$SYSTEMD/possessio-advisor.timer" ] && [ ! -f "$ADIR/timer.off" ] && timer=on
  mkdir -p "$ADIR" || die "mkdir $ADIR"
  printf 'key=%s pseudonym=%s timer=%s%s%s\n' "$(has "$KEY")" "$(has "$PSEUDO")" "$timer" \
    "${last_run:+ last_run=$last_run}" "${last_result:+ last_result=$last_result}" >"$STATUS.tmp" && chmod 0644 "$STATUS.tmp" && mv -f "$STATUS.tmp" "$STATUS"
}

# secret_file ARQ: grava a entrada padrão em ARQ, 0400, dono o usuário do contêiner (só a conselheira lê).
secret_file() {
  old=$(umask); umask 077
  if ! { cat >"$1.tmp" && chown "$UIDC:$UIDC" "$1.tmp" && chmod 0400 "$1.tmp" && mv -f "$1.tmp" "$1"; }; then rm -f "$1.tmp"; die "não consegui gravar $1"; fi
  umask "$old"
}

ensure_pseudonym() {
  [ -s "$PSEUDO" ] && return 0
  if ! { mkdir -p "$SEC" && chmod 0700 "$SEC"; }; then die "mkdir $SEC"; fi
  od -An -tx1 -N32 /dev/urandom | tr -d ' \n' | secret_file "$PSEUDO"
  echo "chave de pseudônimo da conselheira criada em $PSEUDO (endereços viram pseudônimos antes de qualquer envio)"
}

key() {
  need_root
  if [ "${1:-}" = --remove ]; then rm -f "$KEY"; write_status; echo "chave da API apagada"; return 0; fi
  if ! { mkdir -p "$SEC" && chmod 0700 "$SEC"; }; then die "mkdir $SEC"; fi
  if [ -t 0 ]; then printf 'chave da API do provedor (não aparece): ' >&2; trap 'stty echo' INT TERM; stty -echo; fi
  IFS= read -r k; rc=$?
  # De arquivo ou pipe, a última linha pode vir sem quebra: o read devolve 1 com a chave inteira lida.
  if [ -t 0 ]; then stty echo; echo >&2; elif [ -n "$k" ]; then rc=0; fi
  [ "${1:-}" = --optional ] && [ -z "$k" ] && exit 3
  [ "$rc" = 0 ] && [ -n "$k" ] || die "nada lido"
  # Tamanho por ${#k} e alfabeto pelo grep: {20,512} passa do limite de repetição do grep do BSD e do musl (255).
  if [ "${#k}" -lt 20 ] || [ "${#k}" -gt 512 ] || ! printf '%s' "$k" | grep -Eqx '[A-Za-z0-9._-]+'; then
    k=""; die "a chave tem um formato inesperado; nada gravado"
  fi
  printf '%s' "$k" | secret_file "$KEY"
  k=""
  ensure_pseudonym
  write_status
  echo "chave gravada em $KEY (0400, usuário $UIDC); a console só mostra que ela existe"
}

timer_units() {
  cat >"$SYSTEMD/possessio-advisor.service" <<UNIT
# possessio (S-0067): um lote da conselheira de IA; falha não muda nada na proteção
[Unit]
Description=Possessio: conselheira de IA (lote)
After=network-online.target docker.service
[Service]
Type=oneshot
ExecStart=$HERE/advisor.sh run
UNIT
  cat >"$SYSTEMD/possessio-advisor.timer" <<'UNIT'
# possessio (S-0067): de hora em hora
[Unit]
Description=Possessio: conselheira de IA, de hora em hora
[Timer]
OnCalendar=hourly
RandomizedDelaySec=5m
Persistent=true
[Install]
WantedBy=timers.target
UNIT
}

apply() {
  need_root
  f=$1 yes=$2
  [ -f "$f" ] || die "sem o arquivo $f" 2
  ensure_pseudonym
  if grep -q '"api_key_ref"' "$f" && [ ! -s "$KEY" ]; then
    die "este provedor usa chave e ela não está gravada: sudo $HERE/advisor.sh key" 2
  fi
  if ! { mkdir -p "$STATE/out" "$STATE/in" && chown -R "$UIDC:$UIDC" "$STATE"; }; then die "mkdir $STATE"; fi
  adv "$f" check || die "$f recusado pela conselheira" 2
  echo "== o que muda em $ADIR/advisor.json"
  if [ -f "$ADIR/advisor.json" ]; then diff -u "$ADIR/advisor.json" "$f" || true; else echo "(primeiro arquivo)"; fi
  if [ "$yes" != 1 ]; then
    printf 'aplicar? [s/N] ' >&2; read -r a </dev/tty || a=n
    case "$a" in s|S|y|Y) ;; *) die "nada mudou" ;; esac
  fi
  mkdir -p "$ADIR" || die "mkdir $ADIR"
  if ! { cp "$f" "$ADIR/advisor.json.tmp" && chmod 0644 "$ADIR/advisor.json.tmp" && mv -f "$ADIR/advisor.json.tmp" "$ADIR/advisor.json"; }; then die "não consegui instalar"; fi
  rm -f "$ADIR/timer.off"
  if [ -d "$SYSTEMD" ]; then
    timer_units
    if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload && systemctl enable --now possessio-advisor.timer >/dev/null 2>&1 || echo "advisor: aviso: não liguei o timer; rode: systemctl enable --now possessio-advisor.timer" >&2; fi
  fi
  write_status
  echo "advisor.json aplicado; a conselheira roda de hora em hora. Rascunhos em $STATE/out, na tela \"Conselheira de IA\"."
}

# logs da última hora de um componente, pelo rótulo do compose
since_hour() {
  id=$(docker ps -q --filter "label=possessio.component=$1" 2>/dev/null | head -1)
  [ -n "$id" ] || { : >"$2"; return 0; }
  docker logs --since 1h "$id" >"$2" 2>/dev/null || : >"$2"
  chown "$UIDC:$UIDC" "$2" 2>/dev/null; chmod 0600 "$2"
}

# enabled NOME: a própria conselheira diz o que está ligado (saída do check), sem adivinhar o JSON aqui.
enabled() { printf '%s\n' "$FEATS" | grep -Eq "^$1 +ligada=true"; }

run() {
  need_root
  [ -f "$ADIR/advisor.json" ] || { write_status skipped; echo "advisor: sem advisor.json; nada a fazer"; return 0; }
  ensure_pseudonym
  if ! { mkdir -p "$STATE/out" "$STATE/in" && chown "$UIDC:$UIDC" "$STATE" "$STATE/out" "$STATE/in"; }; then die "mkdir $STATE"; fi
  ts=$(date -u +%Y%m%dT%H%M)
  cfg=$ADIR/advisor.json
  rc=0 n=0
  FEATS=$(adv "$cfg" check) || { write_status failed; die "advisor.json recusado pela conselheira" 2; }
  gate=$DATA/gate-log/decisions.log
  gl=; [ -r "$gate" ] && gl="-v $gate:/var/log/possessio-gate/decisions.log:ro"
  if enabled routes || enabled summary; then
    since_hour envoy "$STATE/in/access.log"
    since_hour waf "$STATE/in/waf.log"
  fi
  I=/var/lib/possessio/advisor/in O=/var/lib/possessio/advisor/out P=/etc/possessio/advisor-inputs G=/var/log/possessio-gate/decisions.log
  # shellcheck disable=SC2086  # $gl é opcional e tem dois argumentos
  if enabled routes && [ -n "$gl" ]; then n=$((n + 1)); advisor "$cfg" $gl --entrypoint /possessio-advisor "$(image)" routes -config /etc/possessio/advisor.json -gate-log "$G" -access-log "$I/access.log" -out "$O/routes-$ts.json" || rc=1; fi
  # shellcheck disable=SC2086
  if enabled summary; then n=$((n + 1)); advisor "$cfg" $gl --entrypoint /possessio-advisor "$(image)" summary -config /etc/possessio/advisor.json -waf-log "$I/waf.log" ${gl:+-gate-log "$G"} -out "$O/summary-$ts.json" || rc=1; fi
  in=$ADIR/inputs
  if enabled vpatch && [ -s "$in/findings.json" ]; then n=$((n + 1)); adv "$cfg" vpatch -findings "$P/findings.json" -out "$O/vpatch-$ts.json" -catalog "$O/vpatch-catalog-$ts.json" || rc=1; fi
  if enabled positive && [ -s "$in/positive-model.json" ]; then n=$((n + 1)); adv "$cfg" positive-review -model "$P/positive-model.json" -out "$O/positive-$ts.json" || rc=1; fi
  if enabled flow && [ -s "$in/flow-model.json" ]; then n=$((n + 1)); adv "$cfg" flow-review -model "$P/flow-model.json" -out "$O/flow-$ts.json" || rc=1; fi
  if enabled vulns && [ -s "$in/inventory.json" ] && [ -s "$in/osv.json" ]; then
    n=$((n + 1)); k=; [ -s "$in/kev.json" ] && k="-kev $P/kev.json"
    # shellcheck disable=SC2086
    adv "$cfg" vulns -inventory "$P/inventory.json" -osv "$P/osv.json" $k -out "$O/vulns-$ts.json" || rc=1
  fi
  rm -f "$STATE/in/access.log" "$STATE/in/waf.log"
  if [ "$n" = 0 ]; then write_status skipped; echo "advisor: nada ligado com entrada disponível"; return 0; fi
  if [ "$rc" = 0 ]; then write_status ok; else write_status failed; fi
  return "$rc"
}

status() {
  need_root
  write_status
  cat "$STATUS"
  [ -f "$ADIR/advisor.json" ] || { echo "sem advisor.json aplicado"; return 0; }
  adv "$ADIR/advisor.json" status
}

off() {
  need_root
  if ! { mkdir -p "$ADIR" && : >"$ADIR/timer.off"; }; then die "não consegui marcar $ADIR/timer.off"; fi
  command -v systemctl >/dev/null 2>&1 && systemctl disable --now possessio-advisor.timer >/dev/null 2>&1
  write_status
  echo "rodada de hora em hora desligada; o advisor.json e a chave ficam (key --remove apaga a chave)"
}

case "${1:-}" in
  key) key "${2:-}" ;;
  apply) [ $# -ge 2 ] || usage; y=0; [ "${3:-}" = --yes ] && y=1; apply "$2" "$y" ;;
  run) run ;;
  status) status ;;
  off) off ;;
  eval) need_root; [ -f "$ADIR/advisor.json" ] || die "sem advisor.json aplicado"; adv "$ADIR/advisor.json" eval ;;
  *) usage ;;
esac
