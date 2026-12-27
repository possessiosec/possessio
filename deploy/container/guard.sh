#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Contratos por aplicação (possessio-guard, BK-G94, BK-CD83): o que cada pedido pode levar, rota por rota, num arquivo
# assinado que o gate lê. Todo contrato entra em observação: registra o que recusaria e não bloqueia.
#
#   sudo guard.sh status                         # assinatura, versão, modo e o que cada contrato recusaria
#   sudo guard.sh apply ARQUIVO [--keep-mode]    # confere, mostra a diferença, pergunta, assina; vale em 1 minuto
#   sudo guard.sh promote APP [--force]          # passa a recusar o que está fora do contrato
#   sudo guard.sh demote APP                     # volta a só registrar
#   sudo guard.sh remove APP                     # tira o contrato da aplicação
#   sudo guard.sh undo                           # volta à versão de antes da última mudança
#   sudo guard.sh sign                           # revê e assina um contracts.json editado à mão
#
# Todos menos status aceitam --yes (sem pergunta). Desligar tudo: POSSESSIO_GUARD=off no host.env e start.sh.
# A chave que assina ($SECRETS/guard-operator.key, 0400 do root) nasce na instalação (guard.sh ensure, pelo start.sh) e
# nunca entra em contêiner nem na console: quem monta e confere o conteúdo é a imagem do gate, sem rede e sem a chave, e
# quem assina é o openssl do host. O gate só tem a pública ($CONF/guard/operator.pub).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
BUNDLE=$(cd "$HERE/../.." && pwd)
CONF=${POSSESSIO_CONFIG_DIR:-/etc/possessio}
G=$CONF/guard
HE=${POSSESSIO_HOST_ENV:-$CONF/host.env}
die() { echo "guard: $1" >&2; exit "${2:-1}"; }
usage() { sed -n '8,14p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
kv() { [ -f "$1" ] && sed -n "s/^$2=//p" "$1" | tail -1 || true; }
SEC=${POSSESSIO_SECRETS_DIR:-$(kv "$HE" POSSESSIO_SECRETS_DIR)}; SEC=${SEC:-/run/possessio-secrets}
DATA=${POSSESSIO_DATA_DIR:-$(kv "$HE" POSSESSIO_DATA_DIR)}; DATA=${DATA:-/srv/possessio}
KEY=$SEC/guard-operator.key
[ "$(id -u)" = 0 ] || [ -n "${POSSESSIO_HOST_ROOT:-}" ] || die "rode como root (sudo)"
umask 077

public_of() { openssl pkey -in "$1" -pubout 2>/dev/null; }

# lock: uma mudança por vez na pasta. Duas ao mesmo tempo gravariam o par de uma com a sequência da outra, e o
# contracts.json.prev de uma apagaria a volta da outra. A trava some na saída, também por erro ou Ctrl-C.
locked=0 tmp=""
cleanup() {
  [ -z "$tmp" ] || rm -rf "$tmp"
  [ "$locked" = 0 ] || rmdir "$G/.lock" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
lock() {
  if ! mkdir -p "$G" || ! chmod 0755 "$G"; then die "não criei $G"; fi
  mkdir "$G/.lock" 2>/dev/null || die "outro guard.sh está mudando $G agora; se nenhum estiver rodando, apague a trava: rmdir $G/.lock"
  locked=1
}

# ensure: pasta, chave e pública. Nunca troca chave: com a pública e sem a chave, uma nova invalidaria o arquivo em vigor.
ensure() {
  # gate e console montam $G: a chave nunca fica nela, nem com POSSESSIO_SECRETS_DIR apontando para lá
  case "$SEC/" in "$G/"*) die "POSSESSIO_SECRETS_DIR ($SEC) está dentro de $G, que gate e console montam; a chave do operador não vai para lá" ;; esac
  if [ -s "$KEY" ]; then
    pub=$(public_of "$KEY") || die "chave ilegível: $KEY"
    if [ ! -s "$G/operator.pub" ]; then printf '%s\n' "$pub" | put operator.pub
    elif [ "$pub" != "$(cat "$G/operator.pub")" ]; then die "$KEY não é a chave de $G/operator.pub"; fi
    return 0
  fi
  [ ! -s "$G/operator.pub" ] || die "falta a chave do operador ($KEY). Os contratos em vigor seguem valendo; para mudar algum, traga a chave do backup"
  case "$SEC" in /run/*|/var/run/*) die "segredos em $SEC somem no reinício: entregue a chave do operador (P-256, PEM) em $KEY e rode de novo" ;; esac
  mkdir -p "$SEC"; t=$(mktemp "$SEC/.guard.XXXXXX")
  if openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null | openssl pkcs8 -topk8 -nocrypt -out "$t" 2>/dev/null \
    && pub=$(public_of "$t") && [ -n "$pub" ] && chmod 0400 "$t" && mv -f "$t" "$KEY"; then
    printf '%s\n' "$pub" | put operator.pub
    echo "guard: chave do operador criada em $KEY; ela entra no backup da configuração" >&2
  else rm -f "$t"; die "não criei a chave do operador"; fi
}

# put <arquivo de $G> (conteúdo na entrada padrão): troca atômica; o gate e a console leem, só o root escreve
put() {
  t=$(mktemp "$G/.new.XXXXXX") || die "não gravei em $G"
  if cat >"$t" && chmod 0644 "$t" && mv -f "$t" "$G/$1"; then return 0; fi
  rm -f "$t"; die "não gravei $G/$1"
}

# tool <args>: possessio-gate guard na imagem verificada, sem rede, sem a chave, com a pasta só leitura
tool() {
  img=${POSSESSIO_GATE_IMAGE:-$(kv "${POSSESSIO_RELEASE_ENV:-$BUNDLE/release.env}" POSSESSIO_GATE_IMAGE)}
  printf '%s' "$img" | grep -Eq '@sha256:[0-9a-f]{64}$' || die "sem POSSESSIO_GATE_IMAGE por digest"
  eng=docker; [ "${POSSESSIO_RUNTIME:-$(kv "$HE" POSSESSIO_RUNTIME)}" = podman ] && eng=podman
  c=$1; shift
  "$eng" run --rm -i --pull never --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user 65532:65532 \
    -v "$G:/etc/possessio/guard:ro" --entrypoint /possessio-gate "$img" guard "$c" -dir /etc/possessio/guard "$@"
}

# since <app> <digest do arquivo em vigor>: "recusaria pedidos" e, abaixo, cada motivo com a quantidade, sem valor
# nenhum, só desde que o gate carregou o contrato em vigor. Falha fechado (ST-1287): sai com 3, sem contar nada, se a
# última carga no log não é a deste arquivo ou se falta a linha em que o contrato da aplicação entrou; 1 sem log.
# O log gira (24 h ou 64 MiB): lê do arquivo que tem essa linha até o atual.
since() {
  log="$DATA/gate-log/decisions.log" app=$1 dig=$2 found=0
  [ -r "$log" ] && [ -n "$dig" ] || return 1
  set --
  for f in "$log".[0-9]*Z; do [ ! -f "$f" ] || set -- "$f" "$@"; done # do mais novo ao mais velho
  for f in "$log" "$@"; do
    if [ "$f" = "$log" ]; then set -- "$f"; else set -- "$f" "$@"; fi
    if grep -F '"event":"guard-loaded"' "$f" | grep -Eq "[\" ]$app: (added in|contract changed)"; then found=1; break; fi
  done
  [ "$found" = 1 ] || return 3
  awk -v a="$app" -v d="$dig" '
    index($0, "\"event\":\"guard-loaded\"") {
      cur = index($0, "\"digest\":\"" d "\"")
      if ($0 ~ ("[\" ]" a ": (added in|contract changed)")) { m = n = 0; split("", c) }
      next
    }
    index($0, "\"route\":\"" a "\"") { n++; if (index($0, "\"contract_action\":\"would_deny\"")) { m++; c[why($0)]++ } }
    function why(x, y) {
      y = x; sub(/.*"contract_type":"/, "", x); sub(/".*/, "", x)
      if (sub(/.*"contract_field":"/, "", y)) sub(/".*/, "", y); else y = "-"
      return x " " y
    }
    END { if (!cur) exit 3; print m + 0, n + 0; for (k in c) printf "%7d %s\n", c[k], k }' "$@"
}
findings() { printf '%s\n' "$1" | sed 1d | sort -rn | head -5; } # os motivos mais comuns
digest_of() { printf '%s\n' "$1" | sed -n '1s/.*digest=//p'; }  # da saída do guard check
NOTLOADED="o gate ainda não carregou este contrato (sem registro da carga no log de decisões)"
gate_mode() { # modo da aplicação no gate, pelo apps.env; vazio se ela não está lá
  [ -f "$CONF/apps.env" ] || return 0
  n=$(sed -n "s/^POSSESSIO_APP_\([1-9][0-9]\{0,2\}\)_NAME=$1\$/\1/p" "$CONF/apps.env" | head -1)
  [ -n "$n" ] || return 0
  m=$(kv "$CONF/apps.env" "POSSESSIO_APP_${n}_MODE"); echo "${m:-monitor}"
}

status() {
  [ "${POSSESSIO_GUARD:-$(kv "$HE" POSSESSIO_GUARD)}" != off ] || echo "contratos desligados (POSSESSIO_GUARD=off no host.env): o gate não lê o arquivo"
  [ -s "$KEY" ] || echo "sem a chave do operador ($KEY): dá para conferir, não para mudar"
  [ -f "$G/contracts.json" ] || { echo "nenhum contrato em $G"; return 0; }
  out=$(tool check </dev/null) || die "arquivo RECUSADO (motivo acima): o gate segue com a última versão que aceitou, ou sem contratos se reiniciou"
  printf 'assinatura válida: %s\n' "$out"
  dig=$(digest_of "$out")
  printf '%s\n' "$out" | sed 1d | while read -r a _; do
    rc=0; s=$(since "$a" "$dig") || rc=$?
    case "$rc" in
      0) c=$(printf '%s\n' "$s" | head -1); echo "$a: ${c% *} de ${c#* } pedidos no log do gate fora do contrato"; findings "$s" ;;
      3) echo "$a: $NOTLOADED" ;;
    esac
    [ -n "$(gate_mode "$a")" ] || echo "$a: não está no apps.env; este contrato não vê nenhum pedido"
  done
}

# install_next: assina $tmp/next e troca o par. A assinatura é conferida com a pública antes de qualquer troca.
install_next() {
  [ -s "$KEY" ] || die "falta a chave do operador ($KEY)"
  if [ "$yes" != 1 ]; then
    printf 'assinar e aplicar? [s/N] ' >&2; read -r a </dev/tty || a=n
    case "$a" in s|S|y|Y) ;; *) die "nada mudou" ;; esac
  fi
  openssl dgst -sha256 -sign "$KEY" -out "$tmp/sig" "$tmp/next" 2>/dev/null || die "não assinei; nada mudou"
  openssl dgst -sha256 -verify "$G/operator.pub" -signature "$tmp/sig" "$tmp/next" >/dev/null 2>&1 \
    || die "a chave não confere com $G/operator.pub; nada mudou"
  seq=$(sed -n 's/.*"sequence":\([0-9]*\).*/\1/p' "$tmp/next"); [ -n "$seq" ] || die "versão sem sequência; nada mudou"
  if [ -n "$prev" ]; then put contracts.json.prev <"$prev"; fi
  printf '%s\n' "$seq" | put sequence
  openssl base64 -A -in "$tmp/sig" | put contracts.json.sig
  put contracts.json <"$tmp/next"
  tool check </dev/null >"$tmp/out" || die "o par gravado não confere; rode guard.sh undo"
  sed 's/^/  /' "$tmp/out"
  echo "guard: versão $seq assinada; o gate a carrega em até 1 minuto. Para voltar: sudo $HERE/guard.sh undo"
}

# next <comando> [args]: a próxima versão em $tmp/next, com a diferença na tela
next() {
  floor=$(cat "$G/sequence" 2>/dev/null || true)
  case "$floor" in ''|*[!0-9]*) floor=0 ;; esac
  tool "$@" -after "$floor" >"$tmp/next" || die "nada mudou"
  [ -s "$tmp/next" ] || die "nada mudou"
}

cmd=${1:-}; [ $# -gt 0 ] && shift
yes=0 force=0 keep="" arg=""
for a in "$@"; do
  case "$a" in
    --yes) yes=1 ;;
    --force) [ "$cmd" = promote ] || usage; force=1 yes=1 ;;
    --keep-mode) [ "$cmd" = apply ] || usage; keep=-keep-mode ;;
    -*) usage ;;
    *) [ -z "$arg" ] || usage; arg=$a ;;
  esac
done
case "$cmd" in
  ensure|status|undo|sign) [ -z "$arg" ] || usage ;;
  apply) [ -n "$arg" ] || usage ;;
  promote|demote|remove) printf '%s\n' "$arg" | grep -Eqx '[a-z][a-z0-9-]{0,30}' || usage ;;
  *) usage ;;
esac
case "$cmd" in status) status; exit 0 ;; esac

lock
ensure
[ "$cmd" != ensure ] || exit 0
tmp=$(mktemp -d "${TMPDIR:-/tmp}/possessio-guard.XXXXXX")
prev=$tmp/prev # o que o undo devolve: o arquivo em vigor ou, antes do primeiro, um sem aplicações
if [ -f "$G/contracts.json" ]; then cp "$G/contracts.json" "$prev"
else printf '%s' '{"applications":[],"format":"possessio-guard-file/1","sequence":1}' >"$prev"; fi

case "$cmd" in
  apply)
    [ -r "$arg" ] || die "não consegui ler $arg"
    app=$(sed -n 's/.*"application"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$arg" | head -1)
    printf '%s\n' "$app" | grep -Eqx '[a-z][a-z0-9-]{0,30}' || die "o contrato em $arg não diz a aplicação (application)" 2
    [ -n "$(gate_mode "$app")" ] || die "a aplicação $app não está em $CONF/apps.env" 2
    next put -app "$app" -contract - $keep <"$arg"
    install_next ;;
  promote)
    min=${POSSESSIO_PROMOTE_MIN_REQUESTS:-1000}
    printf '%s\n' "$min" | grep -Eqx '0|[1-9][0-9]{0,8}' || die "POSSESSIO_PROMOTE_MIN_REQUESTS deve ser um número" 2
    next mode -app "$arg" -mode enforce </dev/null
    out=$(tool check </dev/null) || die "nada mudou"
    rc=0; s=$(since "$arg" "$(digest_of "$out")") || rc=$?
    if [ "$rc" = 0 ]; then
      c=$(printf '%s\n' "$s" | head -1)
      echo "$arg: ${c% *} de ${c#* } pedidos no log do gate, desde que este contrato vale, seriam recusados por ele"; findings "$s"
    else
      c="0 0" why="sem log de decisões do gate para dizer quantos pedidos seriam recusados"
      [ "$rc" != 3 ] || why=$NOTLOADED
      # sem observação nenhuma não há o que perguntar: só o --force passa, qualquer que seja o mínimo (ST-1287)
      [ "$force" = 1 ] || die "$arg: $why; nada mudou. A carga leva até 1 minuto com o gate em pé; espere os pedidos ou use --force"
      echo "$arg: $why"
    fi
    gm=$(gate_mode "$arg")
    [ "$gm" = enforce ] || echo "guard: aviso: $arg está em ${gm:-nenhum modo} no gate; o contrato só recusa com a aplicação em bloqueio (apps.sh promote $arg)"
    if [ "${c#* }" -lt "$min" ] && [ "$force" = 0 ]; then
      echo "guard: ATENÇÃO: observação curta demais: ${c#* } pedidos; o mínimo é $min"
      [ "$yes" = 0 ] || die "nada mudou; espere mais pedidos ou use --force"
    fi
    install_next ;;
  demote) next mode -app "$arg" -mode monitor </dev/null; install_next ;;
  remove) next remove -app "$arg" </dev/null; install_next ;;
  undo)
    [ -f "$G/contracts.json.prev" ] || { echo "guard: nada a desfazer"; exit 0; }
    next restore -from - <"$G/contracts.json.prev"; install_next ;;
  sign)
    [ -f "$G/contracts.json" ] || die "não há $G/contracts.json"
    # A diferença só existe contra um conteúdo assinado; aqui quem revê é quem assina, então o arquivo vai para a tela.
    if tool check </dev/null >/dev/null 2>&1; then echo "guard: o arquivo em vigor já está assinado"; exit 0; fi
    echo "== o que vai ser assinado"; cat "$G/contracts.json"; echo
    prev="" # o arquivo editado não é uma versão boa para voltar
    next restore -from - <"$G/contracts.json"; install_next ;;
esac
