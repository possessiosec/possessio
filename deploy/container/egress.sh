#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Guarda de saída (possessio-egress, S-0038, BK-QC17, BK-CD84): confere se a resposta de uma aplicação leva a um cliente
# os dados de outro. Opcional, desligada por padrão. Ligada, só registra; quem passa a bloquear é o promote.
#
#   sudo egress.sh on | off                      # liga ou desliga (POSSESSIO_EGRESS no host.env) e aplica
#   sudo egress.sh status                        # modo, o que foi lido e o que seria bloqueado
#   sudo egress.sh apply APP ARQUIVO [--keep-mode]   # rotas, campos de dono e login da aplicação; volta a observar
#   sudo egress.sh owners APP ARQUIVO            # registros-isca e os donos deles
#   sudo egress.sh canary DONO                   # um valor novo de registro-isca, para plantar no registro de DONO
#   sudo egress.sh promote APP [canary|owner_field] [--force]   # passa a bloquear; sem o segundo nome, os dois
#   sudo egress.sh demote APP                    # volta a só registrar e solta quem estava retido
#   sudo egress.sh remove APP                    # tira a guarda da aplicação
#   sudo egress.sh undo APP                      # volta aos arquivos de antes da última mudança
#
# Os que mudam algo perguntam antes; --yes responde sim. O arquivo de donos tem valores que não podem vazar: fica em
# $CONF/egress/APP, 0440, do root e do grupo do contêiner; nem a console nem os logs os têm.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
BUNDLE=$(cd "$HERE/../.." && pwd)
CONF=${POSSESSIO_CONFIG_DIR:-/etc/possessio}
E=$CONF/egress
HE=${POSSESSIO_HOST_ENV:-$CONF/host.env}
OWNER=${POSSESSIO_TELEMETRY_OWNER:-65532:65532}
die() { echo "egress: $1" >&2; exit "${2:-1}"; }
usage() { sed -n '8,16p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
kv() { [ -f "$1" ] && sed -n "s/^$2=//p" "$1" | tail -1 || true; }
DATA=${POSSESSIO_DATA_DIR:-$(kv "$HE" POSSESSIO_DATA_DIR)}; DATA=${DATA:-/srv/possessio}
[ "$(id -u)" = 0 ] || [ -n "${POSSESSIO_HOST_ROOT:-}" ] || die "rode como root (sudo)"
umask 077
state=${POSSESSIO_EGRESS:-$(kv "$HE" POSSESSIO_EGRESS)}; state=${state:-off}

# tool <args>: possessio-egress na imagem verificada, sem rede, só leitura
tool() {
  img=${POSSESSIO_TELEMETRY_IMAGE:-$(kv "${POSSESSIO_RELEASE_ENV:-$BUNDLE/release.env}" POSSESSIO_TELEMETRY_IMAGE)}
  printf '%s' "$img" | grep -Eq '@sha256:[0-9a-f]{64}$' || die "sem POSSESSIO_TELEMETRY_IMAGE por digest"
  eng=docker; [ "${POSSESSIO_RUNTIME:-$(kv "$HE" POSSESSIO_RUNTIME)}" = podman ] && eng=podman
  set -- --entrypoint /possessio-egress "$img" "$@"
  [ ! -d "$DATA/egress-log" ] || set -- -v "$DATA/egress-log:/var/log/possessio-egress:ro" "$@"
  "$eng" run --rm -i --pull never --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user "$OWNER" "$@"
}

ask() {
  [ "$yes" = 1 ] && return 0
  printf '%s [s/N] ' "$1" >&2; read -r a </dev/tty || a=n
  case "$a" in s|S|y|Y) ;; *) die "nada mudou" ;; esac
}
prep_dirs() { for d in "$@"; do if ! mkdir -p "$d" || ! chmod 0750 "$d" || ! chgrp "${OWNER#*:}" "$d"; then die "não preparei $d"; fi; done; }
# put <arquivo> (conteúdo na entrada padrão): troca atômica, 0440, do root e do grupo do contêiner
put() {
  t=$(mktemp "$E/$app/.new.XXXXXX") || die "não gravei em $E/$app"
  if cat >"$t" && chgrp "${OWNER#*:}" "$t" && chmod 0440 "$t" && mv -f "$t" "$E/$app/$1"; then return 0; fi
  rm -f "${t:?}"; die "não gravei $E/$app/$1"
}
keep_prev() { # o que o undo devolve
  mkdir -p "$E/.prev/$app"
  for f in egress.json owners.json mode.json; do
    rm -f "${E:?}/.prev/${app:?}/$f"
    [ ! -f "$E/$app/$f" ] || cp -p "$E/$app/$f" "$E/.prev/$app/$f" || die "não guardei a versão de antes; nada mudou"
  done
}
app_host() { # endereço da aplicação no apps.env
  n=$(sed -n "s/^POSSESSIO_APP_\([0-9]\)_NAME=$app\$/\1/p" "$CONF/apps.env" 2>/dev/null | head -1)
  [ -n "$n" ] && kv "$CONF/apps.env" "POSSESSIO_APP_${n}_HOST"
}
mode_of() { sed -n "s/.*\"$1\" *: *\"\([a-z]*\)\".*/\1/p" "$E/$app/mode.json" 2>/dev/null | grep . || echo monitor; }
restart() { # a borda muda com o modo e com a lista de aplicações: quem a troca é o start.sh
  [ "$state" = on ] || { echo "egress: gravado. A guarda de saída está desligada; ligue com: sudo $HERE/egress.sh on"; return 0; }
  "${POSSESSIO_EGRESS_START:-$BUNDLE/deploy/hardening/compose/start.sh}" || die "gravado, mas a pilha não aplicou: rode start.sh de novo"
}
switch() { # switch on|off no host.env
  [ -f "$HE" ] || die "$HE não existe: rode o instalador antes"
  if ! cp -p "$HE" "$HE.tmp" || ! { grep -v '^POSSESSIO_EGRESS=' "$HE" || true; printf 'POSSESSIO_EGRESS=%s\n' "$1"; } >"$HE.tmp" || ! mv -f "$HE.tmp" "$HE"; then
    die "não gravei POSSESSIO_EGRESS em $HE"
  fi
  # O ambiente ganha do host.env no start.sh: o valor novo vai nos dois.
  export POSSESSIO_EGRESS="$1"; state=on; restart
}

cmd=${1:-}; [ $# -gt 0 ] && shift
yes=0 force=0 keep=0 app="" arg=""
for a in "$@"; do
  case "$a" in
    --yes) yes=1 ;;
    --force) [ "$cmd" = promote ] || usage; force=1 yes=1 ;;
    --keep-mode) [ "$cmd" = apply ] || usage; keep=1 ;;
    -*) usage ;;
    *) if [ -z "$app" ]; then app=$a; elif [ -z "$arg" ]; then arg=$a; else usage; fi ;;
  esac
done
case "$cmd" in
  on|off|status) [ -z "$app" ] || usage ;;
  canary) if [ -z "$app" ] || [ -n "$arg" ]; then usage; fi ;;
  apply|owners) [ -n "$arg" ] || usage ;;
  promote) case "$arg" in ''|canary|owner_field) ;; *) usage ;; esac ;;
  demote|remove|undo) [ -z "$arg" ] || usage ;;
  *) usage ;;
esac
case "$cmd" in on|off|status|canary) ;; *) printf '%s\n' "$app" | grep -Eqx '[a-z][a-z0-9-]{0,30}' || usage ;; esac
# Uma mudança por vez: dois comandos ao mesmo tempo misturariam o anterior que o undo devolve.
case "$cmd" in
  status|canary) ;;
  *) mkdir "$CONF/egress.lock" 2>/dev/null || die "outro egress.sh está mudando a guarda; se nenhum estiver rodando, apague $CONF/egress.lock"
     trap 'rmdir "$CONF/egress.lock" 2>/dev/null || true' EXIT ;;
esac
case "$cmd" in promote|demote|remove) [ -f "$E/$app/egress.json" ] || die "$app não tem guarda de saída" 2 ;; esac

case "$cmd" in
  on) switch on
    set -- "$E"/*/egress.json
    [ -f "$1" ] || echo "egress: ligada, sem nenhuma aplicação: diga o que conferir com egress.sh apply APP ARQUIVO" ;;
  off) ask "desligar a guarda de saída em todas as aplicações?"; switch off
    # Desligada, não guarda quem entrou: o serviço já parou e não reescreve.
    rm -f "${DATA:?}"/egress-state/*.state "${DATA:?}"/egress-state/*.state.recusado ;;
  status)
    [ "$state" = on ] || echo "guarda de saída desligada (ligue com: sudo $HERE/egress.sh on)"
    [ ! -f "$DATA/egress-log/status.json" ] || tool status -log-dir /var/log/possessio-egress </dev/null ;;
  canary) tool canary -owner "$app" </dev/null ;;
  apply)
    [ -r "$arg" ] || die "não consegui ler $arg"
    h=$(app_host) || h=""
    printf '%s\n' "$h" | grep -Eqx '[A-Za-z0-9.-]+' || die "a aplicação $app não está em $CONF/apps.env" 2
    new=$(tool prepare -app "$app" -origin "https://$h" <"$arg") || die "arquivo recusado; nada mudou"
    [ -n "$new" ] || die "arquivo recusado; nada mudou"
    if [ -f "$E/$app/egress.json" ]; then printf '%s\n' "$new" | diff -u "$E/$app/egress.json" - || true; else printf '%s\n' "$new"; fi
    [ "$keep" = 1 ] || echo "egress: $app fica em observação: registra e não bloqueia"
    ask "aplicar em $app?"
    prep_dirs "$E" "$E/$app"; keep_prev
    # Primeiro o modo: as rotas novas nunca passam um instante em bloqueio sem o --keep-mode.
    [ "$keep" = 1 ] || rm -f "${E:?}/${app:?}/mode.json"
    printf '%s\n' "$new" | put egress.json
    restart ;;
  owners)
    [ -r "$arg" ] || die "não consegui ler $arg"
    [ -f "$E/$app/egress.json" ] || die "diga antes as rotas: egress.sh apply $app ARQUIVO" 2
    # Lido uma vez só: o que foi conferido é o que entra, mesmo que o arquivo mude no meio (ST-1283).
    src=$(mktemp "$E/$app/.owners.XXXXXX") || die "não gravei em $E/$app"
    trap 'rm -f "$src"; rmdir "$CONF/egress.lock" 2>/dev/null || true' EXIT
    cat <"$arg" >"$src" || die "não consegui ler $arg"
    out=$(tool owners <"$src") || die "arquivo recusado; nada mudou"
    echo "$out"; ask "aplicar em $app?"
    keep_prev; put owners.json <"$src"
    echo "egress: vale em 10 segundos. O original em $arg tem os valores: apague-o ou guarde-o como segredo" ;;
  promote)
    min=${POSSESSIO_PROMOTE_MIN_REQUESTS:-1000}
    printf '%s\n' "$min" | grep -Eqx '0|[1-9][0-9]{0,8}' || die "POSSESSIO_PROMOTE_MIN_REQUESTS deve ser um número" 2
    seen=0 out=""
    if [ -f "$DATA/egress-log/status.json" ] && out=$(tool status -log-dir /var/log/possessio-egress -app "$app" </dev/null); then
      printf '%s\n' "$out"; seen=$(printf '%s\n' "$out" | sed -n 's/^.* responses=\([0-9]*\) .*/\1/p' | head -1); seen=${seen:-0}
    else echo "egress: sem a situação do serviço para dizer o que seria bloqueado"; fi
    c=$(mode_of canary) o=$(mode_of owner_field)
    case "$arg" in canary) c=enforce ;; owner_field) o=enforce ;; *) c=enforce o=enforce ;; esac
    # Situação velha é serviço parado: em bloqueio, a borda recusaria as rotas cobertas (BK-QC15).
    case "$out" in *"o serviço está parado?"*) echo "egress: a situação é antiga; as respostas dela não contam"; seen=0 ;; esac
    if [ "$seen" -lt "$min" ] && [ "$force" = 0 ]; then
      echo "egress: ATENÇÃO: observação curta demais: $seen respostas lidas; o mínimo é $min"
      die "nada mudou; espere mais respostas ou use --force"
    fi
    echo "egress: em bloqueio, a resposta com dados de outro cliente vira 403, quem a pediu fica 15 minutos sem acesso, e as rotas"
    echo "conferidas recusam o que não dá para ler (resposta comprimida ou maior que o buffer da borda) e param se o serviço cair"
    ask "passar $app a bloquear (canary=$c owner_field=$o)?"
    keep_prev; printf '{"canary":"%s","owner_field":"%s"}\n' "$c" "$o" | put mode.json
    restart; echo "egress: para voltar: sudo $HERE/egress.sh demote $app" ;;
  demote) ask "voltar $app a só registrar?"
    keep_prev; printf '{"canary":"monitor","owner_field":"monitor"}\n' | put mode.json; restart ;;
  remove) ask "tirar a guarda de saída de $app?"
    keep_prev; for f in egress.json owners.json mode.json; do rm -f "${E:?}/${app:?}/$f"; done; rmdir "${E:?}/${app:?}" 2>/dev/null || true; restart ;;
  undo)
    P=$E/.prev/$app
    [ -d "$P" ] || { echo "egress: nada a desfazer"; exit 0; }
    ask "voltar $app aos arquivos de antes da última mudança?"
    # O que está em vigor vira o anterior, e o anterior entra: um segundo undo refaz.
    mv "$P" "$P.now"; prep_dirs "$E" "$E/$app"; keep_prev
    for f in mode.json owners.json egress.json; do if [ -f "$P.now/$f" ]; then put "$f" <"$P.now/$f"; else rm -f "${E:?}/${app:?}/$f"; fi; rm -f "${P:?}.now/$f"; done
    rmdir "${P:?}.now"; rmdir "${E:?}/${app:?}" 2>/dev/null || true
    restart ;;
esac
