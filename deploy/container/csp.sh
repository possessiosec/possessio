#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Política do navegador (CSP) na instalação em contêiner (S-0054, BK-CP57): os comandos do possessio-csp que mudam ou
# mostram a política em vigor, rodados num contêiner descartável da imagem verificada, sem rede, com a conta do serviço.
#
#   sudo csp.sh status                               # versão em vigor e histórico
#   sudo csp.sh draft >rascunho.json                 # a versão em vigor com o que foi aprendido, para revisar
#   sudo csp.sh approve ARQUIVO "quem" "por quê"     # vira a próxima versão; vale em 5 s
#   sudo csp.sh rollback "quem" "por quê"            # volta à versão anterior; vale em 5 s
#   sudo csp.sh edge                                 # põe a borda no modo que a versão em vigor pede (BK-CP73)
#
# Ligar ou desligar a proteção, e a promoção automática, é no host.env (POSSESSIO_CSP, POSSESSIO_CSP_PROMOTE).
# approve e rollback também acertam a borda: sem o serviço, cada aplicação passa (só observação) ou recebe 503 (alguma
# rota barra). Mudou, o start.sh recria o Envoy. Uma versão automática (csp-auto) não alcança o host: a console mostra
# "política em vigor ≠ modo da borda" até um csp.sh edge ou o próximo start.sh.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
BUNDLE=$(cd "$HERE/../.." && pwd)
CONF=${POSSESSIO_CONFIG_DIR:-/etc/possessio}
OWNER=${POSSESSIO_TELEMETRY_OWNER:-65532:65532}
die() { echo "csp: $1" >&2; exit "${2:-1}"; }
kv() { [ -f "$1" ] && sed -n "s/^$2=//p" "$1" | tail -1 || true; }
[ "$(id -u)" = 0 ] || [ -n "${POSSESSIO_HOST_ROOT:-}" ] || die "rode como root (sudo)"
HE=${POSSESSIO_HOST_ENV:-$CONF/host.env}
DATA=${POSSESSIO_DATA_DIR:-$(kv "$HE" POSSESSIO_DATA_DIR)}; DATA=${DATA:-/srv/possessio}
img=${POSSESSIO_TELEMETRY_IMAGE:-$(kv "${POSSESSIO_RELEASE_ENV:-$BUNDLE/release.env}" POSSESSIO_TELEMETRY_IMAGE)}
printf '%s' "$img" | grep -Eq '@sha256:[0-9a-f]{64}$' || die "sem POSSESSIO_TELEMETRY_IMAGE por digest"
[ -f "$DATA/csp-policy/current" ] || die "sem política em $DATA/csp-policy: a CSP está desligada ou ainda não subiu (start.sh)"
eng=docker; [ "${POSSESSIO_RUNTIME:-$(kv "$HE" POSSESSIO_RUNTIME)}" = podman ] && eng=podman
csp() { # csp ro|rw <args>
  m=$1; shift
  "$eng" run --rm -i --pull never --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user "$OWNER" \
    -v "$DATA/csp-policy:/etc/possessio/csp:$m" -v "$DATA/csp-log:/var/log/possessio-csp:ro" --entrypoint /possessio-csp "$img" "$@"
}
# edge: o modo que a versão em vigor pede, pela imagem (possessio-csp edge); se a borda instalada é outra, o start.sh
# a troca e recria o Envoy (a marca do apps.sh garante a recriação mesmo se esta subida falhar).
edge() {
  ec=${POSSESSIO_ENVOY_CONFIG:-$(kv "$HE" POSSESSIO_ENVOY_CONFIG)}
  [ -n "$ec" ] || { echo "csp: sem POSSESSIO_ENVOY_CONFIG, a borda não é a do apps.sh: nada a acertar" >&2; return 0; }
  line=$(csp ro edge -dir /etc/possessio/csp) || die "não consegui ler o modo da borda da versão em vigor"
  printf '%s\n' "$line" | grep -Eqx '(open|closed)( [a-z0-9][a-z0-9._-]*=(open|closed))*' || die "modo da borda ilegível: $line"
  rc=0
  # shellcheck disable=SC2086 # uma palavra por aplicação, já conferidas acima
  POSSESSIO_ENVOY_CONFIG=$ec sh "$HERE/apps.sh" csp-edge --check $line || rc=$?
  case "$rc" in
    0) [ -f "$CONF/envoy-recreate.pending" ] || { echo "csp: a borda já está no modo da versão em vigor ($line)" >&2; return 0; } ;;
    10) ;;
    *) die "a borda não aceita o modo $line (apps.sh csp-edge)" ;;
  esac
  echo "csp: borda para $line; o start.sh troca e recria o Envoy" >&2
  "${POSSESSIO_CSP_START:-$BUNDLE/deploy/hardening/compose/start.sh}" || die "a política vale, mas a borda não foi trocada: rode start.sh (ou csp.sh edge) de novo"
}

case "${1:-}:$#" in
  status:1) csp ro status -dir /etc/possessio/csp ;;
  draft:1)
    ev=/var/log/possessio-csp/csp.jsonl
    [ -f "$DATA/csp-log/csp.jsonl.1" ] && ev="$ev.1,$ev"
    csp ro candidate -events "$ev" -as-policy -dir /etc/possessio/csp ;;
  approve:4) [ -r "$2" ] || die "não consegui ler $2"
    csp rw approve -dir /etc/possessio/csp -file /dev/stdin -by "$3" -reason "$4" <"$2" && edge ;;
  rollback:3) csp rw rollback -dir /etc/possessio/csp -by "$2" -reason "$3" </dev/null && edge ;;
  edge:1) edge ;;
  *) sed -n '8,12p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
esac
