#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Integração com a Cloudflare por etapas (S-0052, spec/suite/cloudflare.md) e o subdomínio isca (S-0066,
# spec/suite/edge-trap.md). A etapa 3 é a prova de
# origem: um certificado que só a nossa zona da Cloudflare apresenta à borda (Authenticated Origin Pulls por nome),
# porque as faixas de IP da Cloudflare servem a todos os clientes dela. A console prepara o cloudflare.env; quem
# aplica é um admin, aqui. Cada etapa tem o seu token (escopo mínimo), nunca o do bloqueio.
#
#   cloudflare.sh check ARQ                          confere o arquivo
#   sudo cloudflare.sh token origin-proof            grava o token da etapa (Zone · SSL and Certificates · Edit)
#   sudo cloudflare.sh origin-proof apply ARQ [--yes]  instala o arquivo, gera e envia o certificado, ensina a CA à
#                                                    borda e liga os nomes na Cloudflare; liga a renovação diária
#   sudo cloudflare.sh origin-proof status           estado de cada nome (e /etc/possessio/cloudflare.status)
#   sudo cloudflare.sh origin-proof renew            o timer diário: renova perto do vencimento, limpa o antigo
#   sudo cloudflare.sh origin-proof off              solta os nomes e apaga os certificados (exige a borda em off)
#   sudo cloudflare.sh token trap                    grava o token da isca (Zone · DNS · Edit, só esta zona)
#   sudo cloudflare.sh trap apply ARQ [--yes]        cria o registro do subdomínio isca (S-0066), com proxy, apontando
#                                                    para a borda; exige o mesmo nome em POSSESSIO_EDGE_TRAP_HOST
#   sudo cloudflare.sh trap status                   estado do registro (e /etc/possessio/cloudflare-trap.status)
#   sudo cloudflare.sh trap off                      apaga o registro (só o que leva a marca possessio:trap)
#   sudo cloudflare.sh trap suggest [-openapi ARQ] [-n N]  sugere nomes de isca pelo nicho e idioma das aplicações
#                                                    (lê a primeira página de cada uma; descarta nomes que a zona tem)
#
# Ordem segura: a borda só passa a conferir o certificado (POSSESSIO_EDGE_ORIGIN_PROOF=log, depois require, no
# apps.env) depois que este comando ligou os nomes na Cloudflare.
# Saída: 0 ok; 1 falha; 2 uso ou arquivo inválido.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck disable=SC2034  # usado por lib/cfban.sh
BUNDLE=$(cd "$HERE/../.." && pwd)
CONF=${POSSESSIO_CONFIG_DIR:-/etc/possessio}
PKI=${POSSESSIO_PKI_DIR:-$CONF/pki}
SYSTEMD=${POSSESSIO_SYSTEMD_DIR:-/etc/systemd/system}
HELPER=${POSSESSIO_CFBAN:-/usr/local/libexec/possessio/possessio-cfban}
TOKEN=$CONF/secrets/cloudflare-origin.token
TRUST=$PKI/envoy/cloudflare-origin-ca.crt
ENVF=$CONF/cloudflare.env
STATUS=$CONF/cloudflare.status
TRAP_TOKEN=$CONF/secrets/cloudflare-trap.token
TRAP_ENV=$CONF/cloudflare-trap.env
TRAP_STATUS=$CONF/cloudflare-trap.status
RESTART=${POSSESSIO_EDGE_RESTART:-$BUNDLE/deploy/hardening/compose/start.sh --force-recreate envoy}

die() { echo "cloudflare: $1" >&2; exit "${2:-1}"; }
usage() { sed -n '10,24p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
need_root() { [ "$(id -u)" = 0 ] || die "rode como root (sudo)"; }
# shellcheck disable=SC1091  # lib/cfban.sh: install_helper, write_token
. "$HERE/lib/cfban.sh"

origin() { sub=$1; shift; "$HELPER" origin "$sub" -env "$ENVF" -token "$TOKEN" -trust "$TRUST" "$@"; }

edge_mode() { sed -n 's/^POSSESSIO_EDGE_ORIGIN_PROOF=//p' "$CONF/apps.env" 2>/dev/null | head -1; }
edge_checks() { m=$(edge_mode); [ -n "$m" ] && [ "$m" != off ]; }

restart_edge() {
  edge_checks || return 0
  echo "cloudflare: a borda confere o certificado ($(edge_mode)); recriando o envoy para ler a CA nova"
  # shellcheck disable=SC2086  # RESTART é um comando com argumentos
  $RESTART || die "o envoy não subiu; a CA anterior continua no arquivo $TRUST"
}

timer_units() {
  cat >"$SYSTEMD/possessio-cf-origin.service" <<UNIT
# possessio (S-0052): renova a prova de origem da Cloudflare perto do vencimento e limpa o certificado antigo
[Unit]
Description=Possessio: prova de origem da Cloudflare
After=network-online.target
[Service]
Type=oneshot
ExecStart=$HERE/cloudflare.sh origin-proof renew
UNIT
  cat >"$SYSTEMD/possessio-cf-origin.timer" <<'UNIT'
# possessio (S-0052): uma vez por dia
[Unit]
Description=Possessio: prova de origem da Cloudflare, diária
[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true
[Install]
WantedBy=timers.target
UNIT
}

# wait_ready: a Cloudflare leva alguns minutos para levar o certificado a todos os pontos.
wait_ready() {
  i=0
  while [ "$i" -lt "${POSSESSIO_CF_WAIT_TRIES:-30}" ]; do
    if origin status >"$STATUS.tmp" 2>&1; then mv -f "$STATUS.tmp" "$STATUS"; chmod 0644 "$STATUS"; return 0; fi
    i=$((i + 1)); sleep "${POSSESSIO_CF_WAIT_SECONDS:-10}"
  done
  mv -f "$STATUS.tmp" "$STATUS"; chmod 0644 "$STATUS"
  echo "cloudflare: aviso: os nomes ainda não estão ativos; confira depois com: sudo $HERE/cloudflare.sh origin-proof status" >&2
  return 1
}

# rotate: novo certificado quando precisa; a CA nova entra na borda ANTES de a Cloudflare trocar (BK-BAN19).
rotate() {
  out=$(origin prepare) || { printf '%s\n' "$out" >&2; die "não consegui preparar o certificado"; }
  printf '%s\n' "$out"
  id=$(printf '%s\n' "$out" | sed -n 's/.* new cert_id=\([A-Za-z0-9-]*\)$/\1/p')
  [ -n "$id" ] || return 1 # nada a fazer
  restart_edge
  origin enable -cert-id "$id" || die "certificado $id enviado mas os nomes não foram ligados; rode apply de novo"
  return 0
}

apply() {
  need_root
  f=$1 yes=$2
  install_helper
  "$HELPER" origin check -env "$f" -trust "$TRUST" || die "$f inválido" 2
  [ -s "$TOKEN" ] || die "sem token da etapa: sudo $HERE/cloudflare.sh token origin-proof (Zone · SSL and Certificates · Edit, só esta zona)"
  echo "== o que muda em $ENVF"
  if [ -f "$ENVF" ]; then diff -u "$ENVF" "$f" || true; else echo "(primeiro arquivo)"; fi
  if [ "$yes" != 1 ]; then
    printf 'aplicar (gera e envia um certificado de cliente para a Cloudflare)? [s/N] ' >&2; read -r a </dev/tty || a=n
    case "$a" in s|S|y|Y) ;; *) die "nada mudou" ;; esac
  fi
  mkdir -p "$(dirname "$TRUST")" || die "mkdir $(dirname "$TRUST")"
  if [ -f "$ENVF" ]; then cp -p "$ENVF" "$ENVF.prev" || die "não consegui guardar $ENVF.prev"; fi
  # No lugar (mesmo inode): a console monta o arquivo só para leitura.
  if [ -f "$ENVF" ]; then cat "$f" >"$ENVF" || die "não consegui gravar $ENVF"; else install -m 0644 "$f" "$ENVF" || die "não consegui gravar $ENVF"; fi
  if ! rotate; then
    # nada a preparar: confere que os nomes estão ligados no certificado que a borda conhece
    cur=$(origin status 2>/dev/null | sed -n 's/.*ready (cert_id=\([A-Za-z0-9-]*\)).*/\1/p')
    [ -n "$cur" ] || die "estado inesperado; veja: sudo $HERE/cloudflare.sh origin-proof status"
  fi
  wait_ready || true
  if [ -d /run/systemd/system ]; then
    timer_units && systemctl daemon-reload && systemctl enable --now possessio-cf-origin.timer >/dev/null \
      || echo "cloudflare: aviso: não consegui ligar o timer diário" >&2
  else
    echo "cloudflare: aviso: sem systemd; rode '$HERE/cloudflare.sh origin-proof renew' uma vez por dia (cron)" >&2
  fi
  echo "cloudflare: prova de origem ligada na Cloudflare."
  echo "  próximo passo: na console, Proteção na frente > prova de origem = Só registrar; aplique o apps.env;"
  echo "  sem linhas 'possessio-edge unproven' por um dia (sudo journalctl CONTAINER_TAG=possessio-edge --since -1d | grep unproven), passe para require."
}

renew() {
  need_root
  [ -f "$ENVF" ] || { echo "cloudflare: sem $ENVF; nada a renovar"; return 0; }
  [ -x "$HELPER" ] || die "possessio-cfban ausente em $HELPER"
  if rotate; then
    wait_ready || true
    return 0
  fi
  # Nada a renovar: limpa o certificado antigo (só quando todos os nomes já estão no atual).
  before=$(cksum <"$TRUST" 2>/dev/null)
  origin prune || true
  after=$(cksum <"$TRUST" 2>/dev/null)
  [ "$before" = "$after" ] || restart_edge
  origin status >"$STATUS.tmp" 2>&1; mv -f "$STATUS.tmp" "$STATUS"; chmod 0644 "$STATUS"
}

off() {
  need_root
  [ -f "$ENVF" ] || die "sem $ENVF"
  if edge_checks; then die "a borda ainda confere o certificado ($(edge_mode)); passe POSSESSIO_EDGE_ORIGIN_PROOF=off no apps.env e aplique antes"; fi
  origin off || die "não consegui soltar os nomes na Cloudflare"
  if [ -d /run/systemd/system ]; then
    systemctl disable --now possessio-cf-origin.timer >/dev/null 2>&1
    rm -f "$SYSTEMD/possessio-cf-origin.service" "$SYSTEMD/possessio-cf-origin.timer"; systemctl daemon-reload
  fi
  echo "cloudflare: prova de origem desligada; a CA continua em $TRUST até a próxima ativação (inofensiva com a borda em off)"
}

# Subdomínio isca (S-0066, BK-TRAP03..TRAP05). A borda primeiro (apps.sh apply com POSSESSIO_EDGE_TRAP_HOST), o
# registro depois: sem o host virtual da isca, o nome cairia na borda sem destino. O registro é o único DNS que a
# integração cria, e só o que leva a marca possessio:trap é trocado ou apagado.
trapcmd() { sub=$1; shift; "$HELPER" trap "$sub" -env "$TRAP_ENV" -token "$TRAP_TOKEN" "$@"; }
trap_status_file() { trapcmd status >"$TRAP_STATUS.tmp" 2>&1; rc=$?; mv -f "$TRAP_STATUS.tmp" "$TRAP_STATUS"; chmod 0644 "$TRAP_STATUS"; return "$rc"; }

trap_apply() {
  need_root
  f=$1 yes=$2
  install_helper
  "$HELPER" trap check -env "$f" -apps "$CONF/apps.env" || die "$f inválido ou a borda ainda não serve a isca (veja acima)" 2
  [ -s "$TRAP_TOKEN" ] || die "sem token da isca: sudo $HERE/cloudflare.sh token trap (Zone · DNS · Edit, só esta zona)"
  echo "== o que muda em $TRAP_ENV"
  if [ -f "$TRAP_ENV" ]; then diff -u "$TRAP_ENV" "$f" || true; else echo "(primeiro arquivo)"; fi
  if [ "$yes" != 1 ]; then
    printf 'aplicar (cria ou corrige um registro DNS na Cloudflare)? [s/N] ' >&2; read -r a </dev/tty || a=n
    case "$a" in s|S|y|Y) ;; *) die "nada mudou" ;; esac
  fi
  # Nome trocado: apaga antes o registro do nome antigo (só o nosso), com o arquivo antigo.
  if [ -f "$TRAP_ENV" ] && ! cmp -s "$TRAP_ENV" "$f"; then
    old=$(sed -n 's/^POSSESSIO_TRAP_HOST=//p' "$TRAP_ENV"); new=$(sed -n 's/^POSSESSIO_TRAP_HOST=//p' "$f")
    if [ -n "$old" ] && [ "$old" != "$new" ]; then trapcmd off || die "não consegui apagar o registro de $old; nada mudou"; fi
    cp -p "$TRAP_ENV" "$TRAP_ENV.prev" || die "não consegui guardar $TRAP_ENV.prev"
  fi
  if [ -f "$TRAP_ENV" ]; then cat "$f" >"$TRAP_ENV" || die "não consegui gravar $TRAP_ENV"; else install -m 0644 "$f" "$TRAP_ENV" || die "não consegui gravar $TRAP_ENV"; fi
  trapcmd apply -apps "$CONF/apps.env" || die "a Cloudflare não aceitou o registro; veja acima"
  trap_status_file || echo "cloudflare: aviso: o registro ainda não aparece como pronto; confira com: sudo $HERE/cloudflare.sh trap status" >&2
  grep -qx 'POSSESSIO_BAN_TRAP=on' "$CONF/ban.env" 2>/dev/null \
    || echo "cloudflare: aviso: a isca atende, mas o IP de quem chega nela não vai para a Cloudflare: ligue a isca em Bloqueio de atacantes (POSSESSIO_BAN_TRAP=on) e aplique o ban.env"
  echo "cloudflare: subdomínio isca ligado. Nenhuma página deve apontar para ele."
}

trap_off() {
  need_root
  [ -f "$TRAP_ENV" ] || die "sem $TRAP_ENV"
  trapcmd off || die "não consegui apagar o registro na Cloudflare"
  trap_status_file || true
  echo "cloudflare: registro da isca apagado; tire POSSESSIO_EDGE_TRAP_HOST do apps.env e POSSESSIO_BAN_TRAP do ban.env"
}

cmd=${1:-}
case "$cmd" in
  check) [ $# -ge 2 ] || usage; [ -x "$HELPER" ] || die "possessio-cfban ausente em $HELPER"; "$HELPER" origin check -env "$2" -trust "$TRUST" ;;
  token)
    case "${2:-}" in
      origin-proof) need_root; write_token "$TOKEN" ;;
      trap) need_root; write_token "$TRAP_TOKEN" ;;
      *) usage ;;
    esac ;;
  trap)
    case "${2:-}" in
      apply) [ $# -ge 3 ] || usage; y=0; [ "${4:-}" = --yes ] && y=1; trap_apply "$3" "$y" ;;
      status) need_root; [ -f "$TRAP_ENV" ] || die "sem $TRAP_ENV"; trap_status_file; cat "$TRAP_STATUS" ;;
      off) trap_off ;;
      suggest) [ -x "$HELPER" ] || die "possessio-cfban ausente em $HELPER"; shift 2
        "$HELPER" trap suggest -apps "$CONF/apps.env" -env "$TRAP_ENV" -ban "$CONF/ban.env" -token "$TRAP_TOKEN" "$@" ;;
      *) usage ;;
    esac ;;
  origin-proof)
    case "${2:-}" in
      apply) [ $# -ge 3 ] || usage; y=0; [ "${4:-}" = --yes ] && y=1; apply "$3" "$y" ;;
      status) need_root; origin status ;;
      renew) renew ;;
      off) off ;;
      *) usage ;;
    esac ;;
  *) usage ;;
esac
