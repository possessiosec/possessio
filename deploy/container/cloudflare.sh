#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Integração com a Cloudflare por etapas (S-0052, spec/suite/cloudflare.md). Esta versão faz a etapa 3, prova de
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
RESTART=${POSSESSIO_EDGE_RESTART:-$BUNDLE/deploy/hardening/compose/start.sh --force-recreate envoy}

die() { echo "cloudflare: $1" >&2; exit "${2:-1}"; }
usage() { sed -n '10,17p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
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

cmd=${1:-}
case "$cmd" in
  check) [ $# -ge 2 ] || usage; [ -x "$HELPER" ] || die "possessio-cfban ausente em $HELPER"; "$HELPER" origin check -env "$2" -trust "$TRUST" ;;
  token) [ "${2:-}" = origin-proof ] || usage; need_root; write_token "$TOKEN" ;;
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
