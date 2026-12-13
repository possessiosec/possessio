#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Fornecedor na frente da borda (CDN, DDoS e primeiro WAF), opcional; a Cloudflare primeiro. A lista oficial de
# endereços do fornecedor decide quem pode conectar na borda e em quem o X-Forwarded-For é acreditado, quais
# endereços nunca são bloqueados e o realip do nginx. Este script a mantém atualizada no servidor e, quando ela
# muda, gera de novo o que depende dela. Liga-se escolhendo "Pela Cloudflare" na console (apps.env).
#
#   sudo provider.sh update [--force]   busca a lista, confere e, se mudou, atualiza borda, fail2ban e nginx
#   provider.sh status                  a lista em uso e a última atualização
#   sudo provider.sh timer on|off       atualização diária (o apps.sh apply liga sozinho com a Cloudflare)
#
# Lista que remove mais da metade das faixas fica retida (saída 3) até alguém olhar e rodar com --force.
# Saída: 0 ok; 1 falha (a lista anterior continua); 2 uso; 3 lista retida.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck disable=SC2034  # usado por lib/cfban.sh
BUNDLE=$(cd "$HERE/../.." && pwd)
CONF=${POSSESSIO_CONFIG_DIR:-/etc/possessio}
SYSTEMD=${POSSESSIO_SYSTEMD_DIR:-/etc/systemd/system}
HELPER=${POSSESSIO_CFBAN:-/usr/local/libexec/possessio/possessio-cfban}
LIST=$CONF/providers/cloudflare-ips.txt
STATUS=$CONF/providers/status

die() { echo "provider: $1" >&2; exit "${2:-1}"; }
usage() { sed -n '10,12p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
need_root() { [ "$(id -u)" = 0 ] || die "rode como root (sudo)"; }
# shellcheck disable=SC1091  # lib/cfban.sh: install_helper
. "$HERE/lib/cfban.sh"

behind_cf() { grep -qx 'POSSESSIO_EDGE_CLIENT_IP=cloudflare' "$CONF/apps.env" 2>/dev/null; }

record() { # status em uma linha, lido pela console
  printf 'provider=cloudflare checked=%s result=%s list=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$LIST" >"$STATUS.tmp" \
    && chmod 0644 "$STATUS.tmp" && mv -f "$STATUS.tmp" "$STATUS"
}

update() {
  need_root
  install_helper
  if ! { mkdir -p "$CONF/providers" && chmod 0755 "$CONF/providers"; }; then die "mkdir $CONF/providers"; fi
  out=$("$HELPER" ranges update -provider cloudflare -out "$LIST" "$@" 2>&1); rc=$?
  printf '%s\n' "$out"
  case "$rc" in
    0) ;;
    3) record held; die "lista nova retida; confira em https://www.cloudflare.com/ips/ e rode: sudo $HERE/provider.sh update --force" 3 ;;
    *) record failed; die "não consegui atualizar; a lista anterior continua" ;;
  esac
  case "$out" in *": unchanged ("*) record unchanged; return 0 ;; esac
  record changed
  # A lista mudou: tudo o que depende dela é gerado de novo.
  if behind_cf; then sh "$HERE/apps.sh" refresh "$CONF/apps.env" || die "a borda não aceitou a lista nova (a anterior continua)"; fi
  if [ -f "$CONF/ban.env" ] && grep -q '^POSSESSIO_BAN_' "$CONF/ban.env"; then
    sh "$HERE/ban.sh" apply "$CONF/ban.env" --yes || die "fail2ban não aceitou a lista nova (a anterior voltou)"
    if command -v nginx >/dev/null 2>&1 && [ -f "$CONF/nginx/realip.conf" ]; then
      if nginx -t >/dev/null 2>&1; then
        { systemctl reload nginx 2>/dev/null || nginx -s reload; } && echo "provider: nginx recarregado com o realip novo"
      else
        echo "provider: aviso: nginx -t falhou; recarregue o nginx à mão depois de corrigir" >&2
      fi
    fi
  fi
}

status() {
  if [ -s "$LIST" ]; then echo "lista atualizada: $LIST ($(grep -cv '^#' "$LIST") faixas)"; else echo "lista do pacote: $HERE/lib/cloudflare-ips.txt (nunca atualizada aqui)"; fi
  if [ -s "$STATUS" ]; then cat "$STATUS"; fi
  if behind_cf; then echo "borda: pela Cloudflare"; else echo "borda: sem fornecedor na frente"; fi
}

timer() {
  need_root
  [ -d /run/systemd/system ] || die "sem systemd: agende '$HERE/provider.sh update' uma vez por dia no cron"
  case "$1" in
    on)
      cat >"$SYSTEMD/possessio-provider.service" <<UNIT
# possessio: atualiza a lista de endereços do fornecedor na frente da borda
[Unit]
Description=Possessio: lista de endereços do fornecedor (Cloudflare)
After=network-online.target
[Service]
Type=oneshot
ExecStart=$HERE/provider.sh update
UNIT
      cat >"$SYSTEMD/possessio-provider.timer" <<'UNIT'
# possessio: uma vez por dia
[Unit]
Description=Possessio: lista de endereços do fornecedor, diária
[Timer]
OnCalendar=daily
RandomizedDelaySec=2h
Persistent=true
[Install]
WantedBy=timers.target
UNIT
      if ! { systemctl daemon-reload && systemctl enable --now possessio-provider.timer >/dev/null; }; then die "não consegui ligar o timer"; fi ;;
    off)
      systemctl disable --now possessio-provider.timer >/dev/null 2>&1
      rm -f "$SYSTEMD/possessio-provider.service" "$SYSTEMD/possessio-provider.timer"; systemctl daemon-reload ;;
    *) usage ;;
  esac
}

case "${1:-}" in
  update) shift; case "${1:-}" in --force) update -force ;; '') update ;; *) usage ;; esac ;;
  status) status ;;
  timer) timer "${2:-}" ;;
  *) usage ;;
esac
