#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# S-0068 BK-SUP13..SUP15, ST-1046: support-spool.sh copia a saída dos contêineres para a pasta que a console lê, com um
# Docker falso. Sem rede, sem root, sem Docker.
. "$(dirname "$0")/../../hardening/test/lib.sh"
C="$H_ROOT/deploy/container"
T=$(mktemp -d "${TMPDIR:-/tmp}/possessio-spool.XXXXXX")
mkdir -p "$T/bin" "$T/sd"
cat >"$T/bin/docker" <<'EOF'
#!/bin/sh
echo "$*" >>"$STUB_LOG"
case "$1" in
  ps)
    case "$*" in
      *possessio.component*Label*) printf 'possessio-gate-1 gate\npossessio-waf-1 waf\npossessio-x-1 ../../etc\n' ;;
      *possessio.component*) printf 'possessio-gate-1 status="Restarting (1) 5 seconds ago" image=gate@sha256:1\n' ;;
      *name=*) printf 'loja-web status="Up 3 days" image=loja\n' ;;
    esac ;;
  logs) i=0; while [ $i -lt 200 ]; do echo "2026-12-12T23:00:00.000000000Z linha $i de $5"; i=$((i + 1)); done ;;
esac
EOF
chmod +x "$T/bin/docker"
export STUB_LOG="$T/calls.log"
spool() { H_OUT=$(env PATH="$T/bin:$PATH" POSSESSIO_SUPPORT_TEST=1 POSSESSIO_HOST_ENV="$T/host.env" POSSESSIO_SYSTEMD_DIR="$T/sd" \
  POSSESSIO_SUPPORT_MAX_BYTES=2048 STUB_LOG="$STUB_LOG" "${SH:-sh}" "$C/support-spool.sh" "$@" 2>&1); H_RC=$?; }

printf 'POSSESSIO_RUNTIME=docker\nPOSSESSIO_DATA_DIR=%s\nPOSSESSIO_SUPPORT_CONTAINERS="loja-web"\n' "$T/data" >"$T/host.env"
spool run; h_expect "run copia a saída dos contêineres" 0
S="$T/data/support-spool"
[ -f "$S/gate.log" ] && [ -f "$S/waf.log" ] && [ -f "$S/aplicacao-loja-web.log" ] && h_pass "um arquivo por componente e pela aplicação" || h_failed "arquivos" "$(ls -la "$S")"
[ -f "$S/_.._etc.log" ] && [ ! -e "$T/etc.log" ] && [ ! -e "$T/data/etc.log" ] &&
  h_pass "rótulo com ../ vira nome de arquivo dentro da pasta" || h_failed "nome inseguro" "$(ls -la "$S")"
[ "$(wc -c <"$S/gate.log")" -le 2048 ] && grep -q 'linha 199' "$S/gate.log" && h_pass "guarda só o fim, até o limite" || h_failed "limite" "$(wc -c <"$S/gate.log")"
grep -q 'logs --timestamps --since 168h possessio-gate-1' "$STUB_LOG" && h_pass "últimos 7 dias, com hora em cada linha" || h_failed "since" "$(cat "$STUB_LOG")"
grep -q 'status="Restarting' "$S/estado-conteineres.log" && grep -q '^20[0-9-]*T[0-9:]*Z ' "$S/estado-conteineres.log" && h_pass "estado dos contêineres com hora (reinício em laço visível)" || h_failed "estado" "$(cat "$S/estado-conteineres.log")"
[ "$(stat -c %a "$S" 2>/dev/null || stat -f %Lp "$S")" = 750 ] && [ "$(stat -c %a "$S/gate.log" 2>/dev/null || stat -f %Lp "$S/gate.log")" = 640 ] && h_pass "pasta 0750 e arquivos 0640" || h_failed "modos"
[ -z "$(find "$S" -name '.*.tmp')" ] && h_pass "sem temporários deixados para trás" || h_failed "temporários"

POSSESSIO_SUPPORT_SINCE='1h;id' spool run; h_expect "período inválido é erro de uso" 2 "inválido"
POSSESSIO_RUNTIME=lxc spool run; h_expect "runtime fora da lista recusado" 1 "inválido"

spool enable; h_expect "enable escreve as unidades" 0
grep -q "^ExecStart=$C/support-spool.sh run$" "$T/sd/possessio-support-spool.service" && grep -q '^OnUnitActiveSec=5min$' "$T/sd/possessio-support-spool.timer" &&
  h_pass "timer a cada 5 minutos (BK-SUP14)" || h_failed "unidades"
spool disable; h_expect "disable" 0
[ ! -e "$T/sd/possessio-support-spool.timer" ] && [ -d "$S" ] && h_pass "disable remove o timer e mantém a pasta" || h_failed "disable"
spool; h_expect "sem comando é erro de uso" 2

rm -rf "$T"
printf '%s: %d/%d\n' "$(basename "$0")" $((H_COUNT - H_FAILS)) "$H_COUNT"
[ "$H_FAILS" -eq 0 ]
