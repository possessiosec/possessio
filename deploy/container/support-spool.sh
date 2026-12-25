#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Pacote de suporte (S-0068, BK-SUP13..SUP15): copia a saída de cada contêiner do Possessio (borda, WAF, gate, salto,
# coletor, console...) para uma pasta que a console lê só para leitura. A console não fala com o Docker nem com o
# Podman (sem socket, de propósito); quem lê os logs dos contêineres é este script, como root, no servidor.
#
#   sudo support-spool.sh run        copia uma vez (últimos 7 dias, até 4 MiB por contêiner)
#   sudo support-spool.sh enable     instala o timer do systemd (a cada 5 minutos) e copia uma vez
#   sudo support-spool.sh disable    remove o timer (a pasta fica)
#
# Contêineres: os que têm o rótulo possessio.component e, opcionalmente, os da aplicação protegida listados em
# POSSESSIO_SUPPORT_CONTAINERS (nomes separados por espaço) no /etc/possessio/host.env. Nada é redigido aqui: a
# console remove segredos e troca dados pessoais por pseudônimos antes de compactar; a pasta é 0750 root:65532.
# Saída: 0 ok; 1 falha; 2 uso.
set -u
HOST_ENV=${POSSESSIO_HOST_ENV:-/etc/possessio/host.env}
SYSTEMD=${POSSESSIO_SYSTEMD_DIR:-/etc/systemd/system}
SINCE=${POSSESSIO_SUPPORT_SINCE:-168h}
MAX=${POSSESSIO_SUPPORT_MAX_BYTES:-4194304}
HERE=$(cd "$(dirname "$0")" && pwd)

die() { echo "support-spool: $1" >&2; exit "${2:-1}"; }
usage() { sed -n '8,10p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
need_root() { [ "$(id -u)" = 0 ] || [ -n "${POSSESSIO_SUPPORT_TEST:-}" ] || die "rode como root (sudo)"; }

# Lê uma chave do host.env sem executar nada dele.
host_key() {
  [ -r "$HOST_ENV" ] || return 0
  sed -n "s/^$1=//p" "$HOST_ENV" | tail -1 | tr -d '"'"'"
}

RUNTIME=${POSSESSIO_RUNTIME:-$(host_key POSSESSIO_RUNTIME)}
[ -n "$RUNTIME" ] || RUNTIME=docker
case "$RUNTIME" in docker|podman) ;; *) die "POSSESSIO_RUNTIME inválido: $RUNTIME" ;; esac
DATA=${POSSESSIO_DATA_DIR:-$(host_key POSSESSIO_DATA_DIR)}
[ -n "$DATA" ] || DATA=/srv/possessio
SPOOL=${POSSESSIO_SUPPORT_SPOOL:-$DATA/support-spool}
EXTRA=${POSSESSIO_SUPPORT_CONTAINERS:-$(host_key POSSESSIO_SUPPORT_CONTAINERS)}
case "$SINCE" in *[!0-9hm]*|'') die "POSSESSIO_SUPPORT_SINCE inválido: $SINCE" 2 ;; esac
case "$MAX" in *[!0-9]*|'') die "POSSESSIO_SUPPORT_MAX_BYTES inválido: $MAX" 2 ;; esac

# Nome de arquivo seguro a partir do componente ou do nome do contêiner.
safe() {
  n=$(printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '_' | sed 's/^\.*//' | cut -c1-60)
  printf '%s' "${n:-conteiner}"
}

copy_one() { # nome do contêiner, nome do arquivo
  tmp="$SPOOL/.$2.tmp"
  if "$RUNTIME" logs --timestamps --since "$SINCE" "$1" 2>&1 | tail -c "$MAX" >"$tmp"; then
    chmod 0640 "$tmp" && mv -f "$tmp" "$SPOOL/$2.log"
  else
    rm -f "$tmp"; echo "support-spool: aviso: sem logs de $1" >&2
  fi
}

# Cadastro de aparelhos para a tela Aparelhos da console (BK-CO38): quantos em cada estado e as últimas mudanças, com o
# id do aparelho (aleatório). Nunca o usuário, a chave nem o certificado. Consulta fixa, só leitura, como o start.sh.
registry_lines() { # registry_lines <contêiner do PostgreSQL>
  pg() { "$RUNTIME" exec "$1" psql -X -At -v ON_ERROR_STOP=1 -U postgres -d possessio -c "BEGIN READ ONLY; SET LOCAL statement_timeout = '5s'; $2" 2>/dev/null | grep "^$3 "; }
  pg "$1" "SELECT 'devices state=' || state || ' count=' || count(*) || ' new_7d=' || count(*) FILTER (WHERE created_at > now() - interval '7 days') FROM possessio_devices GROUP BY state;" devices
  pg "$1" "SELECT 'device_event at=' || to_char(at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') || ' action=' || action || ' device=' || coalesce(device_id, '-') FROM (SELECT at, action, device_id, id FROM possessio_audit ORDER BY id DESC LIMIT 100) t ORDER BY id DESC;" device_event
  return 0
}

do_run() {
  need_root
  command -v "$RUNTIME" >/dev/null 2>&1 || die "$RUNTIME não encontrado"
  mkdir -p "$SPOOL" || die "não criou $SPOOL"
  chmod 0750 "$SPOOL"; chown 0:65532 "$SPOOL" 2>/dev/null || true
  now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  list=$("$RUNTIME" ps -a --filter label=possessio.component --format '{{.Names}} {{.Label "possessio.component"}}') || die "$RUNTIME ps falhou"
  seen=" "
  state="$SPOOL/.estado.tmp"
  : >"$state"
  echo "$list" | while read -r name comp; do
    [ -n "$name" ] || continue
    f=$(safe "${comp:-$name}")
    case "$seen" in *" $f "*) f=$(safe "$name") ;; esac
    seen="$seen$f "
    copy_one "$name" "$f"
  done
  for name in $EXTRA; do
    copy_one "$name" "aplicacao-$(safe "$name")"
  done
  # Estado de cada contêiner (reinícios em laço, saídas com erro, saúde) numa linha com hora, para o período da console.
  "$RUNTIME" ps -a --filter label=possessio.component --format '{{.Names}} status="{{.Status}}" image={{.Image}}' 2>/dev/null |
    while IFS= read -r l; do printf '%s %s\n' "$now" "$l"; done >>"$state"
  for name in $EXTRA; do
    "$RUNTIME" ps -a --filter "name=^${name}\$" --format '{{.Names}} status="{{.Status}}" image={{.Image}}' 2>/dev/null |
      while IFS= read -r l; do printf '%s %s\n' "$now" "$l"; done >>"$state"
  done
  chmod 0640 "$state" && mv -f "$state" "$SPOOL/estado-conteineres.log"
  # Aparelhos: só com o possessio-enroll no ar (devices.sh setup). Banco fora do ar deixa a cópia anterior, com a hora dela.
  pgc=$(echo "$list" | awk '$2 == "postgres" { print $1; exit }')
  if echo "$list" | awk '$2 == "enroll" { f = 1 } END { exit !f }' && [ -n "$pgc" ] && "$RUNTIME" exec "$pgc" pg_isready -q -d possessio >/dev/null 2>&1; then
    { echo "$now registry read"; registry_lines "$pgc" | while IFS= read -r l; do printf '%s %s\n' "$now" "$l"; done; } >"$SPOOL/.aparelhos.tmp"
    chmod 0640 "$SPOOL/.aparelhos.tmp" && mv -f "$SPOOL/.aparelhos.tmp" "$SPOOL/aparelhos.log"
  fi
  # Validade dos certificados para a tela PKI da console (BK-CO37): nome e data, nunca caminho nem chave.
  if sh "$HERE/certs.sh" list >"$SPOOL/.certificados.tmp" 2>/dev/null; then
    chmod 0640 "$SPOOL/.certificados.tmp" && mv -f "$SPOOL/.certificados.tmp" "$SPOOL/certificados.log"
  else rm -f "$SPOOL/.certificados.tmp"; fi
  # Contêineres que sumiram não deixam arquivo velho para trás como se fosse atual: mais de 8 dias sem cópia sai.
  find "$SPOOL" -maxdepth 1 -type f -name '*.log' -mtime +8 -exec rm -f {} + 2>/dev/null
  chown 0:65532 "$SPOOL"/*.log 2>/dev/null || true
}

do_enable() {
  need_root
  [ -d /run/systemd/system ] || [ -n "${POSSESSIO_SUPPORT_TEST:-}" ] || die "sem systemd: agende \"$HERE/support-spool.sh run\" a cada 5 min por outro meio"
  cat >"$SYSTEMD/possessio-support-spool.service" <<UNIT
# possessio (S-0068): copia a saída dos contêineres para o pacote de suporte da console
[Unit]
Description=Possessio: copia os logs dos contêineres para o pacote de suporte

[Service]
Type=oneshot
Environment=POSSESSIO_HOST_ENV=$HOST_ENV
ExecStart=$HERE/support-spool.sh run
Nice=10
IOSchedulingClass=idle
UNIT
  cat >"$SYSTEMD/possessio-support-spool.timer" <<'UNIT'
# possessio (S-0068): a cada 5 minutos
[Unit]
Description=Possessio: logs dos contêineres para o pacote de suporte, a cada 5 minutos

[Timer]
OnBootSec=2min
OnUnitActiveSec=5min
RandomizedDelaySec=30s

[Install]
WantedBy=timers.target
UNIT
  [ -n "${POSSESSIO_SUPPORT_TEST:-}" ] && return 0
  if ! systemctl daemon-reload || ! systemctl enable --now possessio-support-spool.timer >/dev/null; then die "systemctl falhou"; fi
  do_run
}

do_disable() {
  need_root
  sd=0; [ -d /run/systemd/system ] && [ -z "${POSSESSIO_SUPPORT_TEST:-}" ] && sd=1
  if [ "$sd" = 1 ]; then systemctl disable --now possessio-support-spool.timer >/dev/null 2>&1; fi
  rm -f "$SYSTEMD/possessio-support-spool.timer" "$SYSTEMD/possessio-support-spool.service"
  if [ "$sd" = 1 ]; then systemctl daemon-reload 2>/dev/null; fi
  return 0
}

case "${1:-}" in
  run) do_run ;;
  enable) do_enable ;;
  disable) do_disable ;;
  *) usage ;;
esac
