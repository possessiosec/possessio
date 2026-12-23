#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Bloqueio de atacantes (S-0052): fail2ban no servidor e, se ligado, a mesma decisão na Cloudflare. Um arquivo só,
# ban.env, diz o que o fail2ban vigia (recusas do WAF na borda, ModSecurity de um nginx, jails que já existem) e o que
# um ban faz (bloqueio local, bloqueio na Cloudflare). A console prepara o ban.env; quem aplica é um admin, aqui.
# O token da Cloudflare nunca passa pela console nem pelo ban.env: fica em /etc/possessio/secrets/cloudflare.token.
# Onde vale o ban na Cloudflare (BK-BAN33): POSSESSIO_BAN_CF_SCOPE=hosts (padrão de um ban.env novo) bloqueia só nos
# nomes de POSSESSIO_BAN_CF_HOSTS, com uma regra personalizada do WAF da zona; zone, ou um ban.env antigo sem a chave,
# bloqueia em todos os nomes da zona (regra de acesso por IP), como antes.
#
#   ban.sh check ARQ               confere o arquivo
#   sudo ban.sh token              grava o token (lido sem eco da entrada; nunca aparece em tela, argumento ou log)
#   sudo ban.sh apply ARQ [--yes]  mostra a diferença, confere token e fail2ban, guarda a anterior (.prev), instala,
#                                  reinicia cada jail tocada e confere que cada uma tem a ação da Cloudflare
#   sudo ban.sh sync               reconcilia Cloudflare e fail2ban (o timer roda a cada 15 min)
#   sudo ban.sh test JAIL          teste 0 -> 1 -> 0 com 192.0.2.10 (endereço de documentação)
#
# O auxiliar possessio-cfban sai da imagem assinada da console (release.env); POSSESSIO_CFBAN troca o caminho.
# Saída: 0 ok; 1 falha; 2 uso ou arquivo inválido.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck disable=SC2034  # usado por lib/cfban.sh
BUNDLE=$(cd "$HERE/../.." && pwd)
CONF=${POSSESSIO_CONFIG_DIR:-/etc/possessio}
F2B=${POSSESSIO_FAIL2BAN_DIR:-/etc/fail2ban}
SYSTEMD=${POSSESSIO_SYSTEMD_DIR:-/etc/systemd/system}
HELPER=${POSSESSIO_CFBAN:-/usr/local/libexec/possessio/possessio-cfban}
TOKEN=$CONF/secrets/cloudflare.token
TEST_IP=192.0.2.10

die() { echo "ban: $1" >&2; exit "${2:-1}"; }
usage() { sed -n '13,19p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
need_root() { [ "$(id -u)" = 0 ] || die "rode como root (sudo)"; }

# shellcheck disable=SC1091  # lib/cfban.sh: install_helper, write_token
. "$HERE/lib/cfban.sh"

check_file() { "$HELPER" check "$1" >/dev/null || die "$1 inválido (veja acima)" 2; }

# Arquivos que o ban.env gera, relativos a /.
FILES="etc/fail2ban/filter.d/possessio-edge.conf etc/fail2ban/filter.d/possessio-modsecurity.conf
etc/fail2ban/filter.d/possessio-trap.conf
etc/fail2ban/action.d/possessio-cloudflare.conf etc/fail2ban/jail.d/possessio.local
etc/fail2ban/jail.d/zzz-possessio-cloudflare.local etc/possessio/nginx/realip.conf"
dest() { # caminho real de um item de FILES (testes trocam /etc/fail2ban e /etc/possessio)
  case "$1" in
    etc/fail2ban/*) printf '%s/%s' "$F2B" "${1#etc/fail2ban/}" ;;
    etc/possessio/*) printf '%s/%s' "$CONF" "${1#etc/possessio/}" ;;
  esac
}

cf_on() { grep -qx 'POSSESSIO_BAN_CF=on' "$1" 2>/dev/null; }
# Escopo do ban na Cloudflare (BK-BAN33): hosts só com a chave explícita; sem ela, zona inteira (ban.env antigo).
cf_hosts() { grep -qx 'POSSESSIO_BAN_CF_SCOPE=hosts' "$1" 2>/dev/null; }
cf_scope_lines() { grep -E '^POSSESSIO_BAN_CF_(SCOPE|HOSTS)=' "$1" 2>/dev/null; }

restore_prev() {
  for f in $FILES; do
    d=$(dest "$f")
    if [ -f "$d.prev" ]; then cp -p "$d.prev" "$d"; elif [ -f "$d.new-file" ]; then rm -f "$d"; fi
    rm -f "$d.new-file"
  done
  if [ -f "$CONF/ban.env.prev" ]; then cat "$CONF/ban.env.prev" >"$CONF/ban.env"; fi
}

timer_units() {
  cat >"$SYSTEMD/possessio-ban-sync.service" <<UNIT
# possessio (S-0052): reconcilia as regras da Cloudflare com os bans do fail2ban
[Unit]
Description=Possessio: reconcilia Cloudflare e fail2ban
After=fail2ban.service
[Service]
Type=oneshot
ExecStart=$HERE/ban.sh sync
UNIT
  cat >"$SYSTEMD/possessio-ban-sync.timer" <<'UNIT'
# possessio (S-0052): a cada 15 minutos
[Unit]
Description=Possessio: reconcilia Cloudflare e fail2ban a cada 15 minutos
[Timer]
OnBootSec=5min
OnUnitActiveSec=15min
[Install]
WantedBy=timers.target
UNIT
}

# Jails ativas, uma por linha, lidas uma vez da linha "Jail list:" do fail2ban-client status. Perguntar o status de
# uma jail desligada (possessio-modsecurity, possessio-trap sem a isca) deixava "UnknownJailException" no log do
# fail2ban a cada apply (simulador de operador).
active_jails() {
  fail2ban-client status 2>/dev/null | sed -n 's/^.*Jail list:[[:space:]]*//p' | tr ',' '\n' | tr -d ' \t'
}

restart_jails() { # reload simples não soma ação nova a uma jail ativa (fail2ban 1.0.2): reinicia cada uma ativa
  on=$(active_jails)
  for j in "$@"; do
    printf '%s\n' "$on" | grep -qx -- "$j" || continue
    fail2ban-client reload --restart "$j" >/dev/null || echo "ban: aviso: reload --restart $j falhou" >&2
  done
}

apply() {
  need_root
  file=$1 yes=$2
  command -v fail2ban-client >/dev/null 2>&1 || die "fail2ban não está instalado (apt install fail2ban / dnf install fail2ban)"
  install_helper
  check_file "$file"
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/possessio-ban.XXXXXX") || die "mktemp"
  trap 'rm -rf "$tmp"' EXIT
  "$HELPER" render "$file" "$tmp" || die "não consegui gerar os arquivos"
  echo "== o que muda em $CONF/ban.env"
  if [ -f "$CONF/ban.env" ]; then diff -u "$CONF/ban.env" "$file" || true; else echo "(primeiro arquivo)"; fi
  # Jail que já existia e vai ganhar a ação: precisa estar ativa agora (nome errado não vira bloqueio que ninguém dispara).
  on=$(active_jails)
  for j in $("$HELPER" jails "$file"); do
    case "$j" in possessio-edge|possessio-modsecurity|possessio-trap) continue ;; esac
    printf '%s\n' "$on" | grep -qx -- "$j" || die "a jail $j não existe ou não está ativa neste fail2ban; nada mudou" 2
  done
  if cf_on "$file"; then
    [ -f "$TOKEN" ] || die "Cloudflare ligada e sem token: grave com sudo $HERE/ban.sh token"
    "$HELPER" verify -env "$file" -token "$TOKEN" || die "o token não passou na conferência; nada mudou"
  fi
  if [ "$yes" != 1 ]; then
    printf 'aplicar e reiniciar as jails tocadas? [s/N] ' >&2; read -r a </dev/tty || a=n
    case "$a" in s|S|y|Y) ;; *) die "nada mudou" ;; esac
  fi
  old_jails=""
  if [ -f "$CONF/ban.env" ]; then old_jails=$("$HELPER" jails "$CONF/ban.env" 2>/dev/null) || old_jails=""; fi
  new_jails=$("$HELPER" jails "$file")
  # Desligar a Cloudflare: tira antes as regras da integração (com o arquivo antigo, que tem a zona).
  if cf_on "$CONF/ban.env" && ! cf_on "$file"; then
    "$HELPER" purge -env "$CONF/ban.env" -token "$TOKEN" || die "não consegui tirar as regras da Cloudflare; nada mudou"
  fi
  # Mudou onde o ban vale (BK-BAN33): de só os nomes para a zona inteira, tira antes as regras personalizadas (com o
  # arquivo antigo); em qualquer mudança de escopo ou de nomes, reconcilia depois de aplicar, para os bans que o
  # fail2ban já tem irem para o lugar novo agora, não só no próximo timer.
  resync=0
  if cf_on "$CONF/ban.env" && cf_on "$file" && [ "$(cf_scope_lines "$CONF/ban.env")" != "$(cf_scope_lines "$file")" ]; then
    resync=1
    if cf_hosts "$CONF/ban.env" && ! cf_hosts "$file"; then
      "$HELPER" purge -env "$CONF/ban.env" -token "$TOKEN" || die "não consegui tirar as regras personalizadas da Cloudflare; nada mudou"
    fi
  fi
  mkdir -p "$CONF/nginx" "$F2B/jail.d" "$F2B/filter.d" "$F2B/action.d" || die "mkdir"
  for f in $FILES; do
    d=$(dest "$f")
    rm -f "$d.prev" "$d.new-file"
    if [ -f "$d" ]; then cp -p "$d" "$d.prev" || die "não consegui guardar $d.prev; nada mudou"; else : >"$d.new-file"; fi
  done
  if [ -f "$CONF/ban.env" ]; then cp -p "$CONF/ban.env" "$CONF/ban.env.prev"; fi
  ok=1
  for f in $FILES; do install -m 0644 "$tmp/$f" "$(dest "$f")" || ok=0; done
  # No mesmo inode: a console monta o arquivo só leitura e vê a versão nova sem reiniciar.
  if [ -f "$CONF/ban.env" ]; then cat "$file" >"$CONF/ban.env" || ok=0; else install -m 0644 "$file" "$CONF/ban.env" || ok=0; fi
  if [ "$ok" != 1 ] || ! fail2ban-client -t >"$tmp/t.log" 2>&1; then
    cat "$tmp/t.log" >&2
    restore_prev
    die "o fail2ban recusou a configuração; a anterior voltou"
  fi
  for f in $FILES; do rm -f "$(dest "$f").new-file"; done
  fail2ban-client reload >/dev/null || die "fail2ban-client reload falhou; a anterior está em *.prev"
  # shellcheck disable=SC2086  # listas de nomes validados pelo possessio-cfban (sem espaço)
  restart_jails possessio-edge possessio-modsecurity possessio-trap $old_jails $new_jails
  bad=0
  for j in $new_jails; do
    if ! fail2ban-client get "$j" actions 2>/dev/null | grep -q possessio-cloudflare; then
      echo "ban: a jail $j não ficou com a ação da Cloudflare (ela existe? está ativa?)" >&2; bad=1
    fi
  done
  if cf_on "$file"; then
    if [ -d /run/systemd/system ]; then timer_units && systemctl daemon-reload && systemctl enable --now possessio-ban-sync.timer >/dev/null
    else echo "ban: aviso: sem systemd; agende \"$HERE/ban.sh sync\" a cada 15 min por outro meio" >&2; fi
  elif [ -f "$SYSTEMD/possessio-ban-sync.timer" ] && [ -d /run/systemd/system ]; then
    systemctl disable --now possessio-ban-sync.timer >/dev/null 2>&1
    rm -f "$SYSTEMD/possessio-ban-sync.timer" "$SYSTEMD/possessio-ban-sync.service"
    systemctl daemon-reload 2>/dev/null
  fi
  if [ "$resync" = 1 ]; then sync_all || echo "ban: aviso: a reconciliação depois da mudança de escopo falhou; o timer tenta de novo em 15 min" >&2; fi
  [ "$bad" = 0 ] || die "aplicado, mas confira as jails acima"
  echo "ban: aplicado; anterior em *.prev. Inclua $CONF/nginx/realip.conf no nginx da frente, se houver."
  cf_on "$file" && echo "ban: confira de ponta a ponta com: sudo $HERE/ban.sh test <jail>"
  return 0
}

token() {
  need_root
  write_token "$TOKEN"
  if [ -f "$CONF/ban.env" ] && cf_on "$CONF/ban.env"; then "$HELPER" verify -env "$CONF/ban.env" -token "$TOKEN"; fi
}

sync_all() {
  need_root
  cf_on "$CONF/ban.env" || { echo "ban: Cloudflare desligada; nada a reconciliar"; return 0; }
  st=0
  for j in $("$HELPER" jails "$CONF/ban.env"); do
    # Jail que não responde: não mexe (sem a lista, tudo pareceria órfão).
    if ! list=$(fail2ban-client get "$j" banip 2>/dev/null); then echo "ban: $j não respondeu; pulada" >&2; continue; fi
    printf '%s\n' "$list" | "$HELPER" sync -env "$CONF/ban.env" -token "$TOKEN" -jail "$j" || st=1
  done
  return "$st"
}

count() { "$HELPER" list -env "$CONF/ban.env" -token "$TOKEN" -jail "$1" | grep -c "^$TEST_IP	" ; }

selftest() {
  need_root
  j=$1
  cf_on "$CONF/ban.env" || die "Cloudflare desligada em $CONF/ban.env"
  "$HELPER" jails "$CONF/ban.env" | grep -qx "$j" || die "$j não tem a ação da Cloudflare em $CONF/ban.env"
  a=$(count "$j"); echo "antes:  $a regra(s) para $TEST_IP"
  fail2ban-client set "$j" banip "$TEST_IP" >/dev/null || die "banip falhou"
  sleep 6; b=$(count "$j"); echo "banido: $b regra(s)"
  fail2ban-client set "$j" unbanip "$TEST_IP" >/dev/null || die "unbanip falhou"
  sleep 6; c=$(count "$j"); echo "depois: $c regra(s)"
  # O recidive conta o ban de teste e baniria o endereço por dias.
  if active_jails | grep -qx recidive; then fail2ban-client set recidive unbanip "$TEST_IP" >/dev/null 2>&1; fi
  [ "$a" = 0 ] && [ "$b" = 1 ] && [ "$c" = 0 ] || die "esperado 0 -> 1 -> 0"
  echo "ban: teste 0 -> 1 -> 0 ok na jail $j"
}

cmd=${1:-}
case "$cmd" in
  check) [ $# -ge 2 ] || usage; [ -x "$HELPER" ] || die "possessio-cfban ausente em $HELPER (sudo ban.sh apply instala)"; check_file "$2"; "$HELPER" check "$2" ;;
  apply) [ $# -ge 2 ] || usage; y=0; [ "${3:-}" = --yes ] && y=1; apply "$2" "$y" ;;
  token) token ;;
  sync) need_root; [ -x "$HELPER" ] || die "possessio-cfban ausente"; sync_all ;;
  test) [ $# -ge 2 ] || usage; selftest "$2" ;;
  *) usage ;;
esac
