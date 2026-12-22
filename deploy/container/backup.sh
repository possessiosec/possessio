#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Backup automático (S-0072): cópia cifrada da configuração, das chaves, da console, do banco (aparelhos cadastrados)
# e do Vault local, sem parar a pilha. De hora em hora o timer confere: faz uma cópia se algo mudou ou se passaram
# 24 h. A trilha de auditoria e os logs vão em pedaços, só com o que cresceu desde a última hora.
#
#   sudo backup.sh run                          faz um backup agora
#   sudo backup.sh init                         cria as chaves, se ainda não há (o instalador já faz)
#   sudo backup.sh enable | disable             liga ou desliga o timer (as cópias ficam)
#   sudo backup.sh status                       situação, lista das cópias e próxima execução
#   sudo backup.sh key-saved                    cole a chave de recuperação já guardada fora: confere e apaga daqui
#   sudo backup.sh new-key                      troca a chave (as cópias antigas seguem abrindo só com a chave antiga)
#   sudo backup.sh settings CHAVE=valor...      EVERY_HOURS, KEEP_RECENT, KEEP_DAILY, KEEP_MONTHLY, COPY_DIR;
#                                               DATABASE, VAULT, AUDIT, LOGS (on ou off); AUDIT_DAYS, LOGS_DAYS, LOGS_MAX_MB
#   sudo backup.sh verify CHAVE BACKUP          confere assinatura, chave e conteúdo, sem gravar nada
#   sudo backup.sh restore CHAVE BACKUP [--yes] [--other-version] [--with-data | --without-data]
#                                               mostra o que muda, pergunta, faz uma cópia do estado atual, para a
#                                               pilha, grava e sobe de novo. O banco e o Vault local voltam em outra
#                                               máquina; nesta, só com --with-data (desfaz cadastros e revogações)
#   sudo backup.sh logs CHAVE PASTA_NOVA [audit|logs] [PASTA_DAS_COPIAS]
#                                               junta a trilha de auditoria ou os logs copiados numa pasta nova
#
# CHAVE é o arquivo com a chave de recuperação. O que NÃO entra: a memória do Redis (vida de minutos, que um reinício
# já apaga) e a saída dos contêineres que fica no journal.
# Saída: 0 ok; 1 falha; 2 uso; 3 a configuração foi conferida, mas outra parte não foi copiada (status diz qual).
set -u
umask 077
if [ "$(id -u)" = 0 ] && [ -z "${POSSESSIO_BACKUP_TEST:-}" ]; then PATH="/usr/local/sbin:/usr/local/bin:$PATH"; export PATH; fi
HOST_ENV=${POSSESSIO_HOST_ENV:-/etc/possessio/host.env}
SYSTEMD=${POSSESSIO_SYSTEMD_DIR:-/etc/systemd/system}
INSTALL=${POSSESSIO_INSTALL_STATE:-/var/lib/possessio-install}
RECOVERY=${POSSESSIO_BACKUP_RECOVERY_OUT:-/root/possessio-recovery.key}
HERE=$(cd "$(dirname "$0")" && pwd)
BUNDLE=$(cd "$HERE/../.." && pwd)
TESTING=${POSSESSIO_BACKUP_TEST:-}

say() { printf '%s\n' "backup: $*"; }
die() { printf '%s\n' "backup: $1" >&2; exit "${2:-1}"; }
usage() { sed -n '9,28p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
need_root() { [ "$(id -u)" = 0 ] || [ -n "$TESTING" ] || die "rode como root (sudo)"; }

# Lê uma chave de um arquivo CHAVE=valor sem executar nada dele.
key_of() { [ -r "$1" ] || return 0; sed -n "s/^$2=//p" "$1" | tail -1 | tr -d '"'"'"; }

CONF=${POSSESSIO_CONFIG_DIR:-$(key_of "$HOST_ENV" POSSESSIO_CONFIG_DIR)}; [ -n "$CONF" ] || CONF=/etc/possessio
DATA=${POSSESSIO_DATA_DIR:-$(key_of "$HOST_ENV" POSSESSIO_DATA_DIR)}; [ -n "$DATA" ] || DATA=/srv/possessio
for d in "$CONF" "$DATA" "$INSTALL" "$SYSTEMD" "$RECOVERY"; do
  case "$d" in /*) ;; *) die "caminho precisa ser absoluto: $d" 2 ;; esac
  case "$d" in *[!A-Za-z0-9._/-]*|*..*) die "caminho inválido: $d" 2 ;; esac
done
VERSION=$(key_of "$BUNDLE/release.env" POSSESSIO_VERSION); VERSION=${VERSION:-dev}

# possessio-ops do próprio pacote (coberto pela assinatura dele); /usr/local/bin só quando o pacote não o traz.
find_ops() {
  case "$(uname -m)" in x86_64|amd64) a=amd64 ;; aarch64|arm64) a=arm64 ;; *) a=none ;; esac
  for OPS in "${POSSESSIO_OPS_BIN:-}" "$BUNDLE/bin/possessio-ops-linux-$a" /usr/local/bin/possessio-ops; do
    # Um possessio-ops de versão anterior não conhece o backup: não serve.
    [ -n "$OPS" ] && [ -x "$OPS" ] && "$OPS" backup 2>&1 | grep -q 'backup init' && return 0
  done
  OPS=""; return 1
}
ops() { # ops <subcomando> [argumentos]
  find_ops || die "este pacote não traz o possessio-ops com backup: rode de novo o instalador desta versão"
  sub=$1; shift
  # shellcheck disable=SC2086 # opções dos testes, separadas por espaço
  "$OPS" backup "$sub" -config-dir "$CONF" -data-dir "$DATA" -install-dir "$INSTALL" -recovery-out "$RECOVERY" -version "$VERSION" \
    ${POSSESSIO_BACKUP_OPS_ARGS:-} "$@"
}

# O possessio-ops fala com o banco por "docker exec": o mesmo socket que o start.sh usa.
if [ -z "${DOCKER_HOST:-}" ]; then DOCKER_HOST=$(key_of "$HOST_ENV" DOCKER_HOST); if [ -n "$DOCKER_HOST" ]; then export DOCKER_HOST; else unset DOCKER_HOST; fi; fi

key_notice() {
  [ -f "$RECOVERY" ] || return 0
  cat >&2 <<TXT

  A chave de recuperação está em $RECOVERY
  Sem ela NENHUM backup abre, e enquanto ela estiver aqui quem invadir este servidor também abre todos.
    1. copie o conteúdo para um cofre de senhas FORA deste servidor:  sudo cat $RECOVERY
    2. prove que guardou (cole a chave; ela confere e o arquivo sai):  sudo $HERE/backup.sh key-saved

TXT
}

ensure_keys() {
  [ -f "$CONF/backup/server.keys" ] && return 0
  ops init >/dev/null || die "não criei as chaves do backup"
}

do_run() { # do_run [-scheduled|-before-restore]
  need_root
  # Sem chaves, o timer falha e a console avisa: criar chave às escondidas deixaria a cópia sem ninguém que a abra.
  [ "${1:-}" = -scheduled ] || ensure_keys
  ops run "$@"
}

do_enable() {
  need_root
  find_ops || die "este pacote não traz o possessio-ops com backup: rode de novo o instalador desta versão"
  [ -d /run/systemd/system ] || [ -n "$TESTING" ] || die "sem systemd: agende \"$HERE/backup.sh run --scheduled\" de hora em hora por outro meio"
  ensure_keys
  # O link current acompanha a atualização; fora dele (instalação à mão), o caminho desta cópia.
  me="$HERE/backup.sh"; case "$HERE" in */opt/possessio/*) me=/opt/possessio/current/deploy/container/backup.sh ;; esac
  # Lê segredos e escreve só na pasta de cópias (e na segunda pasta, que pode estar em /mnt, /srv...): sem rede, sem
  # privilégio novo, sistema e configuração só leitura. /root fica visível para saber se a chave ainda está lá.
  cat >"$SYSTEMD/possessio-backup.service" <<UNIT || die "não escrevi $SYSTEMD/possessio-backup.service"
# possessio (S-0072): backup cifrado da configuração
[Unit]
Description=Possessio: backup cifrado da configuração (só se algo mudou ou se passou o intervalo)

[Service]
Type=oneshot
Environment=POSSESSIO_HOST_ENV=$HOST_ENV
ExecStart=$me run --scheduled
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=45min
# O banco inteiro passa pela memória: um banco grande derruba a cópia, nunca o servidor.
MemoryMax=2G
Environment=GOMEMLIMIT=1536MiB
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_CHOWN CAP_FOWNER
PrivateNetwork=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=full
ProtectHome=read-only
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
UNIT
  cat >"$SYSTEMD/possessio-backup.timer" <<'UNIT' || die "não escrevi $SYSTEMD/possessio-backup.timer"
# possessio (S-0072): confere de hora em hora
[Unit]
Description=Possessio: confere de hora em hora se a configuração mudou e faz o backup

[Timer]
OnCalendar=hourly
RandomizedDelaySec=5min
Persistent=true

[Install]
WantedBy=timers.target
UNIT
  chmod 0644 "$SYSTEMD/possessio-backup.service" "$SYSTEMD/possessio-backup.timer"
  if ! systemctl daemon-reload || ! systemctl enable --now possessio-backup.timer >/dev/null; then die "systemctl falhou"; fi
  say "timer possessio-backup ligado (de hora em hora); cópias em $DATA/backup"
}

do_disable() {
  need_root
  systemctl disable --now possessio-backup.timer >/dev/null 2>&1
  rm -f "$SYSTEMD/possessio-backup.timer" "$SYSTEMD/possessio-backup.service"
  systemctl daemon-reload 2>/dev/null
  say "timer desligado; as cópias continuam em $DATA/backup"
}

do_status() {
  need_root
  ops status; rc=$?
  command -v systemctl >/dev/null 2>&1 && systemctl list-timers possessio-backup.timer --no-pager 2>/dev/null | sed -n 2p
  key_notice
  return "$rc"
}

do_settings() {
  need_root
  [ $# -gt 0 ] || usage
  f="$CONF/backup.env"
  new=$(mktemp "$CONF/.backup.env.XXXXXX") || die "não escrevo em $CONF"
  trap 'rm -f "$new"' EXIT
  if [ -f "$f" ]; then cat "$f" >"$new"; else echo "# Possessio: agenda e retenção do backup da configuração (backup.sh settings)" >"$new"; fi
  for kv in "$@"; do
    k=${kv%%=*}; v=${kv#*=}
    case "$k" in EVERY_HOURS|KEEP_RECENT|KEEP_DAILY|KEEP_MONTHLY|COPY_DIR|DATABASE|VAULT|AUDIT|LOGS|AUDIT_DAYS|LOGS_DAYS|LOGS_MAX_MB) ;; *) die "chave desconhecida: $k" 2 ;; esac
    case "$kv" in *=*) ;; *) die "use $k=valor" 2 ;; esac
    if [ "$k" = COPY_DIR ]; then case "$v" in ''|/*) ;; *) die "COPY_DIR precisa de caminho absoluto" 2 ;; esac
    else case "$k" in
      DATABASE|VAULT|AUDIT|LOGS) case "$v" in on|off) ;; *) die "$k precisa ser on ou off" 2 ;; esac ;;
      *) case "$v" in ''|*[!0-9]*) die "$k precisa de um número" 2 ;; esac ;; esac; fi
    case "$v" in *[!A-Za-z0-9._/-]*) die "valor inválido em $k" 2 ;; esac
    { grep -v "^POSSESSIO_BACKUP_$k=" "$new"; [ -z "$v" ] || echo "POSSESSIO_BACKUP_$k=$v"; } >"$new.2" && mv "$new.2" "$new"
  done
  # Quem valida os limites é o possessio-ops; com valor recusado, volta o arquivo de antes.
  old=""; if [ -f "$f" ]; then old=$(mktemp "${TMPDIR:-/tmp}/possessio-backup.XXXXXX") || die "sem temporário"; cat "$f" >"$old" || die "não li $f"; fi
  if ! chmod 0644 "$new" || ! mv "$new" "$f"; then die "não gravei $f"; fi
  rc=1; if ensure_keys; then ops run; rc=$?; fi # 3: uma parte não entrou, e os ajustes valem assim mesmo
  if [ "$rc" = 0 ] || [ "$rc" = 3 ]; then [ -z "$old" ] || rm -f "$old"; say "ajustes gravados em $f"; return 0; fi
  if [ -n "$old" ]; then cat "$old" >"$f"; rm -f "$old"; else rm -f "$f"; fi
  ops run >/dev/null 2>&1   # a situação que a console mostra volta a ser a dos ajustes que valem
  die "ajustes recusados: nada mudou"
}

confirm() { # confirm <pergunta>
  [ "$yes" = 1 ] && return 0
  [ -t 0 ] || die "sem terminal para perguntar: confira com verify e repita com --yes"
  printf '%s [digite sim] ' "$1"; read -r a || a=""
  [ "$a" = sim ]
}

START="$BUNDLE/deploy/hardening/compose/start.sh"
stack() { # stack up|down|quiet
  [ -n "${POSSESSIO_BACKUP_STACK:-}" ] && { "$POSSESSIO_BACKUP_STACK" "$1"; return; }
  if [ "$1" = quiet ]; then # só o banco fica de pé, para receber os dados
    up=$(docker ps -q --filter label=possessio.component) || return 1
    db=$(docker ps -q --filter label=possessio.component=postgres); [ -n "$db" ] || return 1
    for c in $up; do [ "$c" = "$db" ] || docker stop "$c" >/dev/null || return 1; done
    return 0
  fi
  if [ -f "$SYSTEMD/possessio-stack.service" ] && command -v systemctl >/dev/null 2>&1; then
    # stop não faz nada numa pilha que subiu por fora do systemd: o --down garante.
    if [ "$1" = up ]; then systemctl restart possessio-stack; else systemctl stop possessio-stack; "$START" --down; fi
  elif [ "$1" = up ]; then "$START"; else "$START" --down; fi
}

# O Vault local vive fora do compose: com ele de pé, os arquivos dele não podem ser trocados. O start.sh o sobe.
vault_stop() {
  [ -d "$DATA/vault" ] || return 0
  [ -z "$(docker ps -q --filter name=^possessio-vault\$ 2>/dev/null)" ] || docker stop possessio-vault >/dev/null
}

# Depois de gravar: o que depende das chaves restauradas e não veio na cópia.
after_restore() {
  if command -v restorecon >/dev/null 2>&1; then restorecon -R "$CONF" "$DATA/console" 2>/dev/null; fi
  # Certificado do Vault local assinado por outra CA: sai, e o vault-local.sh emite outro. Os dados do Vault ficam.
  if [ -f "$DATA/vault/ca.crt" ] && [ -f "$CONF/ca/ca.crt" ] && ! cmp -s "$DATA/vault/ca.crt" "$CONF/ca/ca.crt"; then
    docker container rm -f possessio-vault >/dev/null 2>&1
    rm -f "$DATA/vault/vault.crt"
    say "a CA interna voltou a ser a da cópia: o Vault local recebe um certificado novo"
  fi
}

do_restore() { # do_restore <chave> <backup> [--yes] [--other-version] [--with-data|--without-data]
  need_root
  [ $# -ge 2 ] || usage
  key=$1 file=$2; shift 2
  yes=0 other="" data=auto
  while [ $# -gt 0 ]; do case "$1" in --yes) yes=1 ;; --other-version) other=-other-version ;;
    --with-data) data=restore ;; --without-data) data=keep ;; *) usage ;; esac; shift; done
  [ -f "$key" ] && [ -f "$file" ] || die "não achei a chave ou o backup" 2
  # shellcheck disable=SC2086 # $other é uma opção ou nada
  plan=$(ops restore -key "$key" -data "$data" $other "$file"); rc=$?
  printf '%s\n' "$plan"
  [ "$rc" = 0 ] || die "nada foi gravado"
  loads=0; case "$plan" in *"  carrega "*) loads=1 ;; esac
  confirm "Parar a pilha e gravar o que está acima?" || { say "nada foi gravado"; return 0; }
  # A volta da volta: o estado de agora vira uma cópia antes de qualquer escrita.
  if [ "$loads" = 1 ]; then do_run -before-restore -need-db || die "não consegui copiar o banco atual: nada foi gravado (a pilha está de pé?)"
  else
    # Uma parte que falhou (banco fora do ar) não impede consertar a configuração: a situação diz qual foi.
    do_run -before-restore; rc=$?
    case "$rc" in 0|3) ;; *) die "não consegui copiar o estado atual: nada foi gravado" ;; esac
  fi
  trap '' HUP INT TERM # daqui em diante um terminal que cai não deixa a troca pela metade
  if [ "$loads" = 1 ]; then # o banco fica de pé para receber os dados; o resto para
    say "parando os serviços, menos o banco"
    if ! { stack quiet && vault_stop; }; then stack up; die "o banco precisa estar de pé e os outros serviços parados: nada foi gravado"; fi
  else
    say "parando a pilha"
    if ! { stack down && vault_stop; }; then stack up; die "a pilha não parou: nada foi gravado"; fi
  fi
  # Diário: a marca vem antes da carga e só sai no sucesso ou no desfazer completo. Um SIGKILL ou uma queda de energia
  # no meio deixa a marca, e o start.sh não sobe a pilha com banco e senhas de origens diferentes.
  if [ "$loads" = 1 ]; then
    printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$file" >"$CONF/.restore-half" || { stack up; die "marca $CONF/.restore-half não gravada: nada foi gravado"; }
  fi
  # Banco e arquivos numa operação só: se qualquer passo falha, o possessio-ops desfaz os anteriores.
  # shellcheck disable=SC2086
  out=$(ops restore -key "$key" -data "$data" $other -apply "$file"); rc=$?
  if [ "$rc" = 4 ]; then
    # Marca no disco: o start.sh se recusa a subir a pilha (a não ser só o banco) até a restauração ser repetida. Sem
    # isto, uma subida à mão, ou o boot, reaplicaria a senha do possessio_gate do arquivo num banco de outra origem.
    [ -s "$CONF/.restore-half" ] || printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$file" >"$CONF/.restore-half" || say "aviso: marca $CONF/.restore-half não gravada"
    die "a restauração falhou e não deu para desfazer (mensagem acima). A pilha fica PARADA, porque banco e senhas podem não combinar. Suba só o banco ($START postgres) e repita este comando; o estado anterior está numa cópia em $DATA/backup"
  elif [ "$rc" != 0 ]; then
    rm -f "$CONF/.restore-half"
    stack up || say "e a pilha não subiu de novo: rode $START"
    die "a restauração falhou (mensagem acima) e foi desfeita: nada foi gravado"
  fi
  if [ "$loads" = 1 ]; then
    printf '%s\n' "$out" | grep '^banco '
    say "parando o banco"
    stack down || say "aviso: a pilha não parou por inteiro; ela sobe de novo com o que foi restaurado"
  fi
  after_restore
  rm -f "$CONF/.restore-half"
  say "subindo a pilha"
  stack up || die "arquivos restaurados, mas a pilha não subiu; para voltar, restaure a cópia feita agora em $DATA/backup"
  if [ -f "$CONF/compose.relay.yaml" ] && [ -z "$TESTING" ]; then # relays conferem a assinatura do gate em execução
    t=$(mktemp "${TMPDIR:-/tmp}/possessio-jwks.XXXXXX") || die "sem temporário"
    if "$START" --gate-jwks >"$t" 2>/dev/null && grep -q '"kty":"EC"' "$t"; then cat "$t" >"$CONF/relay/gate-jwks.json"
    else say "aviso: não atualizei a chave pública do gate para os relays; rode apps.sh apply"; fi
    rm -f "$t"
  fi
  say "restaurado. Confira a console e as aplicações; o estado anterior também virou uma cópia."
}

cmd=${1:-}; [ $# -gt 0 ] && shift
case "$cmd" in
  run) case "${1:-}" in "") do_run; rc=$?; key_notice; exit "$rc" ;; --scheduled) do_run -scheduled ;; *) usage ;; esac ;;
  init) need_root; ensure_keys; key_notice ;;
  enable) do_enable; key_notice ;;
  disable) do_disable ;;
  status) do_status ;;
  key-saved)
    need_root
    [ -t 0 ] && printf 'Cole a linha POSSESSIO-RECOVERY-1-... que você guardou e tecle Enter e Ctrl+D:\n'
    ops key-saved ;;
  new-key)
    need_root
    [ ! -f "$RECOVERY" ] || die "a chave atual ainda está em $RECOVERY: guarde-a fora e rode key-saved antes"
    ops init -replace >/dev/null || die "não troquei a chave"
    ops run; rc=$?
    case "$rc" in 0|3) say "chave nova em uso. As cópias de antes abrem só com a chave antiga: guarde as duas." ;; esac
    key_notice; exit "$rc" ;;
  settings) do_settings "$@" ;;
  verify) need_root; [ $# -eq 2 ] || usage; ops verify -key "$1" "$2" ;;
  restore) do_restore "$@" ;;
  logs)
    need_root; [ $# -ge 2 ] && [ $# -le 4 ] || usage
    ops logs -key "$1" -out "$2" -kind "${3:-audit}" ${4:+-from "$4"} ;;
  *) usage ;;
esac
