#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Unidades do systemd que precisam chegar também a quem só atualiza (a atualização automática não roda o install.sh):
# cópia do Tetragon para a telemetria (BK-T86), cópia da linha por pedido da borda para a história do aparelho (BK-DH22), renovação diária dos certificados (BK-CR05) e, com o sync do plano de controle ligado, cópia do pacote aplicado para a console (BK-CO39). O install.sh e o start.sh
# chamam; só escreve o que falta ou mudou.
#
#   sudo units.sh ensure [--install]   # --install: também num host ainda sem a unidade possessio-stack (install.sh)
#   sudo units.sh auto-update          # liga a atualização automática: busca assinada, executor das trocas e guarda
#
# O agente de operação (possessio-ops, BK-OP55) roda no host, fora do Compose: mede a pilha também quando ela não sobe.
# POSSESSIO_OPS=off no host.env o para.
set -eu
case "${1:-}" in ensure|auto-update) ;; *) echo "uso: units.sh ensure [--install] | auto-update" >&2; exit 2 ;; esac
ROOT=${POSSESSIO_HOST_ROOT:-}
D=$ROOT/etc/systemd/system
# Só em host que o instalador preparou com --systemd: quem roda o start.sh à mão não ganha unidade nenhuma.
if [ "$1" = ensure ] && [ "${2:-}" != --install ] && [ ! -f "$D/possessio-stack.service" ]; then exit 0; fi
command -v systemctl >/dev/null 2>&1 || exit 0
[ "$(id -u)" = 0 ] || [ -n "$ROOT" ] || { echo "units: rode como root (sudo)" >&2; exit 1; }
own() { [ -n "$ROOT" ] || chown "$1" "$2"; }
# Mesmas fontes do start.sh e do Compose: o ambiente, depois o host.env. A pasta de dados entra nas unidades como caminho
# do host; só caminho absoluto limpo, para não virar outra diretiva do systemd.
HOST_ENV=${POSSESSIO_HOST_ENV:-$ROOT/etc/possessio/host.env}
hv() { sed -n "s/^$1=//p" "$HOST_ENV" 2>/dev/null | tail -1; }
DATA=${POSSESSIO_DATA_DIR:-$(hv POSSESSIO_DATA_DIR)}; DATA=${DATA:-/srv/possessio}
case "$DATA" in /*[!A-Za-z0-9._/-]*|[!/]*) echo "units: POSSESSIO_DATA_DIR inválido: $DATA" >&2; exit 1 ;; esac
he=${POSSESSIO_HOST_ENV:-/etc/possessio/host.env}
case "$he" in /*[!A-Za-z0-9._/-]*|[!/]*) echo "units: POSSESSIO_HOST_ENV inválido: $he" >&2; exit 1 ;; esac

# account (BK-OP112): o systemd recusa a unidade cujo User= ou Group= não existe no servidor, mesmo escrito em número
# (216/GROUP, 217/USER), e ela fica em laço. A conta 65532 dos contêineres passa a existir também aqui, sem senha, sem
# shell e sem pasta. Quem já tem o número com outro nome fica como está: o systemd e os arquivos usam o número.
ACCT=possessio-svc fresh=""
has_id() { # has_id passwd|group: o número 65532 existe no servidor?
  if [ -n "$ROOT" ]; then cut -d: -f3 "$ROOT/etc/$1" | grep -qx 65532; else getent "$1" 65532 >/dev/null 2>&1; fi
}
account() {
  [ -z "$ROOT" ] || [ -f "$ROOT/etc/group" ] || return 0 # raiz de teste sem contas
  if ! has_id group; then
    if ! groupadd --system ${ROOT:+--root "$ROOT"} --gid 65532 "$ACCT"; then
      echo "units: não consegui criar o grupo $ACCT (65532), que os serviços do Possessio usam; crie com: groupadd --system --gid 65532 $ACCT" >&2; return 1
    fi
    fresh=1
  fi
  if ! has_id passwd; then
    if ! useradd --system ${ROOT:+--root "$ROOT"} --uid 65532 --gid 65532 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$ACCT"; then
      echo "units: não consegui criar a conta $ACCT (65532), que os serviços do Possessio usam" >&2; return 1
    fi
    fresh=1
  fi
}
account || exit 1

changed=""
write() { # write <arquivo> (conteúdo na entrada padrão): troca só quando difere
  mkdir -p "$(dirname "$1")"; t=$(mktemp "$1.XXXXXX") || return 1
  cat >"$t"
  if [ -f "$1" ] && cmp -s "$t" "$1"; then rm -f "$t"; return 0; fi
  chmod 0644 "$t"; mv -f "$t" "$1"; changed="$changed ${1##*/}"
}

ops_off() { [ "${POSSESSIO_OPS:-$(hv POSSESSIO_OPS)}" = off ]; }
ops_src() { # binário do possessio-ops no pacote em uso
  case "$(uname -m)" in x86_64|amd64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) arch=nenhum ;; esac
  src=$ROOT/opt/possessio/current/bin/possessio-ops-linux-$arch
}

# ops_ensure: binário do pacote assinado, ops.json, unidade e a pasta do status que a console monta.
ops_ensure() {
  O=$ROOT/var/lib/possessio/ops S=$ROOT$DATA/ops bin=$ROOT/usr/local/bin/possessio-ops
  if ops_off; then
    [ ! -f "$D/possessio-ops.service" ] || systemctl disable --now possessio-ops.service >/dev/null 2>&1 || true
    [ ! -f "$D/possessio-update-fetch.timer" ] || echo "units: AVISO, POSSESSIO_OPS=off também para a guarda: nenhuma versão é trocada" >&2
    return 0
  fi
  ops_src
  # Sem o binário no pacote nada muda: um possessio-ops de antes recusaria os campos novos do ops.json.
  if [ ! -f "$src" ]; then echo "units: aviso, pacote sem bin/possessio-ops-linux-$arch: o agente de operação não foi instalado" >&2; return 0; fi
  # Pastas do root. A do status fica fora da de estado, que guarda a chave da trilha do agente; a console só lê.
  mkdir -p "$O" "$S" "$ROOT/usr/local/bin"; chmod 0700 "$O"; own 0:65532 "$S"; chmod 0750 "$S"
  renew=""
  if ! cmp -s "$src" "$bin"; then
    t=$(mktemp "$bin.XXXXXX"); cat "$src" >"$t"; chmod 0755 "$t"; mv -f "$t" "$bin"; renew=1
  fi
  # A pasta das trocas só é gravável com a guarda ligada: medindo, o agente não escreve nela.
  up="" uprw=""; [ ! -f "$D/possessio-update-fetch.timer" ] || { up=--update; uprw=" /var/lib/possessio/update"; }
  before=$(cksum "$ROOT/etc/possessio/ops.json" 2>/dev/null || true)
  # A pasta de dados vai junto: as pastas medidas no ops.json são as que o Compose monta (BK-OP55).
  POSSESSIO_DATA_DIR=$DATA POSSESSIO_INSTALL_ROOT="$ROOT/opt/possessio" sh "$(dirname "$0")/update.sh" ops-config $up "$ROOT/etc/possessio/ops.json" >&2 || return 1
  [ "$before" = "$(cksum "$ROOT/etc/possessio/ops.json")" ] || renew=1
  was=$changed
  write "$D/possessio-ops.service" <<EOF
# Gerado por deploy/container/units.sh (S-0047, BK-OP55). Mede e avisa; com a atualização automática, também decide a
# troca de versão, que o executor faz.
[Unit]
Description=Possessio: agente de operação (saúde, capacidade e guarda da atualização)
ConditionPathExists=/etc/possessio/ops.json
ConditionPathExists=/usr/local/bin/possessio-ops
After=possessio-stack.service

[Service]
ExecStart=/usr/local/bin/possessio-ops run -config /etc/possessio/ops.json -status-dir $DATA/ops
Restart=on-failure
RestartSec=30
# Conta root, mas sem nenhum poder de root além de ler: a pasta de estado (chave da trilha) e a das trocas são do root
# e o executor das trocas, que roda como root, confia nelas por isso; uma conta própria, ou a 65532 dos contêineres,
# poderia pedir troca de versão. Das pastas de dados, de outros donos, só a leitura (CAP_DAC_READ_SEARCH, como a cópia
# do Tetragon). Escrita só nas pastas abaixo; rede só IP (sondas à borda e SMTP do aviso), sem soquete local.
Group=65532
UMask=0077
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
AmbientCapabilities=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictAddressFamilies=AF_INET AF_INET6
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
MemoryMax=128M
TasksMax=64
ReadWritePaths=/var/lib/possessio/ops $DATA/ops${uprw}

[Install]
WantedBy=multi-user.target
EOF
  [ -z "$renew" ] || : >"$O/.restart"
  if [ "$was" != "$changed" ]; then echo "units: atualizado: possessio-ops.service" >&2; systemctl daemon-reload; : >"$O/.restart"; fi
  if [ "$was" != "$changed" ] || ! systemctl is-enabled --quiet possessio-ops.service 2>/dev/null; then
    systemctl enable --now --no-block possessio-ops.service || return 1
  fi
  # Com um pedido de troca em curso quem chamou foi o executor: reiniciar a guarda agora perderia a resposta. Fica para
  # a próxima subida.
  if [ -e "$O/.restart" ]; then
    for r in "$ROOT/var/lib/possessio/update/switch"/request-*.json; do [ ! -e "$r" ] || return 0; done
    systemctl restart --no-block possessio-ops.service && rm -f "$O/.restart"
  fi
}

# update_units: busca, executor e o path que o dispara. O ensure também as refresca onde já estão ligadas: quem só
# atualiza não roda o auto-update de novo.
update_units() {
  mkdir -p "$ROOT/var/lib/possessio/update"; chmod 0700 "$ROOT/var/lib/possessio/update"
  write "$D/possessio-update-fetch.service" <<'UNIT'
# Gerado por deploy/container/units.sh (S-0012). Busca a release mais nova, confere a assinatura e oferece à guarda.
[Unit]
Description=Possessio: busca e verifica a release mais nova
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
Environment=POSSESSIO_HOST_ENV=/etc/possessio/host.env
ExecStart=/opt/possessio/current/deploy/container/update.sh fetch
UNIT
  write "$D/possessio-update-fetch.timer" <<'UNIT'
# Gerado por deploy/container/units.sh (S-0012).
[Unit]
Description=Possessio: procura versão nova a cada 6 horas

[Timer]
OnBootSec=15min
OnUnitActiveSec=6h
RandomizedDelaySec=30min
Persistent=true

[Install]
WantedBy=timers.target
UNIT
  write "$D/possessio-update-exec.service" <<'UNIT'
# Gerado por deploy/container/units.sh (S-0047 BK-OP35). Executa as trocas pedidas pela guarda e responde.
[Unit]
Description=Possessio: executor das trocas de versão
# Um pedido de volta não pode ficar sem executor porque houve muitos antes; quem espaça as rodadas é o update.sh (BK-OP113).
StartLimitIntervalSec=0

[Service]
Type=oneshot
Environment=POSSESSIO_HOST_ENV=/etc/possessio/host.env
ExecStart=/opt/possessio/current/deploy/container/update.sh exec
TimeoutStartSec=900
UNIT
  write "$D/possessio-update-exec.path" <<'UNIT'
# Gerado por deploy/container/units.sh (S-0047 BK-OP35).
[Unit]
Description=Possessio: pedidos de troca da guarda

[Path]
DirectoryNotEmpty=/var/lib/possessio/update/switch
MakeDirectory=yes
DirectoryMode=0700

[Install]
WantedBy=paths.target
UNIT
}

if [ "$1" = auto-update ]; then
  # Sem a guarda nada troca de versão: recusa antes de escrever unidade, em vez de dizer "ligada" com a busca sozinha.
  if ops_off; then echo "units: POSSESSIO_OPS=off no host.env: sem a guarda a atualização automática não liga" >&2; exit 1; fi
  ops_src
  [ -f "$src" ] || { echo "units: pacote sem bin/possessio-ops-linux-$arch: sem a guarda a atualização automática não liga" >&2; exit 1; }
  update_units
  systemctl daemon-reload
  ops_ensure || { echo "units: a guarda não foi preparada; nenhuma versão é trocada" >&2; exit 1; }
  systemctl enable --now possessio-update-fetch.timer possessio-update-exec.path
  echo "units: atualização automática ligada; a primeira busca é em até 45 minutos" >&2
  exit 0
fi

# O export do Tetragon é 0600 do root e traz a linha de comando de todo processo do servidor; a telemetria, que tem saída
# para o SIEM, não o monta. A unidade copia só os eventos da suíte, e liga antes da pilha para pegar os contêineres.
# O arquivo é a própria unidade que cria, como 65532: root não escreve nem muda dono dentro da pasta de outro dono.
L=$ROOT$DATA/tetragon-log
if [ ! -d "$L" ]; then mkdir -p "$L"; chmod 0700 "$L"; fi
[ -h "$L" ] || own 65532:65532 "$L"
write "$ROOT/etc/logrotate.d/possessio-tetragon" <<EOF
# possessio: eventos do Tetragon lidos pela telemetria
$DATA/tetragon-log/tetragon.log {
  daily
  maxsize 100M
  rotate 7
  compress
  delaycompress
  missingok
  notifempty
  copytruncate
  su 65532 65532
}
EOF
write "$D/possessio-tetragon-log.service" <<EOF
# Gerado por deploy/container/units.sh (BK-T86).
[Unit]
Description=Possessio: copia os eventos do Tetragon da suíte para a telemetria
ConditionPathExists=/opt/possessio/current/deploy/container/tetragon-log.sh
After=tetragon.service
Before=possessio-stack.service

[Service]
Environment=POSSESSIO_DATA_DIR=$DATA
ExecStart=/opt/possessio/current/deploy/container/tetragon-log.sh
Restart=always
RestartSec=5
# Dono da pasta da cópia, só com a leitura do export do root: escrever como root numa pasta de outro dono seguiria um
# link plantado nela, e um arquivo recriado como root o logrotate (su 65532) não conseguiria girar.
User=65532
Group=65532
UMask=0077
AmbientCapabilities=CAP_DAC_READ_SEARCH
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateNetwork=yes
ReadWritePaths=$DATA/tetragon-log

[Install]
WantedBy=multi-user.target
EOF
# Linha por pedido da borda (JSON, sem caminho nem cabeçalho) para a história do aparelho, que não vê o journal: ela traz
# o endereço, o certificado, a latência e o status de quem não chegou ao gate. O endereço fica em claro só aqui e no
# journal, no máximo dois giros; a história guarda pseudônimo. Mesma conta e mesmo motivo da cópia do Tetragon.
hist=${POSSESSIO_HISTORY:-$(hv POSSESSIO_HISTORY)}
E=$ROOT$DATA/edge-log
if [ ! -d "$E" ]; then mkdir -p "$E"; chmod 0700 "$E"; own 65532:65532 "$E"; fi
write "$ROOT/etc/logrotate.d/possessio-history" <<EOF
# possessio: linha por pedido da borda e eventos da história do aparelho
$DATA/edge-log/access.log {
  daily
  maxsize 100M
  rotate 1
  missingok
  notifempty
  copytruncate
  su 65532 65532
}
$DATA/history-events/events.jsonl {
  daily
  maxsize 100M
  rotate 7
  compress
  delaycompress
  missingok
  notifempty
  copytruncate
  su 65532 65532
}
EOF
# A cópia da borda ninguém mais apaga com a história desligada: o systemd-tmpfiles limpa todo dia o que ficou parado.
# A trilha fica fora: quem a poda é a própria história, com linha audit.retention assinada; o tmpfiles a cortaria sem
# registro (pelo atime, até no meio) e a história não subiria mais. Desligada, o service-setup.sh poda a trilha na subida.
write "$ROOT/etc/tmpfiles.d/possessio-history.conf" <<EOF
# possessio: a cópia da borda para a história do aparelho não passa de um dia no disco (BK-DH08)
e $DATA/edge-log - - - 1d
EOF
# Suporte remoto (BK-RSUP19): a pasta do soquete existe desde a partida, também antes de a ponte ser instalada, para a
# console montar sempre a mesma.
write "$ROOT/etc/tmpfiles.d/possessio-run.conf" <<'EOF'
d /run/possessio 0750 root 65532
EOF
write "$D/possessio-edge-log.service" <<EOF
# Gerado por deploy/container/units.sh (BK-DH22).
[Unit]
Description=Possessio: copia a linha por pedido da borda para a história do aparelho
After=systemd-journald.service

[Service]
ExecStart=/bin/sh -c 'journalctl --no-pager -f -n 0 -o cat CONTAINER_TAG=possessio-edge _UID=0 | grep --line-buffered "^{" >>$DATA/edge-log/access.log'
Restart=always
RestartSec=5
User=65532
Group=65532
SupplementaryGroups=systemd-journal
UMask=0077
CapabilityBoundingSet=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateNetwork=yes
ReadWritePaths=$DATA/edge-log

[Install]
WantedBy=multi-user.target
EOF
# Sync do plano de controle (BK-CO39): a console lê só a cópia do bundle.json que o gate aplicou, numa pasta à parte. O
# gate grava por rename a cada pacote novo; esta unidade recopia a cada troca, como o 65532 (dono das duas pastas), sem
# rede e só escrevendo na pasta da cópia. Sync desligado: nenhuma unidade, e a de antes sai.
sync=${POSSESSIO_SYNC_CONFIG:-$(hv POSSESSIO_SYNC_CONFIG)}
if [ -n "$sync" ]; then
  write "$D/possessio-sync-bundle.path" <<EOF
# Gerado por deploy/container/units.sh (BK-CO39).
[Unit]
Description=Possessio: acompanha o pacote aplicado pelo gate

[Path]
PathChanged=$DATA/sync-state/bundle.json
Unit=possessio-sync-bundle.service

[Install]
WantedBy=multi-user.target
EOF
  write "$D/possessio-sync-bundle.service" <<EOF
# Gerado por deploy/container/units.sh (BK-CO39).
[Unit]
Description=Possessio: copia só o pacote aplicado pelo gate para a pasta que a console monta
ConditionPathExists=/opt/possessio/current/deploy/container/service-setup.sh

[Service]
Type=oneshot
Environment=POSSESSIO_DATA_DIR=$DATA
Environment=POSSESSIO_HOST_ENV=$he
ExecStart=/bin/sh /opt/possessio/current/deploy/container/service-setup.sh copy sync
TimeoutStartSec=30
User=65532
Group=65532
UMask=0077
CapabilityBoundingSet=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateNetwork=yes
ReadWritePaths=$DATA/sync-bundle
EOF
elif [ -f "$D/possessio-sync-bundle.path" ] || [ -f "$D/possessio-sync-bundle.service" ]; then
  systemctl disable --now possessio-sync-bundle.path >/dev/null 2>&1 || true
  rm -f "$D/possessio-sync-bundle.path" "$D/possessio-sync-bundle.service"; changed="$changed possessio-sync-bundle"
fi
# Reinicia serviço só quando houve renovação, cerca de uma vez por ano: de madrugada. O Docker é alcançado pelo socket
# (AF_UNIX), que o PrivateNetwork não corta; root só para dono e modo dos arquivos. O Podman não tem servidor: o próprio
# comando grava o estado dos contêineres e monta a rede no namespace de quem chama, então lá a unidade fica com a rede
# do host e escreve nas pastas do Podman. As pastas do host.env podem estar fora de /etc/possessio.
rw="" sandbox="PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
LockPersonality=yes"
if [ "$(hv POSSESSIO_RUNTIME)" = podman ]; then
  rw=" -/var/lib/containers -/run/containers -/run/libpod" sandbox="ProtectKernelModules=yes
LockPersonality=yes"
fi
for k in POSSESSIO_SECRETS_DIR POSSESSIO_PKI_DIR; do
  p=$(hv "$k")
  case "$p" in ""|/etc/possessio|/etc/possessio/*|/*[!A-Za-z0-9._/-]*|[!/]*) ;; *) rw="$rw -$p" ;; esac
done
write "$D/possessio-certs.service" <<EOF
# Gerado por deploy/container/units.sh (BK-CR05).
[Unit]
Description=Possessio: renova os certificados internos perto do fim
ConditionPathExists=/opt/possessio/current/deploy/container/certs.sh
After=possessio-stack.service

[Service]
Type=oneshot
Environment=POSSESSIO_HOST_ENV=$he
ExecStart=/opt/possessio/current/deploy/container/certs.sh renew
TimeoutStartSec=900
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
$sandbox
ReadWritePaths=/etc/possessio -$DATA/vault$rw
EOF
write "$D/possessio-certs.timer" <<'EOF'
# Gerado por deploy/container/units.sh (BK-CR05).
[Unit]
Description=Possessio: confere todo dia os certificados internos

[Timer]
OnCalendar=*-*-* 04:00:00
RandomizedDelaySec=30min
Persistent=true

[Install]
WantedBy=timers.target
EOF
# Nome de antes, quando só a telemetria renovava.
if [ -f "$D/possessio-telemetry-renew.timer" ]; then
  systemctl disable --now possessio-telemetry-renew.timer >/dev/null 2>&1 || true
  rm -f "$D/possessio-telemetry-renew.timer" "$D/possessio-telemetry-renew.service"; changed="$changed possessio-telemetry-renew"
fi
[ ! -f "$D/possessio-update-fetch.timer" ] || update_units
# A unidade da pilha é do install.sh; em quem instalou com Requires, parar o Docker removeria os contêineres (BK-OP119).
stack="$D/possessio-stack.service"
if grep -qsE '^Requires=(docker\.service|podman\.socket)$' "$stack"; then
  write "$stack" <<EOF
$(sed 's/^Requires=/Wants=/' "$stack")
EOF
fi
[ -z "$changed" ] || { echo "units: atualizado:$changed" >&2; systemctl daemon-reload; }
# O path que o systemd parou por excesso de partidas não volta sozinho.
if [ -f "$D/possessio-update-exec.path" ] && systemctl is-failed --quiet possessio-update-exec.path 2>/dev/null; then
  systemctl reset-failed possessio-update-exec.path possessio-update-exec.service >/dev/null 2>&1 || true
  systemctl start --no-block possessio-update-exec.path || true
fi
up="possessio-tetragon-log.service possessio-certs.timer"
if [ "${hist:-on}" = off ]; then systemctl disable --now possessio-edge-log.service >/dev/null 2>&1 || true; else up="$up possessio-edge-log.service"; fi
[ -z "$sync" ] || up="$up possessio-sync-bundle.path"
# Suporte remoto desligado: uma ponte já instalada para e não volta na partida. Religar é decisão de quem opera.
if [ "${POSSESSIO_REMOTE_SUPPORT:-$(hv POSSESSIO_REMOTE_SUPPORT)}" = off ] \
  && [ -f "$D/possessio-support-bridge.service" ]; then
  systemctl disable --now possessio-support-bridge.service >/dev/null 2>&1 || echo "units: AVISO, a ponte do suporte remoto não parou" >&2
fi
for u in $up; do
  case "$changed" in *"$u"*) ;; *) systemctl is-enabled --quiet "$u" 2>/dev/null && continue ;; esac
  systemctl enable --now --no-block "$u"
done
# Unidade que já estava em laço por falta da conta: agora ela sobe, sem esperar a próxima partida.
if [ -n "$fresh" ]; then
  for u in possessio-tetragon-log possessio-edge-log possessio-ops; do
    if [ ! -f "$D/$u.service" ] || ! systemctl is-enabled --quiet "$u.service" 2>/dev/null; then continue; fi
    systemctl reset-failed "$u.service" >/dev/null 2>&1 || true
    systemctl restart --no-block "$u.service" || true
  done
fi
ops_ensure || echo "units: AVISO, agente de operação não preparado; a tela Início da console fica sem dados" >&2
