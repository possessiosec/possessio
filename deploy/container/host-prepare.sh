#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Preparação da MÁQUINA DA PROTEÇÃO antes do Possessio (S-0040, BK-CD40..CD52): aplica todas as atualizações
# pendentes do SO, pede reinício quando o kernel ou bibliotecas base mudaram e aplica a linha de base de hardening
# (sysctl, SSH, módulos, auditd, atualização automática de segurança, relógio, LSM em enforce, firewall de entrada,
# core dumps, daemon do runtime). install.sh apply só libera a instalação quando `status` não tem bloqueio.
# Não é para o servidor legado: lá o sensor só relata o que está pendente (S-0040, variante A).
#
#   host-prepare.sh status                 # achados nível|id|detalhe (lido por install.sh check)
#   host-prepare.sh update [--dry-run]     # atualiza tudo; sai 3 se precisa reiniciar antes de seguir
#   host-prepare.sh harden [--dry-run] [--ssh-port N] [--ssh-keep-port N] [--allow-port N]...
#     --ssh-keep-port: porta antiga do SSH que segue aberta (sshd e firewall) até a nova ser confirmada
#
# Saída: 0 ok; 1 falha ou bloqueio; 2 uso; 3 reinício necessário. POSSESSIO_HOST_ROOT=DIR só nos testes.
# shellcheck disable=SC2016
set -u
# sudo no RHEL e derivados (secure_path) não inclui /usr/local/bin, onde ficam cosign e docker-compose.
if [ "$(id -u)" = 0 ] && [ -z "${POSSESSIO_HOST_ROOT:-}" ]; then PATH="/usr/local/sbin:/usr/local/bin:$PATH"; export PATH; fi
ROOT=${POSSESSIO_HOST_ROOT:-}
cmd=${1:-status}
[ $# -gt 0 ] && shift
dry=0 ssh_port=22 ssh_keep="" extra_ports="" accept_no_updates="" tetragon=0
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) dry=1 ;;
    --ssh-port) ssh_port=${2:-}; shift ;;
    --ssh-keep-port) ssh_keep=${2:-}; shift ;;
    --allow-port) extra_ports="$extra_ports ${2:-}"; shift ;;
    --accept-no-updates) accept_no_updates=${2:-}; shift ;;
    --tetragon) tetragon=1 ;;
    -h|--help) sed -n '5,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "host-prepare: argumento desconhecido: $1" >&2; exit 2 ;;
  esac
  shift
done
case "$cmd" in status|update|harden) ;; *) echo "host-prepare: use status, update ou harden" >&2; exit 2 ;; esac
for p in $ssh_port $ssh_keep $extra_ports; do
  case "$p" in ''|*[!0-9]*) echo "host-prepare: porta inválida: $p" >&2; exit 2 ;; esac
  [ "${#p}" -le 5 ] && [ "$p" -ge 1 ] && [ "$p" -le 65535 ] || { echo "host-prepare: porta inválida: $p (use 1 a 65535)" >&2; exit 2; }
done
# Troca de porta do SSH não tranca o administrador fora: a porta antiga segue no sshd e no firewall até ele entrar pela
# nova e rodar o harden de novo sem --ssh-keep-port.
[ "$ssh_keep" = "$ssh_port" ] && ssh_keep=""
[ -z "$ssh_keep" ] || extra_ports="$extra_ports $ssh_keep"

has() { command -v "$1" >/dev/null 2>&1; }
say() { printf '%s|%s|%s\n' "$1" "$2" "$3"; }
os_field() { sed -n "s/^$1=//p" "$ROOT/etc/os-release" 2>/dev/null | head -1 | sed -e 's/^"//' -e 's/"$//'; }
FAILED=0
act() {
  _desc=$1; shift
  if [ "$dry" = 1 ]; then printf '  + %s\n' "$_desc"; return 0; fi
  printf '  - %s\n' "$_desc"
  "$@" || { echo "host-prepare: falhou: $_desc" >&2; FAILED=1; return 1; }
}
put() { # put <modo> <destino>: conteúdo na entrada padrão; só reescreve se mudou, e wrote diz se mudou
  wrote=""
  t=$(mktemp "${TMPDIR:-/tmp}/possessio-hp.XXXXXX") || return 1
  cat >"$t"
  if cmp -s "$t" "$ROOT$2" 2>/dev/null; then rm -f "$t"; return 0; fi
  wrote=1
  act "arquivo $2 ($1)" sh -c 'mkdir -p "$(dirname "$2")" && cp "$1" "$2.tmp" && chmod "$3" "$2.tmp" && mv -f "$2.tmp" "$2"' _ "$t" "$ROOT$2" "$1"
  rm -f "$t"
}

ID=$(os_field ID); LIKE=$(os_field ID_LIKE)
PM=""
case " $ID $LIKE " in
  *" debian "*|*" ubuntu "*) PM=apt ;;
  *" rhel "*|*" fedora "*|*" centos "*|*" amzn "*) if has dnf; then PM=dnf; else PM=yum; fi ;;
  *" suse "*|*" opensuse "*|*" sles "*) PM=zypper ;;
  *" alpine "*) PM=apk ;;
esac
LSMK=none
[ "$(head -c 1 "$ROOT/sys/module/apparmor/parameters/enabled" 2>/dev/null)" = Y ] && LSMK=apparmor
[ -r "$ROOT/sys/fs/selinux/enforce" ] && LSMK=selinux

# ------------------------------------------------------------------ atualizações (BK-CD40..CD43)

apt_cache_age_h() { # horas desde o último apt-get update bem-sucedido
  f="$ROOT/var/lib/apt/periodic/update-success-stamp"
  [ -f "$f" ] || f="$ROOT/var/cache/apt/pkgcache.bin"
  [ -f "$f" ] || { echo 9999; return; }
  now=$(date +%s); then_=$(date -r "$f" +%s 2>/dev/null || stat -c %Y "$f" 2>/dev/null || echo 0)
  echo $(((now - then_) / 3600))
}

pending_updates() { # imprime a quantidade, ou "?" quando não dá para saber
  case "$PM" in
    apt) [ "$(apt_cache_age_h)" -le 24 ] || { echo "?"; return; }
         apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null | grep -c '^Inst ' ;;
    dnf|yum) "$PM" -q check-update >/dev/null 2>&1; rc=$?
         case $rc in 0) echo 0 ;; 100) "$PM" -q check-update 2>/dev/null | grep -c '^[A-Za-z0-9]' ;; *) echo "?" ;; esac ;;
    zypper) zypper -q -n lu 2>/dev/null | grep -c '^v ' ;;
    apk) apk -u list 2>/dev/null | grep -c . ;;
    *) echo "?" ;;
  esac
}

reboot_needed() { # 0 = precisa reiniciar (motivo na saída)
  [ -f "$ROOT/var/run/reboot-required" ] && { echo "pedido pelo gerenciador de pacotes (/var/run/reboot-required)"; return 0; }
  [ -f "$ROOT/run/reboot-required" ] && { echo "pedido pelo gerenciador de pacotes (/run/reboot-required)"; return 0; }
  if has needs-restarting; then needs-restarting -r >/dev/null 2>&1; [ $? = 1 ] && { echo "needs-restarting -r"; return 0; }; fi
  run=$(uname -r 2>/dev/null)
  newest=$(for k in "$ROOT"/boot/vmlinuz-*; do [ -f "$k" ] && printf '%s\n' "${k##*/vmlinuz-}"; done | grep -v rescue | sort -V 2>/dev/null | tail -1)
  if [ -n "$newest" ] && [ -n "$run" ] && [ "$newest" != "$run" ] \
     && [ "$(printf '%s\n%s\n' "$run" "$newest" | sort -V | tail -1)" = "$newest" ]; then
    echo "kernel $newest instalado, $run em uso"; return 0
  fi
  return 1
}

status_updates() {
  if [ -z "$PM" ]; then say warn host.updates "gerenciador de pacotes desconhecido: confirme as atualizações à mão"; return; fi
  n=$(pending_updates)
  if [ -n "$accept_no_updates" ] || [ -f "$ROOT/etc/possessio/accept-no-updates" ]; then
    say warn host.updates "atualização dispensada pelo operador: $(cat "$ROOT/etc/possessio/accept-no-updates" 2>/dev/null || echo "$accept_no_updates")"
  elif [ "$n" = "?" ]; then say block host.updates "não foi possível saber se há atualizações (cache de pacotes velho ou repositório inacessível): rode prepare"
  elif [ "$n" -gt 0 ]; then say block host.updates "$n pacote(s) com atualização pendente: rode prepare"
  else say ok host.updates "sem atualizações pendentes ($PM)"; fi
  if why=$(reboot_needed); then say block host.reboot "reinício pendente: $why"; else say ok host.reboot "sem reinício pendente"; fi
}

# A atualização automática de segurança (ligada pelo próprio harden) roda no boot e segura a trava do apt: depois do
# reinício pedido pelo update, o prepare seguinte falhava com "repositório inacessível" (achado na bateria de SOs).
# Espera a trava até 10 minutos, com aviso, em vez de falhar; o zypper espera pela variável dele.
APT_LOCK="-o DPkg::Lock::Timeout=600"
ZYPP_LOCK_TIMEOUT=600; export ZYPP_LOCK_TIMEOUT
# Só o processo que segura a trava: /usr/bin/unattended-upgrade (com ou sem argumentos). O
# unattended-upgrade-shutdown --wait-for-signal fica de pé o tempo todo no Ubuntu e não segura trava nenhuma; casar
# com ele fazia toda instalação esperar os 10 minutos inteiros (achado na VM amd64). Os dois têm o
# mesmo comm truncado (unattended-upgr), então pgrep -x não separa: vale a linha de comando.
UU_RE='unattended-upgrade( |$)'
pm_wait() {
  [ "$dry" = 1 ] && return 0
  [ -n "$ROOT" ] && return 0
  i=0
  while pgrep -x apt-get >/dev/null 2>&1 || pgrep -x apt >/dev/null 2>&1 || pgrep -x dpkg >/dev/null 2>&1 \
        || pgrep -f "$UU_RE" >/dev/null 2>&1 || pgrep -f apt.systemd.daily >/dev/null 2>&1; do
    [ "$i" = 0 ] && echo "  - aguarda o gerenciador de pacotes (atualização automática em andamento)"
    i=$((i + 1)); [ "$i" -ge 120 ] && { echo "host-prepare: o gerenciador de pacotes continua ocupado depois de 10 minutos" >&2; return 1; }
    sleep 5
  done
  return 0
}

do_update() {
  case "$PM" in
    apt)
      pm_wait || return 1
      # shellcheck disable=SC2086
      act "apt-get update" env DEBIAN_FRONTEND=noninteractive apt-get $APT_LOCK update -q || { echo "host-prepare: apt-get update falhou: repositório inacessível ou gerenciador de pacotes ocupado; configure um espelho ou use --accept-no-updates MOTIVO" >&2; return 1; }
      # shellcheck disable=SC2086
      act "apt-get dist-upgrade (todas as atualizações)" env DEBIAN_FRONTEND=noninteractive apt-get $APT_LOCK -y -q \
        -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold dist-upgrade
      # shellcheck disable=SC2086
      act "apt-get autoremove" env DEBIAN_FRONTEND=noninteractive apt-get $APT_LOCK -y -q autoremove --purge ;;
    dnf|yum) act "$PM upgrade --refresh (todas as atualizações)" "$PM" -y upgrade --refresh ;;
    zypper) act "zypper refresh" zypper -n refresh && act "zypper update" zypper -n update ;;
    apk) act "apk update" apk update && act "apk upgrade" apk upgrade ;;
    *) echo "host-prepare: gerenciador de pacotes desconhecido" >&2; return 1 ;;
  esac
}

# ------------------------------------------------------------------ linha de base (BK-CD44..CD52)

# kptr_restrict: 2 esconde endereços do kernel até de root; o Tetragon precisa lê-los (kallsyms) para carregar as
# políticas, então com Tetragon vale 1 (só quem tem CAP_SYSLOG lê). Achado na homologação de 2026-11-30 (BK-CD44).
for p_ in /var/run/tetragon/tetragon.sock /var/run/cilium/tetragon/tetragon.sock /etc/tetragon; do [ -e "$ROOT$p_" ] && tetragon=1; done
grep -qs '^POSSESSIO_TETRAGON=' "$ROOT/etc/possessio/host.env" && tetragon=1
KPTR=2; [ "$tetragon" = 1 ] && KPTR=1
SYSCTL="kernel.kptr_restrict = $KPTR
kernel.dmesg_restrict = 1
kernel.unprivileged_bpf_disabled = 1
kernel.yama.ptrace_scope = 2
kernel.randomize_va_space = 2
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.tcp_syncookies = 1
net.ipv6.conf.all.accept_redirects = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.suid_dumpable = 0"

# sctp: passo de root do nginx2root (ST-742); algif_aead: AF_ALG, a cripto do kernel aberta a qualquer processo.
MODULES='cramfs udf dccp sctp rds tipc usb-storage algif_aead'

ssh_has_keys() { # alguma conta com login tem authorized_keys: só então desligar senha não tranca o operador fora
  for d in "$ROOT"/root "$ROOT"/home/*; do [ -s "$d/.ssh/authorized_keys" ] && return 0; done
  return 1
}

status_baseline() {
  bad=""
  while IFS= read -r l; do
    k=$(printf '%s' "$l" | sed 's/ *=.*//'); want=$(printf '%s' "$l" | sed 's/.*= *//')
    got=$(sysctl -n "$k" 2>/dev/null | tr -s '\t ' ' ')
    [ -z "$got" ] && continue   # chave inexistente neste kernel
    [ "$got" = "$want" ] || bad="$bad $k=$got"
  done <<EOF
$SYSCTL
EOF
  if [ -n "$bad" ]; then say block host.sysctl "sysctl fora da linha de base:$bad"; else say ok host.sysctl "sysctl da linha de base em vigor"; fi

  if has sshd || [ -d "$ROOT/etc/ssh" ]; then
    t=$(sshd -T 2>/dev/null | tr '[:upper:]' '[:lower:]')
    if [ -z "$t" ]; then say warn host.ssh "sshd -T não respondeu: SSH não conferido"
    else
      miss=""
      for e in "permitrootlogin no" "maxauthtries 3" "x11forwarding no" "allowtcpforwarding local"; do
        printf '%s\n' "$t" | grep -qx "$e" || miss="$miss '$e'"
      done
      if ssh_has_keys; then printf '%s\n' "$t" | grep -qx "passwordauthentication no" || miss="$miss 'passwordauthentication no'"
      else say warn host.ssh.keys "nenhuma authorized_keys: senha do SSH mantida para não trancar o acesso"; fi
      if [ -n "$miss" ]; then say block host.ssh "SSH fora da linha de base:$miss"; else say ok host.ssh "SSH só com chave, sem root, túnel só local"; fi
    fi
  fi

  if [ -f "$ROOT/etc/modprobe.d/90-possessio-blacklist.conf" ]; then say ok host.modules "módulos sem uso desligados"
  else say block host.modules "módulos sem uso (cramfs, udf, dccp, sctp, rds, tipc, usb-storage) ainda carregáveis"; fi

  if systemctl is-active --quiet auditd 2>/dev/null && [ -f "$ROOT/etc/audit/rules.d/90-possessio.rules" ]; then say ok host.audit "auditd ativo com as regras da suíte"
  else say block host.audit "auditd inativo ou sem /etc/audit/rules.d/90-possessio.rules"; fi

  case "$PM" in
    apt) if grep -qs 'Unattended-Upgrade "1"' "$ROOT/etc/apt/apt.conf.d/20auto-upgrades" && systemctl is-enabled --quiet apt-daily-upgrade.timer 2>/dev/null; then say ok host.autoupdate "atualização automática de segurança (unattended-upgrades)"
         else say block host.autoupdate "sem atualização automática de segurança (unattended-upgrades)"; fi ;;
    dnf|yum) if systemctl is-enabled --quiet dnf-automatic-install.timer 2>/dev/null || systemctl is-enabled --quiet dnf-automatic.timer 2>/dev/null; then say ok host.autoupdate "atualização automática de segurança (dnf-automatic)"
         else say block host.autoupdate "sem atualização automática de segurança (dnf-automatic)"; fi ;;
    *) say warn host.autoupdate "atualização automática não conferida neste gerenciador ($PM)" ;;
  esac

  if systemctl is-active --quiet chronyd 2>/dev/null || systemctl is-active --quiet chrony 2>/dev/null || systemctl is-active --quiet systemd-timesyncd 2>/dev/null; then
    say ok host.time "sincronização de relógio ativa"
  else say block host.time "sem serviço de sincronização de relógio (chrony ou systemd-timesyncd)"; fi

  case "$LSMK" in
    apparmor) if systemctl is-enabled --quiet apparmor 2>/dev/null; then say ok host.lsm "AppArmor ligado no boot"; else say block host.lsm "AppArmor não ligado no boot"; fi ;;
    selinux) if [ "$(head -c 1 "$ROOT/sys/fs/selinux/enforce")" = 1 ] && grep -qs '^SELINUX=enforcing' "$ROOT/etc/selinux/config"; then say ok host.lsm "SELinux em enforcing, também no boot"
             else say block host.lsm "SELinux fora de enforcing (agora ou no boot)"; fi ;;
    *) say block host.lsm "nenhum LSM no kernel (AppArmor ou SELinux)" ;;
  esac

  if has ufw; then
    if ufw status verbose 2>/dev/null | grep -q 'Status: active' && ufw status verbose 2>/dev/null | grep -qi 'deny (incoming)'; then say ok host.firewall "ufw ativo, entrada negada por padrão"
    else say block host.firewall "ufw inativo ou sem negar entrada por padrão"; fi
  elif has firewall-cmd; then
    if firewall-cmd --state >/dev/null 2>&1; then say ok host.firewall "firewalld ativo"; else say block host.firewall "firewalld inativo"; fi
  else say block host.firewall "sem firewall de host (ufw ou firewalld)"; fi

  if [ -f "$ROOT/etc/security/limits.d/90-possessio.conf" ]; then say ok host.coredump "core dumps desligados"
  else say block host.coredump "core dumps de processos permitidos"; fi

  if has docker && ! docker --version 2>/dev/null | grep -qi podman; then
    j="$ROOT/etc/docker/daemon.json"
    miss=""
    for k in '"live-restore": *true' '"no-new-privileges": *true' '"userland-proxy": *false'; do grep -Eqs "$k" "$j" || miss="$miss $k"; done
    [ "$LSMK" = selinux ] && { grep -Eqs '"selinux-enabled": *true' "$j" || miss="$miss selinux-enabled"; }
    if [ -n "$miss" ]; then say block host.docker "daemon.json do Docker sem:$(printf '%s' "$miss" | sed 's/: \*/=/g; s/"//g'); rode install.sh prepare de novo (ele endurece o daemon quando o Docker já está instalado)"; else say ok host.docker "daemon do Docker endurecido"; fi
  fi
}

do_harden() {
  printf '%s\n' "# possessio (S-0040): linha de base da máquina da proteção" "$SYSCTL" | put 0644 /etc/sysctl.d/90-possessio.conf
  act "sysctl --system" sh -c 'sysctl --system >/dev/null'
  # O apport (Ubuntu) liga fs.suid_dumpable=2 em todo boot, por cima do sysctl: fica desligado (achado na homologação).
  # No 22.04 ele é só script SysV (/etc/init.d/apport, unidade gerada no boot): o teste olhava só a unidade systemd e
  # deixava o apport ligado; o host passava no apply e voltava a bloquear no reinício seguinte (bateria de SOs).
  if [ -f "$ROOT/lib/systemd/system/apport.service" ] || [ -f "$ROOT/usr/lib/systemd/system/apport.service" ] || [ -f "$ROOT/etc/init.d/apport" ]; then
    act "desliga o apport (core dumps de programas com setuid)" sh -c 'systemctl disable --now apport >/dev/null 2>&1; systemctl mask apport >/dev/null 2>&1; update-rc.d apport disable >/dev/null 2>&1; [ -f "$1/etc/default/apport" ] && sed -i "s/^enabled=1/enabled=0/" "$1/etc/default/apport"; sysctl -w fs.suid_dumpable=0 >/dev/null 2>&1; true' _ "$ROOT"
  fi

  # Módulos: squashfs fica liberado onde há snapd (Ubuntu); o resto não serve à pilha.
  { echo "# possessio (S-0040): sistemas de arquivos e protocolos sem uso"; for m in $MODULES; do echo "install $m /bin/false"; echo "blacklist $m"; done; } \
    | put 0644 /etc/modprobe.d/90-possessio-blacklist.conf

  pw=""
  ssh_has_keys && pw="PasswordAuthentication no
KbdInteractiveAuthentication no"
  if [ -d "$ROOT/etc/ssh" ]; then
    printf '%s\n' "# possessio (S-0040): SSH só com chave, sem root; túnel só local (-L, o caminho até a console), nunca reverso" "Port $ssh_port" ${ssh_keep:+"Port $ssh_keep"} "PermitRootLogin no" \
      ${pw:+"$pw"} "X11Forwarding no" "AllowTcpForwarding local" "AllowAgentForwarding no" "MaxAuthTries 3" \
      "ClientAliveInterval 300" "ClientAliveCountMax 2" "LogLevel VERBOSE" | put 0600 /etc/ssh/sshd_config.d/00-possessio.conf
    # No sshd vale a primeira ocorrência: imagens de nuvem trazem 01-permitrootlogin.conf (Oracle 9), então a suíte vem
    # em 00-; o 10- de versões anteriores perderia para elas e sai.
    if [ -f "$ROOT/etc/ssh/sshd_config.d/10-possessio.conf" ]; then
      act "remove o 10-possessio.conf antigo (agora 00-possessio.conf)" rm -f "$ROOT/etc/ssh/sshd_config.d/10-possessio.conf"
    fi
    # RHEL 8 e outros sem Include: a linha entra no topo (a primeira ocorrência vale no sshd).
    # openSUSE/SLES 16 não têm /etc/ssh/sshd_config: o do fornecedor (/usr/etc/ssh) já inclui o sshd_config.d.
    if [ ! -f "$ROOT/etc/ssh/sshd_config" ]; then
      grep -Eqs '^[Ii]nclude[[:space:]]+/etc/ssh/sshd_config.d/' "$ROOT/usr/etc/ssh/sshd_config" \
        || echo "host-prepare: sem /etc/ssh/sshd_config e o do fornecedor não inclui sshd_config.d: confira o SSH à mão" >&2
    elif ! grep -Eqs '^[Ii]nclude[[:space:]]+/etc/ssh/sshd_config.d/' "$ROOT/etc/ssh/sshd_config"; then
      act "Include do sshd_config.d no sshd_config" sh -c 'printf "Include /etc/ssh/sshd_config.d/*.conf\n" | cat - "$1" >"$1.tmp" && mv "$1.tmp" "$1"' _ "$ROOT/etc/ssh/sshd_config"
    fi
    # Configuração inválida não recarrega: o SSH atual continua de pé.
    act "valida e recarrega o sshd" sh -c 'sshd -t && { systemctl reload ssh 2>/dev/null || systemctl reload sshd; }'
  fi

  case "$PM" in
    apt) pm_wait
      # shellcheck disable=SC2086
      act "instala auditd, unattended-upgrades, chrony e ufw" env DEBIAN_FRONTEND=noninteractive apt-get $APT_LOCK -y -q install auditd unattended-upgrades chrony ufw apparmor apparmor-utils ;;
    dnf|yum) act "instala audit, dnf-automatic, chrony e firewalld" "$PM" -y install audit dnf-automatic chrony firewalld policycoreutils-python-utils ;;
    zypper) act "instala audit, chrony e firewalld" zypper -n install audit chrony firewalld ;;
    apk) act "instala audit e chrony" apk add audit chrony ;;
  esac

  audit_rules() {
    cat <<'EOF'
# possessio (S-0040): trilha do host para as identidades, o tempo, os módulos e a pilha.
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/sudoers -p wa -k privilege
-w /etc/sudoers.d -p wa -k privilege
-w /etc/ssh/sshd_config -p wa -k sshd
-w /etc/ssh/sshd_config.d -p wa -k sshd
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules
-w /etc/possessio -p wa -k possessio
-w /opt/possessio -p wa -k possessio
-w /etc/docker -p wa -k runtime
-w /var/run/docker.sock -p rwxa -k runtime
-w /run/podman/podman.sock -p rwxa -k runtime
EOF
  }
  [ "$dry" = 1 ] || mkdir -p "$ROOT/etc/possessio" "$ROOT/opt/possessio"   # para a trilha já vigiar os dois
  # Só vigia caminho que existe: o auditctl novo recusa a regra toda por um caminho ausente (achado no openSUSE 16).
  audit_rules | while IFS= read -r l; do
    case "$l" in "-w "*) wp=${l#-w }; wp=${wp%% *}; [ -e "$ROOT$wp" ] || continue ;; esac
    printf '%s\n' "$l"
  done | put 0640 /etc/audit/rules.d/90-possessio.rules
  act "liga o auditd e carrega as regras" sh -c 'systemctl enable --now auditd && { augenrules --load >/dev/null 2>&1 || service auditd reload >/dev/null 2>&1 || true; }'

  case "$PM" in
    apt) printf '%s\n' 'APT::Periodic::Update-Package-Lists "1";' 'APT::Periodic::Unattended-Upgrade "1";' | put 0644 /etc/apt/apt.conf.d/20auto-upgrades
         act "liga os timers do apt e o unattended-upgrades" systemctl enable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades ;;
    dnf|yum)
      if [ -f "$ROOT/etc/dnf/automatic.conf" ]; then
        act "dnf-automatic: só segurança, aplica" sh -c 'sed -i -e "s/^upgrade_type *=.*/upgrade_type = security/" -e "s/^apply_updates *=.*/apply_updates = yes/" "$1"' _ "$ROOT/etc/dnf/automatic.conf"
      fi
      act "liga o dnf-automatic" systemctl enable --now dnf-automatic.timer ;;
  esac

  act "liga a sincronização do relógio" sh -c 'systemctl enable --now chrony 2>/dev/null || systemctl enable --now chronyd 2>/dev/null || systemctl enable --now systemd-timesyncd'

  case "$LSMK" in
    apparmor) act "AppArmor ligado no boot" systemctl enable --now apparmor ;;
    selinux)
      act "SELinux enforcing no boot" sh -c 'sed -i "s/^SELINUX=.*/SELINUX=enforcing/" "$1"' _ "$ROOT/etc/selinux/config"
      act "SELinux enforcing agora" setenforce 1 ;;
  esac

  # Firewall de entrada: só SSH, a borda (8443) e o que o operador pedir; o resto negado.
  if has ufw || [ "$PM" = apt ]; then
    act "ufw: nega entrada, libera $ssh_port/tcp, 8443/tcp${extra_ports:+ e$extra_ports}" sh -c '
      ufw default deny incoming && ufw default allow outgoing && ufw allow "$1/tcp" && ufw allow 8443/tcp &&
      for p in $2; do ufw allow "$p/tcp" || exit 1; done && ufw --force enable' _ "$ssh_port" "$extra_ports"
  elif has firewall-cmd || [ "$PM" = dnf ] || [ "$PM" = yum ]; then
    act "firewalld: libera ssh, 8443/tcp${extra_ports:+ e$extra_ports}" sh -c '
      systemctl enable --now firewalld && firewall-cmd --permanent --add-port="$1/tcp" && firewall-cmd --permanent --add-port=8443/tcp &&
      for p in $2; do firewall-cmd --permanent --add-port="$p/tcp" || exit 1; done && firewall-cmd --reload' _ "$ssh_port" "$extra_ports"
  fi

  # O ufw aplica o próprio sysctl.conf ao ligar (log_martians=0): alinha com a linha de base e reaplica no fim.
  if [ -f "$ROOT/etc/ufw/sysctl.conf" ] && grep -q '^net/ipv4/conf/all/log_martians=0' "$ROOT/etc/ufw/sysctl.conf"; then
    act "ufw: log_martians=1 no sysctl do ufw" sed -i 's|^net/ipv4/conf/all/log_martians=0|net/ipv4/conf/all/log_martians=1|' "$ROOT/etc/ufw/sysctl.conf"
  fi
  act "sysctl --system (depois do firewall)" sh -c 'sysctl --system >/dev/null'

  printf '%s\n' "# possessio (S-0040): sem core dump" "* hard core 0" | put 0644 /etc/security/limits.d/90-possessio.conf
  printf '%s\n' "[Coredump]" "Storage=none" "ProcessSizeMax=0" | put 0644 /etc/systemd/coredump.conf.d/90-possessio.conf
  # Anos no mesmo host (S-0055, BK-LG03): o journal do sistema não cresce sem limite nem come a reserva do disco.
  # Os logs da pilha não passam por aqui (json-file com max-size no daemon.json; cotas do possessio-ops).
  printf '%s\n' "[Journal]" "SystemMaxUse=1G" "SystemKeepFree=4G" "MaxRetentionSec=400day" | put 0644 /etc/systemd/journald.conf.d/90-possessio.conf
  act "aplica o limite do journal" sh -c 'systemctl restart systemd-journald >/dev/null 2>&1 || true'

  if has docker && ! docker --version 2>/dev/null | grep -qi podman; then
    j=/etc/docker/daemon.json
    # O dockerd recusa chave desconhecida: a marca de "arquivo da suíte" fica ao lado, em daemon.json.possessio.
    # O daemon.json do pacote da distribuição (openSUSE traz um), sem alteração, pode ser trocado: fica uma cópia.
    vendor_unmodified() {
      if command -v rpm >/dev/null 2>&1 && rpm -qf "$ROOT$j" >/dev/null 2>&1; then ! rpm -Vf "$ROOT$j" 2>/dev/null | grep -q " $j$"; return; fi
      if command -v dpkg >/dev/null 2>&1 && dpkg -S "$j" >/dev/null 2>&1; then ! dpkg --verify "$(dpkg -S "$j" | cut -d: -f1)" 2>/dev/null | grep -q " $j$"; return; fi
      return 1
    }
    if [ -s "$ROOT$j" ] && [ ! -f "$ROOT$j.possessio" ] && vendor_unmodified; then
      act "guarda o daemon.json do pacote em daemon.json.possessio-orig" cp -p "$ROOT$j" "$ROOT$j.possessio-orig"
      act "libera o daemon.json do pacote para a versão da suíte" rm -f "$ROOT$j"
    fi
    if [ -s "$ROOT$j" ] && [ ! -f "$ROOT$j.possessio" ]; then
      echo "host-prepare: $j já existe e não é da suíte: confira à mão live-restore, no-new-privileges, userland-proxy${LSMK:+, selinux-enabled}" >&2; FAILED=1
    else
      se=""; [ "$LSMK" = selinux ] && se='
  "selinux-enabled": true,'
      put 0644 "$j" <<EOF
{
  "live-restore": true,
  "no-new-privileges": true,
  "userland-proxy": false,$se
  "log-driver": "json-file",
  "log-opts": { "max-size": "10m", "max-file": "5" }
}
EOF
      new=$wrote
      echo "gerado por deploy/container/host-prepare.sh (S-0040); apague para editar daemon.json à mão" | put 0644 "$j.possessio"
      # Configuração inválida não derruba o Docker: valida antes de reiniciar. Igual e já em vigor, não reinicia (BK-CD87).
      [ -z "$new" ] && [ "$(docker info --format '{{.LiveRestoreEnabled}}' 2>/dev/null)" = true ] \
        || act "valida e reinicia o Docker com a configuração nova" sh -c 'dockerd --validate --config-file "$1" >/dev/null && systemctl restart docker' _ "$ROOT$j"
    fi
  fi
}

# ------------------------------------------------------------------ principal

case "$cmd" in
  status) status_updates; status_baseline ;;
  update)
    if [ -n "$accept_no_updates" ]; then
      printf '%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ) $accept_no_updates" | put 0644 /etc/possessio/accept-no-updates
      exit "$FAILED"
    fi
    do_update || exit 1
    [ "$dry" = 1 ] && exit 0
    if why=$(reboot_needed); then echo "host-prepare: reinicie a máquina ($why) e rode prepare de novo"; exit 3; fi
    [ "$FAILED" = 0 ] || exit 1 ;;
  harden) do_harden; [ "$FAILED" = 0 ] || exit 1 ;;
esac
exit 0
