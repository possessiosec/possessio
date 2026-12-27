#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# S-0040 BK-CD10..CD28, BK-CD40..CD52: install.sh e host-prepare.sh contra hosts falsos (raiz em diretório, PATH só com
# stubs e utilitários básicos). Sem rede, sem root, sem Docker. SH=dash|busybox sh escolhe o interpretador.
. "$(dirname "$0")/../../hardening/test/lib.sh"
C="$H_ROOT/deploy/container"
SH=$(command -v "${SH:-sh}") || { echo "interpretador ausente: ${SH:-sh}" >&2; exit 1; }
H_TMP=$(mktemp -d "${TMPDIR:-/tmp}/possessio-install.XXXXXX")
export STUB_LOG="$H_TMP/calls.log"

# bin <ferramentas stub...>: PATH novo com os stubs pedidos e só os utilitários reais de que os scripts precisam.
bin() {
  B="$H_TMP/bin.$RANDOM"; mkdir -p "$B"
  for t in sh sed awk grep head cat mktemp rm mkdir chmod chown cp mv ln date basename dirname tr sort wc id cut \
           touch ls cmp env stat tail find true; do
    p=$(command -v "$t") && ln -s "$p" "$B/$t"
  done
  # S-0052: fail2ban é obrigatório; todo host falso o tem (ativo, jail do SSH) salvo NOF2B=1.
  [ -n "${NOF2B:-}" ] || set -- "$@" fail2ban-client fail2ban-server
  for t in "$@"; do ln -sf "$C/test/stub" "$B/$t"; done
  echo "$B"
}

# host <dir> <ID> <VERSION_ID> <lsm apparmor|selinux|selinux-permissive|none>: raiz falsa mínima de um Linux.
host() {
  R=$1; rm -rf "$R"; mkdir -p "$R/etc" "$R/proc/self" "$R/sys/fs/cgroup" "$R/run"
  printf 'ID=%s\nVERSION_ID="%s"\nPRETTY_NAME="%s %s"\n' "$2" "$3" "$2" "$3" >"$R/etc/os-release"
  case "$2" in rocky|rhel|almalinux|ol|amzn) echo 'ID_LIKE="rhel fedora"' >>"$R/etc/os-release" ;; ubuntu) echo 'ID_LIKE=debian' >>"$R/etc/os-release" ;; esac
  printf 'Name:\tx\nSeccomp:\t0\n' >"$R/proc/self/status"
  # S-0053: toda máquina da proteção precisa de base protegida; o padrão dos testes é a provisória (Tetragon).
  [ -n "${NOBASE:-}" ] || { mkdir -p "$R/var/run/tetragon" && : >"$R/var/run/tetragon/tetragon.sock"; }
  : >"$R/sys/fs/cgroup/cgroup.controllers"
  echo "MemTotal:       16000000 kB" >"$R/proc/meminfo"
  printf 'processor\t: %s\n' 0 1 2 3 >"$R/proc/cpuinfo"
  case "$4" in
    apparmor) mkdir -p "$R/sys/module/apparmor/parameters" && echo Y >"$R/sys/module/apparmor/parameters/enabled" ;;
    selinux) mkdir -p "$R/sys/fs/selinux" && echo 1 >"$R/sys/fs/selinux/enforce" ;;
    selinux-permissive) mkdir -p "$R/sys/fs/selinux" && echo 0 >"$R/sys/fs/selinux/enforce" ;;
  esac
}

# run <PATH> <args...>: install.sh com o root falso em $R
run() { local p=$1; shift; H_OUT=$(env -i PATH="$p" HOME="$H_TMP" TMPDIR="$H_TMP" STUB_LOG="$STUB_LOG" POSSESSIO_HOST_ROOT="$R" \
  POSSESSIO_SKIP_HOST_PREPARE="${SKIPHP-1}" $STUBENV "$SH" "$C/install.sh" "$@" 2>&1); H_RC=$?; }
hp() { local p=$1; shift; H_OUT=$(env -i PATH="$p" HOME="$H_TMP" TMPDIR="$H_TMP" STUB_LOG="$STUB_LOG" POSSESSIO_HOST_ROOT="$R" \
  $STUBENV "$SH" "$C/host-prepare.sh" "$@" 2>&1); H_RC=$?; }

R="$H_TMP/root"
DOCKER="STUB_DOCKER_VERSION=27.3.1 STUB_COMPOSE_VERSION=2.29.7"
PODMAN="STUB_PODMAN_VERSION=5.2.2 STUB_DCOMPOSE_VERSION=2.30.3 STUB_PODMAN_SE=true"
BD=$(bin uname docker cosign timedatectl ss apparmor_parser systemctl df)
BP=$(bin uname podman docker-compose cosign timedatectl ss semanage restorecon systemctl df)

echo "== detecção (check)"
host "$R" ubuntu 24.04 apparmor
STUBENV=$DOCKER run "$BD" check
h_expect "Ubuntu 24.04 amd64, Docker, AppArmor: pronto" 0 "lsm=apparmor"
STUBENV=$DOCKER run "$BD" check --json
if command -v bun >/dev/null 2>&1; then
  printf '%s' "$H_OUT" | bun -e 'const j=JSON.parse(await Bun.stdin.text()); if(j.lsm!=="apparmor"||j.arch!=="amd64"||j.blocking!==false||!j.findings.length) process.exit(1)' \
    && h_pass "--json é um objeto válido com lsm, arch e findings" || h_failed "--json válido" "$H_OUT"
else h_expect "--json tem lsm" 0 '"lsm":"apparmor"'; fi

# Validade da CA interna (BK-CR04): aviso com 90 dias, sem bloquear.
BO="$BD:$H_TMP/openssl-bin"; mkdir -p "$H_TMP/openssl-bin"; ln -sf "$(command -v openssl)" "$H_TMP/openssl-bin/openssl"
for d in 91 89; do rm -rf "$R/etc/possessio/ca"; POSSESSIO_CA_DAYS=$d bash "$H_ROOT/deploy/hardening/mtls/lab-ca.sh" "$R/etc/possessio/ca" --ca-only >/dev/null 2>&1
  STUBENV=$DOCKER run "$BO" check; if [ "$d" = 89 ]; then h_expect "CA a 89 dias do fim: avisa com o comando" 0 "rotate-ca --yes"; else h_expect "CA a 91 dias: válida" 0 "CA interna válida até"; fi; done
rm -rf "$R/etc/possessio/ca"
STUBENV="$DOCKER STUB_UNAME_M=aarch64" run "$BD" check; h_expect "arm64 aceito" 0 "linux/arm64"
STUBENV="$DOCKER STUB_UNAME_M=armv7l" run "$BD" check; h_expect "armv7 recusado, aponta o sensor" 1 "possessio-sensor"
STUBENV="$DOCKER STUB_UNAME_S=Darwin" run "$BD" check; h_expect "fora do Linux recusado" 1 "não é Linux"
STUBENV="$DOCKER STUB_UNAME_R=3.10.0-1160.el7.x86_64" run "$BD" check; h_expect "kernel 3.10 recusado" 1 "abaixo de 4.18"

mkdir -p "$R/proc/sys/fs/binfmt_misc" && printf 'enabled\ninterpreter /usr/bin/qemu-aarch64\n' >"$R/proc/sys/fs/binfmt_misc/qemu-aarch64"
STUBENV=$DOCKER run "$BD" check; h_expect "emulação QEMU vira aviso" 0 "qemu-aarch64"
rm -rf "$R/proc/sys/fs/binfmt_misc"

printf 'Name:\tx\n' >"$R/proc/self/status"
STUBENV=$DOCKER run "$BD" check; h_expect "kernel sem seccomp recusado" 1 "sem filtros seccomp"
printf 'Name:\tx\nSeccomp:\t0\n' >"$R/proc/self/status"
STUBENV="$DOCKER STUB_DOCKER_SECOPTS=[\"name=apparmor\"]" run "$BD" check; h_expect "runtime sem seccomp recusado" 1 "não relata seccomp"

STUBENV="$DOCKER STUB_DOCKER_SECOPTS=[\"name=apparmor\",\"name=seccomp\",\"name=rootless\"]" run "$BD" check
h_expect "Docker rootless com AppArmor recusado" 1 "rootless"
STUBENV="STUB_DOCKER_VERSION=19.03.1 STUB_COMPOSE_VERSION=2.29.7" run "$BD" check; h_expect "Docker 19.03 recusado" 1 "abaixo de 20.10"
STUBENV="STUB_DOCKER_VERSION=27.3.1 STUB_COMPOSE_VERSION=2.12.0" run "$BD" check; h_expect "Compose 2.12 recusado" 1 "abaixo de 2.20"
STUBENV="STUB_DOCKER_VERSION=27.3.1" run "$BD" check; h_expect "sem Compose v2 recusado" 1 "sem Compose v2"
STUBENV="$DOCKER DOCKER_HOST=tcp://10.0.0.5:2375" run "$BD" check; h_expect "DOCKER_HOST por TCP recusado" 1 "só socket unix"
STUBENV="" run "$(bin uname cosign timedatectl ss)" check; h_expect "sem runtime recusado" 1 "nenhum runtime"
STUBENV="STUB_COMPOSE_VERSION=2.29.7" run "$BD" check; h_expect "daemon parado recusado" 1 "não respondeu"
STUBENV="" run "$(bin uname cosign timedatectl ss)" check; h_expect "sem Docker no Ubuntu 24.04: aponta o prepare, que instala" 1 "rode install.sh prepare"
host "$R" amzn 2023 apparmor
STUBENV="" run "$(bin uname cosign timedatectl ss)" check; h_expect "sem Docker fora da instalação automática: mensagem de sempre" 1 "pelos repositórios oficiais"

echo "== Docker Engine sozinho (docker-install.sh)"
# dk <PATH> <args...>: docker-install.sh com o root falso em $R
dk() { local p=$1; shift; H_OUT=$(env -i PATH="$p" HOME="$H_TMP" TMPDIR="$H_TMP" STUB_LOG="$STUB_LOG" POSSESSIO_HOST_ROOT="$R" \
  $STUBENV "$SH" "$C/docker-install.sh" "$@" 2>&1); H_RC=$?; }
BN=$(bin uname)
# Cliente pode ter qualquer sistema da lista de suporte: onde o Docker tem repositório oficial, instala sozinho.
for os in "ubuntu 22.04" "ubuntu 24.04" "ubuntu 26.04" "debian 12" "debian 13.1" "rhel 8.10" "rhel 9.6" "rhel 10.0" \
          "rocky 8.10" "rocky 9.5" "rocky 10.0" "almalinux 8.10" "almalinux 9.4" "almalinux 10.0" "ol 8.10" "ol 9.8" "ol 10.0" \
          "centos 9" "centos 10"; do
  set -- $os; host "$R" "$1" "$2" none
  STUBENV="" dk "$BN" can-install; h_expect "sem Docker, $os: instala sozinho" 0
done
for os in "amzn 2023" "sles 15.7" "opensuse-leap 16.0" "fedora 43" "debian 11" "ubuntu 20.04"; do
  set -- $os; host "$R" "$1" "$2" none
  STUBENV="" dk "$BN" can-install; h_expect "sem Docker, $os: fora da instalação automática" 1
done
host "$R" amzn 2023 none
STUBENV="" dk "$BN" ensure; h_expect "Amazon Linux 2023: diz o pacote da própria distribuição" 1 "dnf install docker"
host "$R" sles 15.7 none
STUBENV="" dk "$BN" ensure; h_expect "SLES: diz o pacote da própria distribuição" 1 "zypper install docker"
host "$R" debian 12 none
STUBENV="" dk "$BN" ensure --dry-run
h_expect "Debian 12 sem Docker, dry-run: repositório debian do Docker" 0 "(debian bookworm"
host "$R" debian 13.1 none
STUBENV="" dk "$BN" ensure --dry-run; h_expect "Debian 13: trixie" 0 "(debian trixie"
host "$R" ubuntu 22.04 none
STUBENV="" dk "$BN" ensure --dry-run; h_expect "Ubuntu 22.04: jammy" 0 "(ubuntu jammy"
host "$R" ol 8.10 none
STUBENV="" dk "$BN" ensure --dry-run; h_expect "Oracle 8: repositório rhel 8 (o centos 8 do Docker parou na 26.1)" 0 "(rhel 8)"
host "$R" almalinux 10.0 none
STUBENV="" dk "$BN" ensure --dry-run; h_expect "AlmaLinux 10: repositório centos 10" 0 "(centos 10)"
host "$R" rhel 10.0 none
STUBENV="" dk "$BN" ensure --dry-run; h_expect "RHEL 10: repositório rhel 10" 0 "(rhel 10)"
# Derivada pelo ID_LIKE e pelo codinome da base (Linux Mint, Pop!_OS, CentOS Stream e afins).
host "$R" linuxmint 22 none; printf 'ID_LIKE="ubuntu debian"\nUBUNTU_CODENAME=noble\n' >>"$R/etc/os-release"
STUBENV="" dk "$BN" ensure --dry-run; h_expect "derivada do Ubuntu 24.04: repositório ubuntu noble" 0 "(ubuntu noble"
host "$R" eurolinux 9.4 none; echo 'ID_LIKE="rhel fedora centos"' >>"$R/etc/os-release"
STUBENV="" dk "$BN" ensure --dry-run; h_expect "derivada do RHEL 9 pelo ID_LIKE: repositório centos 9" 0 "(centos 9)"
# ID_LIKE vale por palavra inteira, e derivada sem versão ou codinome da base mapeável recusa em vez de chutar.
host "$R" foolinux 9.4 none; echo 'ID_LIKE="rhelx fedora"' >>"$R/etc/os-release"
STUBENV="" dk "$BN" ensure --dry-run; h_expect "ID_LIKE rhelx não é rhel" 1 "fora da instalação automática"
host "$R" foolinux 7.9 none; echo 'ID_LIKE="rhel fedora centos"' >>"$R/etc/os-release"
STUBENV="" dk "$BN" ensure --dry-run; h_expect "derivada do RHEL 7: versão sem repositório, recusa" 1 "fora da instalação automática"
host "$R" foomint 21 none; echo 'ID_LIKE="ubuntu debian"' >>"$R/etc/os-release"
STUBENV="" dk "$BN" ensure --dry-run; h_expect "derivada do Ubuntu sem UBUNTU_CODENAME: recusa" 1 "fora da instalação automática"
host "$R" fooos 12 none; printf 'ID_LIKE="debian"\nVERSION_CODENAME=kali-rolling\n' >>"$R/etc/os-release"
STUBENV="" dk "$BN" ensure --dry-run; h_expect "derivada do Debian com codinome próprio: recusa" 1 "fora da instalação automática"
# Docker quebrado no cliente: daemon parado com unidade systemd volta com enable --now; sem unidade, para e explica.
host "$R" ubuntu 24.04 none; rm -f "$STUB_LOG.started"
STUBENV="STUB_DOCKER_UNIT=1 STUB_COMPOSE_VERSION=2.29.7" dk "$BD" can-start; h_expect "daemon parado com unidade: dá para ligar" 0
STUBENV="STUB_COMPOSE_VERSION=2.29.7" dk "$BD" can-start; h_expect "daemon parado sem unidade: não liga" 1
STUBENV="STUB_DOCKER_UNIT=1 STUB_DOCKER_MASKED=1 STUB_COMPOSE_VERSION=2.29.7" dk "$BD" can-start; h_expect "serviço docker mascarado: não liga" 1
rm -f "$STUB_LOG.started"
STUBENV="STUB_DOCKER_UNIT=1 STUB_DOCKER_MASKED=1 STUB_DOCKER_VERSION_AFTER_START=27.3.1 STUB_COMPOSE_VERSION=2.29.7 POSSESSIO_DOCKER_WAIT=1" dk "$BD" ensure
h_expect "serviço docker mascarado: para e diz como desmascarar" 1 "mascarado"
[ ! -f "$STUB_LOG.started" ] && h_pass "serviço mascarado não recebe enable --now" || h_failed "serviço mascarado recebeu enable --now"
rm -f "$STUB_LOG.started"
STUBENV="$DOCKER" dk "$BD" can-start; h_expect "daemon de pé: nada a ligar" 1
STUBENV="STUB_DOCKER_UNIT=1 STUB_DOCKER_VERSION_AFTER_START=27.3.1 STUB_COMPOSE_VERSION=2.29.7 POSSESSIO_DOCKER_WAIT=2" dk "$BD" ensure
h_expect "Docker com daemon parado: liga e segue" 0 "ligado pelo instalador"
rm -f "$STUB_LOG.started"
grep -q 'docker-install.sh" can-start' "$C/wizard.sh" && h_pass "etapa 1 não recusa Docker parado que a etapa 4 liga" || h_failed "etapa 1 recusa Docker parado"
host "$R" ubuntu 20.04 none
STUBENV="" dk "$BN" ensure; h_expect "fora da lista: para com a mensagem de sempre" 1 "pelo repositório oficial do Docker"
host "$R" ubuntu 24.04 none
STUBENV="STUB_UNAME_M=s390x" dk "$BN" can-install; h_expect "CPU sem pacote do Docker: não instala" 1
STUBENV="POSSESSIO_DOCKER_INSTALL=no" dk "$BN" ensure; h_expect "POSSESSIO_DOCKER_INSTALL=no desliga" 1 "desligada"
STUBENV="$DOCKER" dk "$BD" can-install; h_expect "Docker presente: nada a instalar" 1
STUBENV="$DOCKER" dk "$BD" ensure; h_expect "Docker 27.3 e Compose 2.29: só confere" 0 "nada a fazer"
STUBENV="STUB_DOCKER_VERSION=19.03.15 STUB_COMPOSE_VERSION=2.29.7" dk "$BD" ensure; h_expect "Docker 19.03: para e não troca" 1 "não troca um Docker existente"
STUBENV="STUB_DOCKER_VERSION=27.3.1 STUB_COMPOSE_VERSION=2.12.0" dk "$BD" ensure; h_expect "Compose 2.12: para e não troca" 1 "não troca um Docker existente"
STUBENV="STUB_DOCKER_VERSION=27.3.1" dk "$BD" ensure; h_expect "Docker sem Compose v2: aponta o docker-compose-plugin" 1 "docker-compose-plugin"
STUBENV="STUB_DOCKER_PODMAN=1 STUB_DOCKER_VERSION=5.2.2" dk "$BD" ensure; h_expect "docker que é o Podman: não remove sozinho" 1 "Podman"
STUBENV="STUB_COMPOSE_VERSION=2.29.7 POSSESSIO_DOCKER_WAIT=1" dk "$BD" ensure; h_expect "Docker com daemon parado que não volta: não reinstala" 1 "não respondeu"
STUBENV="" dk "$BN" ensure --dry-run
h_expect "Ubuntu 24.04 sem Docker, dry-run: repositório oficial e chave conferida" 0 "impressão digital 9DC858229FC7DD38854AE2D88D81803C0EBFCD88 conferida"
printf '%s' "$H_OUT" | grep -q "docker-compose-plugin" && h_pass "dry-run instala o plugin Compose" || h_failed "dry-run sem docker-compose-plugin" "$H_OUT"
host "$R" rocky 9.5 none
STUBENV="" dk "$BN" ensure --dry-run
h_expect "Rocky 9 sem Docker, dry-run: repositório centos do Docker e chave conferida" 0 "impressão digital 060A61C51B558A7F742B77AAC52FEB6B621E9F35 conferida"
printf '%s' "$H_OUT" | grep -q "(centos 9)" && h_pass "Rocky usa o repositório centos do Docker" || h_failed "Rocky sem repositório centos" "$H_OUT"
grep -v '^#' "$C/docker-install.sh" | grep -q 'get\.docker\.com' && h_failed "docker-install.sh não pode usar get.docker.com" || h_pass "sem script de conveniência (get.docker.com)"
host "$R" ubuntu 24.04 apparmor

host "$R" ubuntu 24.04 none
STUBENV="$DOCKER STUB_DOCKER_SECOPTS=[\"name=seccomp\"]" run "$BD" check; h_expect "sem LSM recusado" 1 "--accept-no-lsm"
STUBENV="$DOCKER STUB_DOCKER_SECOPTS=[\"name=seccomp\"]" run "$BD" check --accept-no-lsm; h_expect "sem LSM aceito com --accept-no-lsm" 0 "aceito por --accept-no-lsm"
host "$R" ubuntu 24.04 apparmor
STUBENV="$DOCKER STUB_DOCKER_SECOPTS=[\"name=seccomp\"]" run "$BD" check; h_expect "AppArmor no kernel e não no runtime = sem LSM" 1 "não o aplica"
STUBENV=$DOCKER run "$(bin uname docker cosign timedatectl ss)" check; h_expect "AppArmor sem apparmor_parser recusado" 1 "apparmor_parser"

host "$R" rocky 9.4 selinux; : >"$STUB_LOG"
mkdir -p "$R/run/podman" && python3 -c 1 2>/dev/null; : # socket: um arquivo comum não passa em -S
STUBENV=$PODMAN run "$BP" check; h_expect "Podman sem podman.socket recusado" 1 "podman.socket"
if command -v nc >/dev/null 2>&1 || command -v perl >/dev/null 2>&1; then
  perl -MIO::Socket::UNIX -e 'IO::Socket::UNIX->new(Type=>SOCK_STREAM(),Local=>$ARGV[0],Listen=>1) or die' "$R/run/podman/podman.sock" 2>/dev/null
fi
# BK-CD67: só Docker na máquina da proteção; Podman é recusado com o motivo, mesmo com socket.
STUBENV=$PODMAN run "$BP" check; h_expect "Podman recusado na máquina da proteção, com o motivo" 1 "Podman 5.2.2 ainda não é aceito"
printf '%s' "$H_OUT" | grep -q "Docker Engine do repositório oficial" && h_pass "mensagem diz o que instalar" || h_failed "mensagem do Podman" "$H_OUT"
host "$R" rocky 9.4 selinux-permissive
STUBENV="$DOCKER STUB_DOCKER_SECOPTS=[\"name=seccomp\",\"name=selinux\"]" run "$BD" check; h_expect "SELinux permissive conta como sem LSM" 1 "permissive"
host "$R" rocky 9.4 selinux; : >"$STUB_LOG"
STUBENV="$DOCKER STUB_DOCKER_SECOPTS=[\"name=seccomp\"]" run "$BD" check; h_expect "Docker sem selinux-enabled conta como sem LSM" 1 "selinux-enabled"

# BK-CD11: só a lista, sem opção de forçar; a mensagem diz o motivo e o que é aceito.
for d in "centos 7" "amzn 2" "ubuntu 20.04" "debian 11" "fedora 43" "alpine 3.22.2" "ubuntu 25.10" "opensuse-leap 15.6" "somethingnew 1"; do
  set -- $d; host "$R" "$1" "$2" apparmor
  STUBENV=$DOCKER run "$BD" check; h_expect "$1 $2 recusado (fora da lista de suporte)" 1 "Aceitos hoje: ubuntu 22.04"
done
for d in "amzn 2023" "debian 12" "ubuntu 22.04" "opensuse-leap 16.0" "rocky 9.4" "ol 8.10" "sles 15.7" "debian 13.1"; do
  set -- $d; host "$R" "$1" "$2" apparmor
  STUBENV=$DOCKER run "$BD" check; h_expect "$1 $2 suportado" 0 "suportado até"
done
# Cliente com derivada (Linux Mint, Pop!_OS, EuroLinux e afins): vale a base pelo ID_LIKE e pelo codinome ou versão
# maior, com aviso; sem base reconhecida continua recusado.
host "$R" linuxmint 22 apparmor; printf 'ID_LIKE="ubuntu debian"\nUBUNTU_CODENAME=noble\n' >>"$R/etc/os-release"
STUBENV=$DOCKER run "$BD" check; h_expect "derivada do Ubuntu 24.04 aceita como a base" 0 "derivada de ubuntu 24.04"
host "$R" eurolinux 9.4 selinux; echo 'ID_LIKE="rhel fedora centos"' >>"$R/etc/os-release"
STUBENV="$DOCKER STUB_DOCKER_SECOPTS=[\"name=seccomp\",\"name=selinux\"]" run "$BD" check; h_expect "derivada do RHEL 9 aceita como a base" 0 "derivada de rhel 9"
host "$R" pop 20.04 apparmor; printf 'ID_LIKE="ubuntu debian"\nUBUNTU_CODENAME=focal\n' >>"$R/etc/os-release"
STUBENV=$DOCKER run "$BD" check; h_expect "derivada de base fora da lista continua recusada" 1 "fora da lista"
host "$R" foolinux 9.4 selinux; echo 'ID_LIKE="rhelx fedora"' >>"$R/etc/os-release"
STUBENV="$DOCKER STUB_DOCKER_SECOPTS=[\"name=seccomp\",\"name=selinux\"]" run "$BD" check; h_expect "ID_LIKE rhelx não é derivada do RHEL" 1 "fora da lista"
host "$R" foolinux 7.9 selinux; echo 'ID_LIKE="rhel fedora centos"' >>"$R/etc/os-release"
STUBENV="$DOCKER STUB_DOCKER_SECOPTS=[\"name=seccomp\",\"name=selinux\"]" run "$BD" check; h_expect "derivada do RHEL 7 continua recusada" 1 "fora da lista"
host "$R" ubuntu 22.04 apparmor
STUBENV="$DOCKER POSSESSIO_TODAY=2027-05-01" run "$BD" check; h_expect "versão listada mas vencida: recusa com a data" 1 "fora de manutenção pelo fornecedor desde 2027-04-30"
printf "%s" "$H_OUT" | grep -q "ubuntu 22.04," && h_failed "a versão vencida sai da lista de aceitos" || h_pass "a versão vencida sai da lista de aceitos"
host "$R" ubuntu 20.04 apparmor; mkdir -p "$R/etc/apt/sources.list.d" && : >"$R/etc/apt/sources.list.d/ubuntu-esm-infra.sources"
STUBENV=$DOCKER run "$BD" check; h_expect "Ubuntu 20.04 com ESM pago também é recusado" 1 "fora da lista"
rm -f "$R/etc/os-release"
STUBENV=$DOCKER run "$BD" check; h_expect "sem os-release: recusa" 1 "sem /etc/os-release"
grep -Eq -- "--(force|accept-unsupported|ignore-os)" "$C/install.sh" && h_failed "nenhuma opção para forçar SO sem suporte" || h_pass "nenhuma opção para forçar SO sem suporte"

host "$R" ubuntu 24.04 apparmor
mkdir -p "$R/var/run/tetragon" "$R/opt/shirudo" && : >"$R/var/run/tetragon/tetragon.sock"
mkdir -p "$R/sys/kernel/btf" && : >"$R/sys/kernel/btf/vmlinux"
STUBENV=$DOCKER run "$BD" check; h_expect "Tetragon presente vira base provisória" 0 "base provisória: Tetragon"
printf '%s' "$H_OUT" | grep -q "achei /opt/shirudo, mas não o comando" && h_pass "diretório do Shirudo sem o comando não conta como base" || h_failed "diretório do Shirudo" "$H_OUT"
printf '%s' "$H_OUT" | grep -q "com BTF: Tetragon possível" && h_pass "eBPF: BTF detectado" || h_failed "BTF" "$H_OUT"
rm -rf "$R/var/run/tetragon" "$R/opt/shirudo"
STUBENV=$DOCKER run "$BD" check --tetragon monitor; h_expect "--tetragon sem agente recusado" 1 "nenhum agente Tetragon"
# S-0053 BK-PB01..PB05: base protegida obrigatória, sem opção de pular.
STUBENV=$DOCKER run "$BD" check; h_expect "sem Shirudo e sem Tetragon: recusa" 1 "sem base protegida"
# Achado na homologação: um /etc/tetragon vazio passava como base provisória. Só o agente conta.
mkdir -p "$R/etc/tetragon"
STUBENV=$DOCKER run "$BD" check; h_expect "/etc/tetragon sem agente não é base" 1 "sem base protegida"
printf '%s' "$H_OUT" | grep -q "nenhum agente Tetragon rodando" && h_pass "diz que achou a configuração sem o agente" || h_failed "aviso do /etc/tetragon" "$H_OUT"
rm -rf "$R/etc/tetragon"
grep -Eq -- "--(skip|accept|no)-?(protected-)?base" "$C/install.sh" && h_failed "nenhuma opção para pular a base" || h_pass "nenhuma opção para pular a base"
BS=$(bin uname docker cosign timedatectl ss apparmor_parser systemctl shirudo)
STUBENV="$DOCKER" run "$BS" check; h_expect "Shirudo com a cadeia adulterada: recusa" 1 "status --check não confirma"
STUBENV="$DOCKER STUB_SHIRUDO_OK=1" run "$BS" check; h_expect "Shirudo íntegro sem as upatches da suíte: recusa" 1 "faltam as upatches"
STUBENV="$DOCKER STUB_SHIRUDO_OK=1 STUB_SHIRUDO_UPATCHES=possessio-edge-exec,possessio-edge-egress" run "$BS" check
h_expect "Shirudo íntegro com as upatches: base completa" 0 "base protegida completa"
mkdir -p "$R/var/run/tetragon" && : >"$R/var/run/tetragon/tetragon.sock"
STUBENV="$DOCKER STUB_SHIRUDO_OK=1 STUB_SHIRUDO_UPATCHES=possessio-edge-exec,possessio-edge-egress" run "$BS" check --tetragon monitor
h_expect "Shirudo e --tetragon juntos: recusa" 1 "recusa carga BPF não assinada"
STUBENV="$DOCKER STUB_COSIGN_VERSION=v2.4.0" run "$BD" check; h_expect "cosign de outra versão: aviso" 0 "diferente do fixado"
STUBENV="$DOCKER STUB_NTP=no" run "$BD" check; h_expect "relógio não sincronizado é aviso" 0 "relógio não sincronizado"
# BK-CD54: porta da pilha ocupada por outro programa bloqueia e diz qual; com a pilha rodando, a porta é dela.
STUBENV="$DOCKER STUB_PORT_BUSY=1" run "$BD" check; h_expect "porta 8443 ocupada bloqueia e diz o programa" 1 "porta 8443 já em uso por nginx"
STUBENV="$DOCKER STUB_PORT_BUSY=1 STUB_PORT_BUSY_PORT=9443" run "$BD" check; h_expect "porta 9443 (sensores) ocupada bloqueia" 1 "porta 9443 já em uso"
STUBENV="$DOCKER STUB_PORT_BUSY=1 STUB_STACK_UP=1" run "$BD" check; h_expect "com a pilha rodando, a porta é dela" 0 "com a pilha do Possessio"
# Pilha de pé por fora do systemd (o assistente sobe com o start.sh): a porta é do dockerd, mas publicada por um
# contêiner da pilha; não é bloqueio. Outro contêiner na porta continua bloqueando (homologação v0.1.17).
STUBENV="$DOCKER STUB_PORT_BUSY=1 STUB_PORT_OWNER=dockerd STUB_STACK_PUBLISH=8443" run "$BD" check
h_expect "porta publicada por contêiner da pilha é dela" 0 "com a pilha do Possessio"
STUBENV="$DOCKER STUB_PORT_BUSY=1 STUB_PORT_OWNER=dockerd" run "$BD" check
h_expect "porta publicada por outro contêiner bloqueia" 1 "porta 8443 já em uso por dockerd"
STUBENV="$DOCKER STUB_PORT_BUSY=1 STUB_PORT_OWNER=docker-proxy STUB_STACK_PUBLISH=9443 STUB_PORT_BUSY_PORT=9443" run "$BD" check
h_expect "porta do docker-proxy publicada pela pilha é dela" 0 "porta 9443 com a pilha do Possessio"
STUBENV="$DOCKER STUB_PORT_BUSY=1 STUB_PORT_OWNER=nginx STUB_STACK_PUBLISH=8443" run "$BD" check
h_expect "outro programa (não Docker) na porta bloqueia mesmo com a pilha publicando nela" 1 "porta 8443 já em uso por nginx"
STUBENV=$DOCKER run "$(bin uname docker timedatectl ss apparmor_parser)" check; h_expect "sem cosign recusado" 1 "--install-cosign"

echo "== capacidade (S-0047, BK-OP01, BK-OP02)"
host "$R" ubuntu 24.04 apparmor
STUBENV=$DOCKER run "$BD" check
h_expect "16 GB, 4 núcleos e 200 GiB: capacidade ok" 0 "(precisa 7,5 GiB com o canário)"
STUBENV="$DOCKER POSSESSIO_EGRESS=on" run "$BD" check
h_expect "guarda de saída ligada soma os 192 MiB dela (BK-CD85)" 0 "(precisa 7,69 GiB com o canário)"
mkdir -p "$R/etc/possessio"; echo 'POSSESSIO_EGRESS=on' >"$R/etc/possessio/host.env"
STUBENV=$DOCKER run "$BD" check; h_expect "e o mesmo pelo host.env" 0 "(precisa 7,69 GiB com o canário)"
echo 'POSSESSIO_EGRESS=off' >"$R/etc/possessio/host.env"
STUBENV=$DOCKER run "$BD" check; h_expect "desligada não soma" 0 "(precisa 7,5 GiB com o canário)"
rm -f "$R/etc/possessio/host.env"; rmdir "$R/etc/possessio"
echo "MemTotal:       6291456 kB" >"$R/proc/meminfo"
printf 'processor\t: 0\nprocessor\t: 1\n' >"$R/proc/cpuinfo"
STUBENV="$DOCKER STUB_DF_KIB=52428800" run "$BD" check
h_expect "6 GiB recusados com o que falta de memória" 1 "faltam 1,5 GiB de memória: tem 6 GiB, precisa 7,5 GiB"
h_expect "2 núcleos recusados" 1 "faltam 1 núcleo(s) de CPU: tem 2, precisa 3"
h_expect "50 GiB recusados com o que falta de disco" 1 "faltam 23 GiB de disco livre: tem 50 GiB, precisa 73 GiB"
# Homologação na Oracle 9.8 da Magalu: disco de 100 GiB com a raiz numa partição de 36 GiB. A recusa diz onde está o
# espaço e como usá-lo, em vez de só "faltam 43 GiB".
LSBLK='vda 107374182400 disk 
vda1 1048576 part vda
vda4 38440304640 part vda
vg_main-lv_root 34145337344 lvm vda4
vdb 53687091200 disk '
STUBENV="$DOCKER STUB_DF_KIB=52428800 STUB_LSBLK=$(printf %s "$LSBLK" | tr '\n ' ';,')" run "$(bin uname docker cosign timedatectl ss apparmor_parser systemctl df lsblk)" check
h_expect "espaço do disco fora das partições: diz como estender a raiz" 1 "o disco vda tem 64,2 GiB fora das partições"
printf '%s' "$H_OUT" | grep -q "disco vdb" && h_failed "disco sem partição tratado como espaço da raiz" "$H_OUT" || h_pass "disco vazio à parte não vira sugestão de estender a raiz"
echo "MemTotal:       10485760 kB" >"$R/proc/meminfo"
printf 'processor\t: %s\n' 0 1 2 3 >"$R/proc/cpuinfo"
STUBENV=$DOCKER run "$BD" check --idp keycloak
h_expect "Keycloak soma 2 GiB na pilha e 2 GiB no canário" 1 "faltam 1,5 GiB de memória: tem 10 GiB, precisa 11,5 GiB"

echo "== engano ativo ligado quando cabe (BK-OP06..OP08)"
host "$R" ubuntu 24.04 apparmor
STUBENV=$DOCKER run "$BD" check
h_expect "16 GB, 4 núcleos e 200 GiB: engano ligado por padrão" 0 "engano ativo: há folga e a decisão fica ligada no host.env"
h_expect "e não promete um engano que ainda não roda" 0 "o serviço possessio-deceive ainda não vem nesta versão, então nada roda agora"
STUBENV=$DOCKER run "$BD" check --json
h_expect "--json diz o engano" 0 '"deceive":"on"'
echo "MemTotal:       7864320 kB" >"$R/proc/meminfo"
STUBENV=$DOCKER run "$BD" check
h_expect "7,5 GiB: a pilha instala sem o engano" 0 "faltam 1 GiB de memória para o engano ativo: tem 7,5 GiB, precisa 8,5 GiB (pilha 7,5 GiB + engano 1 GiB)"
h_expect "e avisa que ficou desligado" 0 "engano ativo desligado: a pilha instala sem ele"
STUBENV=$DOCKER run "$BD" check --deceive on
h_expect "--deceive on sem folga recusa" 1 "faltam 1 GiB de memória para o engano ativo"
STUBENV=$DOCKER run "$BD" check --deceive off
h_expect "--deceive off desliga sem conta" 0 "engano ativo desligado por --deceive off"
STUBENV=$DOCKER run "$BD" check --deceive talvez
h_expect "--deceive inválido" 2 "--deceive auto|on|off"
echo "MemTotal:       6291456 kB" >"$R/proc/meminfo"
STUBENV=$DOCKER run "$BD" check
h_expect "abaixo do mínimo recusa mesmo sem o engano" 1 "faltam 1,5 GiB de memória: tem 6 GiB, precisa 7,5 GiB"

echo "== preparo do host (apply)"
host "$R" ubuntu 24.04 apparmor
STUBENV=$DOCKER run "$BD" apply --dry-run; h_expect "apply --dry-run lista e não escreve" 0 "dry-run: nada foi alterado"
[ ! -e "$R/etc/possessio" ] && h_pass "dry-run não criou /etc/possessio" || h_failed "dry-run escreveu"
: >"$STUB_LOG"
STUBENV=$DOCKER run "$BD" apply --signer-issuer https://token.actions.githubusercontent.com --signer-identity '^https://github\.com/example/.*$'
h_expect "apply AppArmor conclui" 0 "pronto:"
E="$R/etc/possessio/host.env"
grep -qx 'POSSESSIO_SECOPT_ENVOY=apparmor=possessio-envoy' "$E" && grep -qx 'POSSESSIO_LSM=apparmor' "$E" && grep -qx 'POSSESSIO_COMPOSE=docker compose' "$E" \
  && h_pass "host.env com LSM e Compose" || h_failed "host.env" "$(cat "$E")"
grep -q '^POSSESSIO_SIGNER_IDENTITY=^https://github\\.com/example/\.\*\$$' "$E" && h_pass "identidade do assinante gravada sem alteração" || h_failed "identidade" "$(cat "$E")"
grep -q 'possessio-envoy (enforce)' "$R/sys/kernel/security/apparmor/profiles" && h_pass "perfis carregados em enforce" || h_failed "perfis em enforce"
grep -q 'apparmor_parser .* -C' "$STUB_LOG" && h_failed "não usa complain sem pedir" || h_pass "não usa complain sem pedir"
[ "$(stat -c %a "$R/etc/possessio/seccomp/envoy.json" 2>/dev/null || stat -f %Lp "$R/etc/possessio/seccomp/envoy.json")" = 644 ] && h_pass "seccomp da borda 0644" || h_failed "seccomp 0644"
[ "$(stat -c %a "$R/srv/possessio/postgres" 2>/dev/null || stat -f %Lp "$R/srv/possessio/postgres")" = 700 ] && h_pass "dados do PostgreSQL 0700" || h_failed "postgres 0700"
[ "$(ls -ld "$R/srv/possessio/envoy-runtime" | cut -c1-10)" = drwxr-s--- ] && h_pass "runtime do L7 em 2750 com setgid (BK-L7-22)" || h_failed "runtime do L7 2750"
grep -q 'd /run/possessio-secrets 0700' "$R/etc/tmpfiles.d/possessio.conf" && h_pass "segredos recriados no boot (tmpfiles.d)" || h_failed "tmpfiles"
[ -L "$R/opt/possessio/current" ] && [ -f "$R/opt/possessio/dev/deploy/hardening/compose/compose.production.yaml" ] && h_pass "pacote copiado para /opt/possessio/dev e current" || h_failed "cópia do pacote"
[ -f "$R/opt/possessio/dev/tools/ci/versions.env" ] && h_pass "versions.env vai junto (verify.sh confere o cosign)" || h_failed "versions.env"
# A v0.1.26 não subia numa VM limpa: o pacote trazia deploy/sql, mas a cópia para /opt/possessio/<versão> levava só uma
# lista de pastas sem ela, e o start.sh recusava "gate-read-side.sql fora do pacote". O que o start.sh lê por $bundle e
# o que os scripts chamam por /opt/possessio/current está na cópia, não só no tar.
miss="" n=0
for p in $(cd "$H_ROOT" && { grep -ohE '\$bundle/deploy/[A-Za-z0-9_./-]+' deploy/hardening/compose/start.sh | sed 's|^\$bundle/||'
    grep -ohE '/opt/possessio/current/deploy/[A-Za-z0-9_./-]+' deploy/container/*.sh deploy/hardening/compose/start.sh | sed 's|^/opt/possessio/current/||'; } \
    | sed -e 's/[.]*$//' -e 's|/$||' | sort -u); do
  n=$((n + 1)); [ -e "$R/opt/possessio/dev/$p" ] || miss="$miss $p"
done
[ "$n" -ge 10 ] && [ -z "$miss" ] && [ -f "$R/opt/possessio/dev/deploy/sql/gate-read-side.sql" ] \
  && h_pass "a cópia em /opt/possessio traz o que o start.sh e as unidades leem ($n caminhos, com o SQL)" || h_failed "fora da cópia em /opt/possessio:$miss ($n)"
grep -qx 'POSSESSIO_IDP=none' "$E" && h_pass "login padrão sem IdP gravado no host.env" || h_failed "POSSESSIO_IDP=none" "$(cat "$E")"
grep -qx 'POSSESSIO_DECEIVE=on' "$E" && h_pass "engano ativo ligado no host.env quando cabe (BK-OP06)" || h_failed "POSSESSIO_DECEIVE=on" "$(cat "$E")"
[ ! -e "$R/etc/possessio/pki/keycloak" ] && h_pass "sem diretório do Keycloak no padrão" || h_failed "diretório do Keycloak no padrão"
cp "$E" "$H_TMP/env1"
STUBENV=$DOCKER run "$BD" apply; h_expect "apply é idempotente" 0 "pronto:"
# BK-CD80, ST-1185: sem as opções, a segunda rodada não volta o assinante ao padrão e o arquivo sai igual
cmp -s "$E" "$H_TMP/env1" && h_pass "apply de novo sem opções: host.env idêntico, assinante mantido" || h_failed "host.env mudou na segunda rodada" "$(diff "$H_TMP/env1" "$E")"
STUBENV=$DOCKER run "$BD" apply --signer-identity "$(printf 'x\nPOSSESSIO_OPS=off')"; h_expect "identidade com quebra de linha recusada" 2 "caractere de controle"
grep -q '^POSSESSIO_OPS=' "$E" && h_failed "quebra de linha acrescentou chave ao host.env" "$(cat "$E")" || h_pass "e nada entra no host.env"
STUBENV=$DOCKER run "$BD" apply --idp keycloak; h_expect "apply com Keycloak opcional conclui" 0 "pronto:"
grep -qx 'POSSESSIO_IDP=keycloak' "$E" && [ -d "$R/etc/possessio/pki/keycloak" ] && h_pass "Keycloak opcional: host.env e PKI" || h_failed "Keycloak opcional" "$(cat "$E")"
STUBENV=$DOCKER run "$BD" apply; grep -qx 'POSSESSIO_IDP=keycloak' "$E" && h_pass "apply de novo sem --idp mantém o Keycloak" || h_failed "apply de novo voltou o IdP" "$(cat "$E")"
STUBENV=$DOCKER run "$BD" check --idp outro; h_expect "--idp desconhecido é uso errado" 2 "--idp none|keycloak"
STUBENV=$DOCKER run "$BD" apply --apparmor-mode complain; h_expect "complain só por pedido, com aviso" 0 "complain por pedido"
grep -q 'possessio-waf (complain)' "$R/sys/kernel/security/apparmor/profiles" && h_pass "complain carregado" || h_failed "complain"

host "$R" ubuntu 24.04 none
STUBENV="$DOCKER STUB_DOCKER_SECOPTS=[\"name=seccomp\"]" run "$BD" apply; h_expect "apply com bloqueio não escreve nada" 1 "apply recusado"
[ ! -e "$R/etc/possessio" ] && h_pass "nada escrito com bloqueio" || h_failed "escreveu com bloqueio"
STUBENV="$DOCKER STUB_DOCKER_SECOPTS=[\"name=seccomp\"]" run "$BD" apply --accept-no-lsm; h_expect "sem LSM aceito: apply conclui" 0 "pronto:"
grep -q '^POSSESSIO_ACCEPT_NO_LSM=20' "$R/etc/possessio/host.env" && h_pass "aceite registrado com data" || h_failed "aceite registrado"
sed -i.bak 's/^POSSESSIO_ACCEPT_NO_LSM=.*/POSSESSIO_ACCEPT_NO_LSM=2020-01-02T03:04:05Z/' "$R/etc/possessio/host.env"
STUBENV="$DOCKER STUB_DOCKER_SECOPTS=[\"name=seccomp\"]" run "$BD" apply --accept-no-lsm
grep -qx 'POSSESSIO_ACCEPT_NO_LSM=2020-01-02T03:04:05Z' "$R/etc/possessio/host.env" && h_pass "rodar de novo mantém a data do aceite" || h_failed "data do aceite trocada" "$(cat "$R/etc/possessio/host.env")"

host "$R" rocky 9.4 selinux; : >"$STUB_LOG"
STUBENV="$DOCKER STUB_DOCKER_SECOPTS=[\"name=seccomp\",\"name=selinux\"]" run "$(bin uname docker cosign timedatectl ss semanage restorecon systemctl)" apply --systemd
h_expect "apply SELinux com systemd" 0 "pronto:"
grep -qx 'POSSESSIO_SECOPT_ENVOY=label=type:container_t' "$R/etc/possessio/host.env" && h_pass "SELinux: container_t em toda zona" || h_failed "SELinux host.env"
[ "$(grep -c '^semanage fcontext' "$STUB_LOG")" -ge 4 ] && grep -q "^restorecon -R $R/srv/possessio" "$STUB_LOG" && h_pass "contextos persistentes e restorecon" || h_failed "semanage" "$(cat "$STUB_LOG")"
grep -q apparmor_parser "$STUB_LOG" && h_failed "SELinux não chama apparmor_parser" || h_pass "SELinux não chama apparmor_parser"
grep -q '^Wants=docker.service network-online.target$' "$R/etc/systemd/system/possessio-stack.service" && grep -q '^After=docker.service ' "$R/etc/systemd/system/possessio-stack.service" && ! grep -q '^Requires=' "$R/etc/systemd/system/possessio-stack.service" && grep -q '^systemctl daemon-reload' "$STUB_LOG" && h_pass "unidade systemd instalada e habilitada" || h_failed "systemd"
grep -q '^ExecStart=/opt/possessio/current/deploy/container/support-spool.sh run$' "$R/etc/systemd/system/possessio-support-spool.service" &&
  grep -q '^OnUnitActiveSec=5min$' "$R/etc/systemd/system/possessio-support-spool.timer" && grep -q '^systemctl enable possessio-support-spool.timer' "$STUB_LOG" &&
  h_pass "pacote de suporte: timer do support-spool instalado e habilitado (BK-SUP14)" || h_failed "timer do support-spool"
[ -d "$R/srv/possessio/support-spool" ] && h_pass "pasta do support-spool criada (BK-SUP13)" || h_failed "pasta do support-spool"
if [ -d "$R/etc/possessio/sync-trust" ] && [ -z "$(ls -A "$R/etc/possessio/sync-trust")" ]; then
  h_pass "pasta das chaves públicas do pacote criada vazia (BK-CO39)"
else h_failed "pasta sync-trust"; fi
# Log do WAF para a console pelo journal (BK-CO22): o perfil AppArmor do WAF nega write() mesmo com `a` (ensaio
# amd64). O WAF não toca arquivo nenhum: grava na saída padrão, o Docker leva ao journal com a etiqueta
# possessio-waf e uma unidade do host (root) copia para /srv/possessio/waf-log/waf.log, que a console lê só leitura.
# Estes testes não dependem de AppArmor; o AppArmor de verdade só se prova na VM.
WU="$R/etc/systemd/system/possessio-waf-log.service"
if [ -f "$WU" ] && grep -q 'journalctl .*-f .*-o cat .*--cursor-file=/var/lib/possessio-waf-log/cursor .*CONTAINER_TAG=possessio-waf _UID=0' "$WU" \
  && grep -q '>>/srv/possessio/waf-log/waf.log' "$WU" && grep -q '^Restart=always' "$WU" && grep -q '^ReadWritePaths=/srv/possessio/waf-log$' "$WU" && grep -q '^StateDirectory=possessio-waf-log$' "$WU"; then
  h_pass "unidade do host copia o log do WAF do journal para o arquivo da console"
else
  h_failed "sem a unidade possessio-waf-log (journal -> waf.log)" "$(cat "$WU" 2>/dev/null)"
fi
grep -q 'systemctl enable --now possessio-waf-log.service' "$STUB_LOG" && h_pass "cópia do log do WAF habilitada e ligada" || h_failed "possessio-waf-log não habilitada" "$(cat "$STUB_LOG")"
# Promoção agendada do WAF (S-0021, BK-WAF30..WAF37): sem ela o monitor nunca virava enforce pela prontidão de 72 h.
# Unidade root de uma vez por hora, temporário no StateDirectory (o daemon do Docker não vê o /tmp privado).
PS="$R/etc/systemd/system/possessio-waf-promote.service"; PT="$R/etc/systemd/system/possessio-waf-promote.timer"
if [ -f "$PS" ] && grep -q '^Type=oneshot' "$PS" && grep -q '^ExecStart=/opt/possessio/current/deploy/container/waf-promote.sh run$' "$PS" \
  && grep -q '^StateDirectory=possessio-waf-eval$' "$PS" && grep -q '^ReadWritePaths=/etc/possessio/possessio-waf.json /etc/possessio/possessio-waf.json.prev$' "$PS" \
  && [ -f "$R/etc/possessio/possessio-waf.json.prev" ] && grep -q '^PrivateNetwork=yes' "$PS" \
  && grep -q '^ProtectSystem=strict' "$PS" && ! grep -q '^PrivateTmp=yes' "$PS" \
  && grep -q '^OnUnitActiveSec=1h' "$PT" && grep -q '^Persistent=true' "$PT"; then
  h_pass "unidade e timer da promoção agendada do WAF"
else
  h_failed "sem a promoção agendada do WAF" "$(cat "$PS" "$PT" 2>&1)"
fi
grep -q 'systemctl enable --now possessio-waf-promote.timer' "$STUB_LOG" && h_pass "timer da promoção habilitado" || h_failed "timer da promoção não habilitado" "$(cat "$STUB_LOG")"
# Modelo positivo (BK-PM31): mesmo molde, só depois de o modelo ser ligado uma vez (a pasta dele existe).
QS="$R/etc/systemd/system/possessio-positive-promote.service"; QT="$R/etc/systemd/system/possessio-positive-promote.timer"
if [ -f "$QS" ] && grep -q '^Type=oneshot' "$QS" && grep -q '^ExecStart=/opt/possessio/current/deploy/container/positive-promote.sh run$' "$QS" \
  && grep -q '^ConditionPathIsDirectory=/srv/possessio/positive$' "$QS" && grep -q '^StateDirectory=possessio-positive-eval$' "$QS" \
  && grep -q '^ReadWritePaths=/srv/possessio/positive$' "$QS" && grep -q '^PrivateNetwork=yes' "$QS" && grep -q '^ProtectSystem=strict' "$QS" \
  && ! grep -q '^PrivateTmp=yes' "$QS" && grep -q '^OnUnitActiveSec=1h' "$QT" && grep -q '^Persistent=true' "$QT"; then
  h_pass "unidade e timer do modelo positivo"
else
  h_failed "sem a unidade do modelo positivo" "$(cat "$QS" "$QT" 2>&1)"
fi
grep -q 'systemctl enable --now possessio-positive-promote.timer' "$STUB_LOG" && h_pass "timer do modelo positivo habilitado" || h_failed "timer do modelo positivo não habilitado" "$(cat "$STUB_LOG")"
# Unidades de units.sh (BK-T86, BK-CR05): cópia filtrada do Tetragon e renovação diária dos certificados.
TU="$R/etc/systemd/system/possessio-tetragon-log.service"; RT="$R/etc/systemd/system/possessio-certs"
grep -q '^ExecStart=/opt/possessio/current/deploy/container/tetragon-log.sh$' "$TU" && grep -q '^Before=possessio-stack.service' "$TU" && grep -q '^ReadWritePaths=/srv/possessio/tetragon-log$' "$TU" \
  && grep -q 'enable --now --no-block possessio-tetragon-log.service' "$STUB_LOG" && [ -d "$R/srv/possessio/tetragon-log" ] && [ -f "$R/etc/logrotate.d/possessio-tetragon" ] \
  && h_pass "unidade da cópia do Tetragon ligada, com giro" || h_failed "possessio-tetragon-log" "$(cat "$TU" 2>&1)"
grep -q '^ExecStart=/opt/possessio/current/deploy/container/certs.sh renew$' "$RT.service" && grep -q '^OnCalendar=[*]-[*]-[*] 04:00:00' "$RT.timer" && grep -q 'enable --now --no-block possessio-certs.timer' "$STUB_LOG" \
  && h_pass "renovação diária dos certificados internos" || h_failed "timer da renovação" "$(cat "$RT".* 2>&1)"
grep -qx 'User=65532' "$TU" && grep -qx 'CapabilityBoundingSet=CAP_DAC_READ_SEARCH' "$TU" && grep -qx 'AmbientCapabilities=CAP_DAC_READ_SEARCH' "$TU" && grep -qx 'UMask=0077' "$TU" \
  && h_pass "cópia do Tetragon como o dono da pasta, só com a leitura do export" || h_failed "unidade do Tetragon como root" "$(cat "$TU")"
! grep -q '\$' "$RT.service" && h_pass "unidade da renovação sem variável por expandir" || h_failed "renovação com \$" "$(cat "$RT.service")"
# Pasta de segredos fora de /etc/possessio entra no ReadWritePaths; caminho estranho, relativo ou dentro de /etc/possessio, não.
rw() { mkdir -p "$H_TMP/rw/etc/possessio"; printf 'POSSESSIO_SECRETS_DIR=%s\n' "$1" >"$H_TMP/rw/etc/possessio/host.env"
  PATH="$H_TMP/rwbin:$PATH" POSSESSIO_HOST_ROOT="$H_TMP/rw" sh "$C/units.sh" ensure --install >/dev/null 2>&1; grep '^ReadWritePaths=' "$H_TMP/rw/etc/systemd/system/possessio-certs.service"; }
mkdir -p "$H_TMP/rwbin"; printf '#!/bin/sh\n' >"$H_TMP/rwbin/systemctl"; chmod +x "$H_TMP/rwbin/systemctl"
rw0="ReadWritePaths=/etc/possessio -/srv/possessio/vault"
[ "$(rw /var/lib/possessio-secrets)" = "$rw0 -/var/lib/possessio-secrets" ] && [ "$(rw /etc/possessio/secrets)" = "$rw0" ] && [ "$(rw '/x y')" = "$rw0" ] && [ "$(rw rel/dir)" = "$rw0" ] \
  && h_pass "renovação escreve na pasta de segredos do host.env, só caminho limpo" || h_failed "ReadWritePaths da pasta de segredos" "$(rw /var/lib/possessio-secrets)"
# Docker: sem rede além do socket e só as capacidades de dono e modo. Podman: rede do host e as pastas dele (a revisão
# achou que podman restart, sem servidor, falharia dentro do PrivateNetwork e do ProtectSystem=strict).
grep -qx 'PrivateNetwork=yes' "$H_TMP/rw/etc/systemd/system/possessio-certs.service" && grep -qx 'RestrictAddressFamilies=AF_UNIX' "$H_TMP/rw/etc/systemd/system/possessio-certs.service" \
  && grep -qx 'CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER' "$H_TMP/rw/etc/systemd/system/possessio-certs.service" \
  && h_pass "renovação com Docker: só o socket e as capacidades de arquivo" || h_failed "unidade com Docker" "$(cat "$H_TMP/rw/etc/systemd/system/possessio-certs.service")"
printf 'POSSESSIO_RUNTIME=podman\nPOSSESSIO_SECRETS_DIR=/var/lib/possessio-secrets\n' >"$H_TMP/rw/etc/possessio/host.env"
PATH="$H_TMP/rwbin:$PATH" POSSESSIO_HOST_ROOT="$H_TMP/rw" sh "$C/units.sh" ensure --install >/dev/null 2>&1
u=$(cat "$H_TMP/rw/etc/systemd/system/possessio-certs.service")
case "$u" in *PrivateNetwork*|*RestrictAddressFamilies*) h_failed "Podman sem rede" "$u" ;;
  *"ReadWritePaths=/etc/possessio -/srv/possessio/vault -/var/lib/containers -/run/containers -/run/libpod -/var/lib/possessio-secrets"*) h_pass "renovação com Podman: rede e pastas do Podman" ;;
  *) h_failed "pastas do Podman" "$u" ;; esac
# O units.sh roda como root a cada subida: numa pasta de outro dono, não toca em arquivo nenhum (seguiria um link plantado).
echo intacto >"$H_TMP/alvo"; chmod 0644 "$H_TMP/alvo"; rm -f "$H_TMP/rw/srv/possessio/tetragon-log/tetragon.log"; ln -s "$H_TMP/alvo" "$H_TMP/rw/srv/possessio/tetragon-log/tetragon.log"
rw /etc/possessio/secrets >/dev/null; case "$(ls -l "$H_TMP/alvo")" in -rw-r--r--*) h_pass "link plantado na pasta do Tetragon não é seguido" ;; *) h_failed "seguiu o link" ;; esac
# BK-CO39: sync ligado no host.env ganha a unidade que recopia só o pacote aplicado, como 65532, a cada troca; desligado,
# nenhuma, e a de antes sai.
SU="$H_TMP/rw/etc/systemd/system/possessio-sync-bundle"
mkdir -p "$H_TMP/sybin"; printf '#!/bin/sh\necho "systemctl $*" >>"%s"\n' "$H_TMP/sy.log" >"$H_TMP/sybin/systemctl"; chmod +x "$H_TMP/sybin/systemctl"
sy() { : >"$H_TMP/sy.log"; printf '%s\n' "$@" >"$H_TMP/rw/etc/possessio/host.env"; PATH="$H_TMP/sybin:$PATH" POSSESSIO_HOST_ROOT="$H_TMP/rw" sh "$C/units.sh" ensure --install >/dev/null 2>&1; }
sy "POSSESSIO_SECRETS_DIR=/etc/possessio/secrets"
[ ! -e "$SU.path" ] && [ ! -e "$SU.service" ] && ! grep -q sync-bundle "$H_TMP/sy.log" && h_pass "sync desligado: sem unidade da cópia do pacote" || h_failed "unidade do sync sem sync" "$(cat "$H_TMP/sy.log")"
sy "POSSESSIO_SYNC_CONFIG=/etc/possessio/sync/sync.json"
if grep -qx 'PathChanged=/srv/possessio/sync-state/bundle.json' "$SU.path" && grep -qx 'Unit=possessio-sync-bundle.service' "$SU.path" \
  && grep -qx 'ExecStart=/bin/sh /opt/possessio/current/deploy/container/service-setup.sh copy sync' "$SU.service" \
  && grep -qx 'User=65532' "$SU.service" && grep -qx 'CapabilityBoundingSet=' "$SU.service" && grep -qx 'PrivateNetwork=yes' "$SU.service" \
  && grep -qx 'ProtectSystem=strict' "$SU.service" && [ "$(grep '^ReadWritePaths=' "$SU.service")" = 'ReadWritePaths=/srv/possessio/sync-bundle' ] \
  && ! grep -q '\$' "$SU.path" "$SU.service"; then
  h_pass "sync ligado: path acompanha o bundle.json e a cópia roda como 65532, só escrevendo na pasta da console"
else h_failed "unidade da cópia do pacote" "$(cat "$SU.path" "$SU.service" 2>&1)"; fi
grep -q 'enable --now --no-block possessio-sync-bundle.path' "$H_TMP/sy.log" && h_pass "path da cópia do pacote ligado" || h_failed "path não ligado" "$(cat "$H_TMP/sy.log")"
sy "POSSESSIO_SECRETS_DIR=/etc/possessio/secrets"
[ ! -e "$SU.path" ] && [ ! -e "$SU.service" ] && grep -q 'disable --now possessio-sync-bundle.path' "$H_TMP/sy.log" \
  && h_pass "sync desligado depois: a unidade sai" || h_failed "unidade do sync ficou" "$(cat "$H_TMP/sy.log")"
# Backup da configuração (S-0072, BK-BKP13): pacote com o binário liga o timer; sem ele, avisa e segue.
h_expect "pacote sem o binário avisa que não há backup automático" 0 "sem chaves nem backup automático"
# BK-OP112: servidor sem a conta 65532 (Ubuntu 24.04 de fábrica) ganha grupo e conta antes das unidades, e as que estavam
# em laço sobem; quem já a tem, com qualquer nome, fica como está; sem conseguir criar, nenhuma unidade é escrita.
ac() { # ac <raiz> <grupos> <contas>: roda o units.sh nessa raiz, com groupadd e useradd que gravam nos arquivos dela
  A="$H_TMP/$1"; mkdir -p "$A/etc/possessio" "$A/etc/systemd/system"; printf '%s\n' "$2" >"$A/etc/group"; printf '%s\n' "$3" >"$A/etc/passwd"
  : >"$A/log"; mkdir -p "$A/bin"; printf '#!/bin/sh\necho "systemctl $*" >>"%s"\n' "$A/log" >"$A/bin/systemctl"
  printf '#!/bin/sh\n[ ! -e "%s/quebrado" ] || exit 10\necho "groupadd $*" >>"%s/log"\necho possessio-svc:x:65532: >>"%s/etc/group"\n' "$A" "$A" "$A" >"$A/bin/groupadd"
  printf '#!/bin/sh\necho "useradd $*" >>"%s/log"\necho possessio-svc:x:65532:65532::/nonexistent:/usr/sbin/nologin >>"%s/etc/passwd"\n' "$A" "$A" >"$A/bin/useradd"
  chmod +x "$A/bin/"*; h_run env PATH="$A/bin:$PATH" POSSESSIO_HOST_ROOT="$A" sh "$C/units.sh" ensure --install; }
ac semconta 'root:x:0:' 'root:x:0:0::/root:/bin/sh'
if grep -q '^groupadd --system --root [^ ]* --gid 65532 possessio-svc$' "$A/log" && grep -q '^useradd .*--uid 65532 --gid 65532 .*--shell /usr/sbin/nologin possessio-svc$' "$A/log" \
  && [ "$(grep -n 'useradd\|systemctl enable' "$A/log" | head -1 | cut -d: -f2 | cut -d' ' -f1)" = useradd ]; then h_pass "servidor sem a conta 65532: grupo e conta criados antes das unidades"
else h_failed "conta 65532" "$(cat "$A/log")"; fi
grep -q 'restart --no-block possessio-tetragon-log.service' "$A/log" && h_pass "unidade em laço sobe sem reiniciar o servidor" || h_failed "unidade parada" "$(cat "$A/log")"
# Toda conta das unidades escritas existe nessa raiz depois do units.sh: User= no passwd, Group= e SupplementaryGroups=
# no group (systemd-journal é do próprio systemd e não está na raiz de teste).
miss=""
for kv in $(grep -hoE '^(User|Group|SupplementaryGroups)=.*' "$A"/etc/systemd/system/*.service | tr ' ' '\n' | sort -u); do
  k=${kv%%=*} v=${kv#*=}; [ "$k:$v" = SupplementaryGroups:systemd-journal ] && continue
  case $k in User) db=passwd ;; *) db=group ;; esac
  cut -d: -f1,3 "$A/etc/$db" | tr ':' '\n' | grep -qx "$v" || miss="$miss $kv"
done
[ -z "$miss" ] && h_pass "servidor sem a conta 65532: toda conta das unidades existe depois do units.sh" || h_failed "unidade com conta que ninguém cria:$miss"
ac comoutra 'nonroot:x:65532:' 'nonroot:x:65532:65532::/:/bin/false'
! grep -q 'groupadd\|useradd\|restart' "$A/log" && [ -f "$A/etc/systemd/system/possessio-certs.service" ] && h_pass "número já em uso com outro nome: nada é criado" || h_failed "mexeu na conta que existia" "$(cat "$A/log")"
mkdir -p "$H_TMP/semgrupo"; : >"$H_TMP/semgrupo/quebrado"; ac semgrupo 'root:x:0:' 'root:x:0:0::/root:/bin/sh'
h_expect "sem conseguir criar o grupo, para e diz como criar" 1 "groupadd --system --gid 65532"
[ -z "$(ls "$A/etc/systemd/system")" ] && h_pass "e não escreve unidade que ficaria em laço" || h_failed "unidades escritas" "$(ls "$A/etc/systemd/system")"
# Estático (BK-OP112): toda conta citada nas unidades de qualquer roteiro do instalador é root, a 65532 que o units.sh
# cria antes de escrever a primeira unidade, ou o grupo systemd-journal do próprio systemd. Conta nova sem criação
# reprova aqui, e não no servidor com 216/GROUP ou 217/USER.
miss=""
for f in "$C"/*.sh; do
  for kv in $(grep -hE "^[[:space:]'\"]*(User|Group|SupplementaryGroups)=" "$f" | tr -d "'\"" | tr -s ' \t' '\n\n' | grep '='); do
    case $kv in User=root|User=0|User=65532|Group=root|Group=0|Group=65532|SupplementaryGroups=systemd-journal) ;; *) miss="$miss ${f##*/}:$kv" ;; esac
  done
done
acc=$(grep -n '^account || exit 1$' "$C/units.sh" | head -1 | cut -d: -f1); w1=$(grep -n '^ *write "' "$C/units.sh" | head -1 | cut -d: -f1)
[ -z "$miss" ] && [ -n "$acc" ] && [ -n "$w1" ] && [ "$acc" -lt "$w1" ] \
  && h_pass "toda conta das unidades é criada antes da primeira unidade (root, 65532 ou systemd-journal)" \
  || h_failed "conta das unidades sem criação" "fora da lista:$miss; account na linha ${acc:-?}, primeira unidade na ${w1:-?}"
[ -d "$R/srv/possessio/backup" ] && h_pass "pasta das cópias criada" || h_failed "pasta das cópias"
PKG="$H_TMP/pkg"; mkdir -p "$PKG/bin" "$PKG/tools/ci"; cp -R "$H_ROOT/deploy" "$PKG/"; cp "$H_ROOT/tools/ci/versions.env" "$PKG/tools/ci/"
printf '#!/bin/sh\n[ $# = 1 ] && { echo "backup init" >&2; exit 2; }\necho "ops $*" >>"$STUB_LOG"\n' >"$PKG/bin/possessio-ops-linux-amd64"; chmod +x "$PKG/bin/possessio-ops-linux-amd64"
keepC=$C; C="$PKG/deploy/container"
STUBENV="$DOCKER STUB_DOCKER_SECOPTS=[\"name=seccomp\",\"name=selinux\"]" run "$(bin uname docker cosign timedatectl ss semanage restorecon systemctl)" apply --systemd
C=$keepC
h_expect "apply com o binário no pacote liga o backup" 0 "timer possessio-backup ligado"
grep -qx 'ExecStart=/opt/possessio/current/deploy/container/backup.sh run --scheduled' "$R/etc/systemd/system/possessio-backup.service" \
  && grep -q '^systemctl enable --now possessio-backup.timer' "$STUB_LOG" && grep -q "^ops backup init .*-data-dir $R/srv/possessio " "$STUB_LOG" \
  && h_pass "timer do backup e chaves (BK-BKP13)" || h_failed "backup no install.sh" "$(grep -E 'backup|ops ' "$STUB_LOG")"
# BK-BKP30: sem --systemd as chaves são criadas do mesmo jeito, só o timer fica de fora.
rm -f "$R/etc/systemd/system/possessio-backup.timer"; : >"$STUB_LOG"; C="$PKG/deploy/container"
STUBENV="$DOCKER STUB_DOCKER_SECOPTS=[\"name=seccomp\",\"name=selinux\"]" run "$(bin uname docker cosign timedatectl ss semanage restorecon systemctl)" apply
C=$keepC
grep -q "^ops backup init " "$STUB_LOG" && [ ! -e "$R/etc/systemd/system/possessio-backup.timer" ] && h_pass "chaves do backup criadas também sem systemd (BK-BKP30)" || h_failed "chaves sem systemd" "$(grep 'ops ' "$STUB_LOG")"
# Atualização automática (S-0012, S-0047 §5, BK-OP50..54): timer da busca, path do executor, guarda e ops.json.
printf 'POSSESSIO_APPS=1\nPOSSESSIO_APP_1_HOST=app1.example.com\n' >"$R/etc/possessio/apps.env"; : >"$STUB_LOG"
STUBENV="$DOCKER STUB_DOCKER_SECOPTS=[\"name=seccomp\",\"name=selinux\"]" run "$(bin uname docker cosign timedatectl ss semanage restorecon systemctl)" apply --systemd --auto-update
h_expect "apply --auto-update sem o binário da guarda falha e diz por quê" 1 "sem a guarda a atualização automática não liga"
[ ! -e "$R/etc/systemd/system/possessio-update-fetch.timer" ] && h_pass "e não deixa a busca sozinha" || h_failed "busca sem guarda"
# O pacote de release traz o binário; o repositório não: entra aqui e as unidades rodam de novo.
mkdir -p "$R/opt/possessio/current/bin"; echo bin >"$R/opt/possessio/current/bin/possessio-ops-linux-amd64"
env -i PATH="$(bin uname systemctl)" HOME="$H_TMP" STUB_LOG="$STUB_LOG" POSSESSIO_HOST_ROOT="$R" "$SH" "$C/units.sh" auto-update >/dev/null 2>&1
U="$R/etc/systemd/system"
grep -q 'update.sh fetch' "$U/possessio-update-fetch.service" && grep -q 'OnUnitActiveSec=6h' "$U/possessio-update-fetch.timer" \
  && grep -q 'update.sh exec' "$U/possessio-update-exec.service" && grep -q 'DirectoryNotEmpty=/var/lib/possessio/update/switch' "$U/possessio-update-exec.path" \
  && grep -q 'possessio-ops run -config /etc/possessio/ops.json' "$U/possessio-ops.service" && h_pass "units da busca, do executor e da guarda" || h_failed "units do auto-update"
grep -qx 'StartLimitIntervalSec=0' "$U/possessio-update-exec.service" && h_pass "executor sem limite de partidas (BK-OP113)" || h_failed "limite de partidas"
# Quem só atualiza passa pelo ensure: a unidade antiga é refeita, e o path parado volta.
sed -i.bak 's/^Wants=docker.service network-online.target/Requires=docker.service/' "$U/possessio-stack.service" && rm -f "$U/possessio-stack.service.bak"
sed -i.bak '/StartLimit/d' "$U/possessio-update-exec.service" && rm -f "$U/possessio-update-exec.service.bak"; cp "$STUB_LOG" "$H_TMP/antes.log"
env -i PATH="$(bin uname systemctl)" HOME="$H_TMP" STUB_LOG="$STUB_LOG" POSSESSIO_HOST_ROOT="$R" "$SH" "$C/units.sh" ensure --install >/dev/null 2>&1
grep -qx 'StartLimitIntervalSec=0' "$U/possessio-update-exec.service" && grep -q 'start --no-block possessio-update-exec.path' "$STUB_LOG" && h_pass "atualização refaz a unidade e religa o path parado" || h_failed "ensure não refez" "$(tail -20 "$STUB_LOG")"
grep -qx 'Wants=docker.service' "$U/possessio-stack.service" && ! grep -q '^Requires=' "$U/possessio-stack.service" && grep -q '^ExecStop=' "$U/possessio-stack.service" && h_pass "e a unidade da pilha deixa de cair com o Docker (BK-OP119, ST-1292)" || h_failed "unidade da pilha" "$(cat "$U/possessio-stack.service")"
cp "$H_TMP/antes.log" "$STUB_LOG"
grep -q 'enable --now possessio-update-fetch.timer possessio-update-exec.path' "$STUB_LOG" && h_pass "timer e path habilitados" || h_failed "enable auto-update" "$(cat "$STUB_LOG")"
grep -q '"url":"https://app1.example.com:8443/"' "$R/etc/possessio/ops.json" && grep -q '"strategy": "in-place"' "$R/etc/possessio/ops.json" \
  && h_pass "ops.json com a sonda da aplicação pelo caminho real e estratégia in-place" || h_failed "ops.json" "$(cat "$R/etc/possessio/ops.json" 2>&1)"
# BK-CD80, ST-1185: rodar o apply de novo não apaga do host.env o que o assistente e o operador puseram, e não repete o que é dele
he="$R/etc/possessio/host.env"
printf '%s\n' POSSESSIO_SECRETS_DIR=/etc/possessio/secrets POSSESSIO_LOCAL_VAULT=1 POSSESSIO_TRAP=on POSSESSIO_CSP=off POSSESSIO_LSM=none 'rm -rf /' >>"$he"
for _ in 1 2; do STUBENV="$DOCKER STUB_DOCKER_SECOPTS=[\"name=seccomp\",\"name=selinux\"]" run "$(bin uname docker cosign timedatectl ss semanage restorecon systemctl)" apply --systemd; done
[ "$(grep -cE '^POSSESSIO_(SECRETS_DIR=/etc/possessio/secrets|LOCAL_VAULT=1|TRAP=on|CSP=off)$' "$he")" = 4 ] && [ "$(grep '^POSSESSIO_LSM=' "$he")" = POSSESSIO_LSM=selinux ] && ! grep -q '^rm' "$he" \
  && h_pass "apply de novo conserva as escolhas do host.env e refaz as dele" || h_failed "host.env" "$(cat "$he")"
# Toda chave que as outras frentes escrevem (assistente, console, units, operador), um comentário e o DOCKER_HOST à mão:
# duas rodadas, cada uma igual à anterior, e cada linha no lugar. As da detecção não voltam do arquivo antigo.
hand='# nota do operador
DOCKER_HOST=unix:///run/docker-alt.sock
POSSESSIO_PKI_DIR=/var/lib/possessio-pki
POSSESSIO_ENVOY_CONFIG=/etc/possessio/envoy.yaml
POSSESSIO_GATE_ASSERTION_KEY=softkms:file=/etc/possessio/keys/a.softkms;risk=/etc/possessio/risk/r.json
POSSESSIO_DECEIVE_LANGS=pt,en
POSSESSIO_ENROLL=on
POSSESSIO_COLLECTOR_URL=https://10.0.0.1:9443
POSSESSIO_HISTORY=off
POSSESSIO_REMOTE_SUPPORT=off
POSSESSIO_TELEMETRY=off
POSSESSIO_CSP_PROMOTE=manual
POSSESSIO_OPS=off
POSSESSIO_TRUST_POLICY=/etc/possessio/trust-policy.txt
POSSESSIO_SIGNER_ISSUER=https://issuer.example.com
POSSESSIO_SIGNER_IDENTITY=^https://github\.com/fork/.*$
POSSESSIO_APPARMOR_MODE=complain
POSSESSIO_ACCEPT_NO_LSM=2020-01-02T03:04:05Z
POSSESSIO_BASE_MODE=enforce'
printf '%s\n' "$hand" >>"$he"
STUBENV="$DOCKER STUB_DOCKER_SECOPTS=[\"name=seccomp\",\"name=selinux\"]" run "$(bin uname docker cosign timedatectl ss semanage restorecon systemctl)" apply --systemd; cp "$he" "$H_TMP/he1"
STUBENV="$DOCKER STUB_DOCKER_SECOPTS=[\"name=seccomp\",\"name=selinux\"]" run "$(bin uname docker cosign timedatectl ss semanage restorecon systemctl)" apply --systemd
cmp -s "$he" "$H_TMP/he1" && h_pass "duas rodadas seguidas: host.env idêntico" || h_failed "host.env muda a cada rodada" "$(diff "$H_TMP/he1" "$he")"
printf '%s\n' "$hand" | grep -Ev '^POSSESSIO_(APPARMOR_MODE|ACCEPT_NO_LSM|BASE_MODE)=' | while IFS= read -r l; do [ "$(grep -cxF -- "$l" "$he")" = 1 ] || echo "$l"; done >"$H_TMP/miss"
[ ! -s "$H_TMP/miss" ] && h_pass "toda chave das outras frentes, o comentário e o DOCKER_HOST ficam, uma vez cada" || h_failed "host.env perdeu ou repetiu" "$(cat "$H_TMP/miss"; cat "$he")"
grep -Eq '^POSSESSIO_(APPARMOR_MODE|ACCEPT_NO_LSM|BASE_MODE=enforce)' "$he" && h_failed "chave da detecção voltou do arquivo antigo" "$(cat "$he")" || h_pass "chaves da detecção (LSM, aceite, base) refeitas, não copiadas"
[ "$(grep -c '^# Gerado por' "$he")" = 1 ] && h_pass "um cabeçalho só" || h_failed "cabeçalho repetido" "$(cat "$he")"
host "$R" rocky 9.4 selinux; : >"$STUB_LOG"
STUBENV="$DOCKER STUB_DOCKER_SECOPTS=[\"name=seccomp\",\"name=selinux\"]" run "$(bin uname docker cosign timedatectl ss chcon systemctl)" apply
h_expect "SELinux sem semanage usa chcon com aviso" 0 "sem semanage"
grep -q '^chcon -R -t container_file_t' "$STUB_LOG" && h_pass "chcon aplicado" || h_failed "chcon"

host "$R" ubuntu 24.04 apparmor; mkdir -p "$R/etc/tetragon" "$R/var/run/tetragon" && : >"$R/var/run/tetragon/tetragon.sock"
STUBENV=$DOCKER run "$BD" apply --tetragon enforce; h_expect "Tetragon enforce sem monitor antes recusado" 1 "só depois de uma rodada"
STUBENV=$DOCKER run "$BD" apply --tetragon monitor; h_expect "Tetragon monitor instalado" 0 "pronto:"
ls "$R/etc/tetragon/tetragon.tp.d/" | grep -q 'possessio-gate-exec-monitor.yaml' && h_pass "políticas standalone em monitor" || h_failed "tetragon monitor"
STUBENV=$DOCKER run "$BD" apply --tetragon enforce; h_expect "Tetragon enforce depois do monitor" 0 "pronto:"
ls "$R/etc/tetragon/tetragon.tp.d/" | grep -q monitor && h_failed "monitor removido no enforce" || h_pass "monitor removido no enforce"
STUBENV=$DOCKER run "$BD" apply --tetragon enforce; h_expect "Tetragon enforce de novo (idempotente)" 0 "pronto:"
# Tetragon em contêiner (sem unidade systemd): as políticas novas só entram com o contêiner reiniciado. Antes o apply
# pedia só ao systemctl e o Tetragon seguia sem as políticas da suíte (achado no ensaio amd64).
: >"$STUB_LOG"
STUBENV="$DOCKER STUB_NO_TETRAGON_UNIT=1 STUB_DOCKER_PS=c0ffee1234ab|quay.io/cilium/tetragon:v1.6.0" run "$BD" apply --tetragon enforce
h_expect "Tetragon em contêiner: apply termina" 0 "pronto:"
h_called "Tetragon em contêiner reiniciado para reler as políticas" "docker restart c0ffee1234ab"
: >"$STUB_LOG"
STUBENV="$DOCKER STUB_DOCKER_PS=c0ffee1234ab|quay.io/cilium/tetragon:v1.6.0" run "$BD" apply --tetragon enforce
h_not_called "Tetragon com unidade systemd: contêiner não é tocado" "docker restart"
# S-0053 BK-PB06..PB08: base provisória sem --tetragon começa em monitor; saída com os destinos do host; host.env.
host "$R" ubuntu 24.04 apparmor
STUBENV=$DOCKER run "$BD" apply --egress-allow 10.20.0.0/16; h_expect "base provisória: apply sem --tetragon põe monitor" 0 "pronto:"
E="$R/etc/tetragon/tetragon.tp.d/possessio-envoy-egress-monitor.yaml"
grep -q POSSESSIO_EGRESS_ALLOW "$E" && h_failed "marcador da saída trocado" || h_pass "marcador da saída trocado"
grep -q '"10.20.0.0/16"' "$E" && grep -q '"172.16.0.0/12"' "$E" && grep -q '"127.0.0.0/8"' "$E" && h_pass "saída: loopback, redes do Docker e --egress-allow" || h_failed "destinos da saída" "$(cat "$E")"
grep -qx 'POSSESSIO_BASE=provisoria' "$R/etc/possessio/host.env" && grep -qx 'POSSESSIO_BASE_MODE=monitor' "$R/etc/possessio/host.env" && h_pass "host.env registra a base provisória em monitor" || h_failed "host.env base"
STUBENV=$DOCKER run "$BD" apply --tetragon enforce; h_expect "base provisória em enforce" 0 "pronto:"
ls "$R/etc/tetragon/tetragon.tp.d/" | grep -q 'egress-monitor' && h_failed "saída em monitor removida no enforce" || h_pass "saída em monitor removida no enforce"
STUBENV=$DOCKER run "$BD" apply; h_expect "apply depois mantém enforce" 0 "pronto:"
grep -qx 'POSSESSIO_BASE_MODE=enforce' "$R/etc/possessio/host.env" && h_pass "enforce não volta a monitor sozinho" || h_failed "modo mantido"
STUBENV=$DOCKER run "$BD" apply --egress-allow 10.0.0.1/32,evil; h_expect "--egress-allow só CIDR IPv4" 2 "só aceita CIDR"
STUBENV=$DOCKER run "$BD" apply --egress-allow 0.0.0.0/0; h_expect "--egress-allow 0.0.0.0/0 recusado" 2 "abre a saída para a internet"
host "$R" ubuntu 24.04 apparmor; rm -rf "$R/var/run/tetragon"
STUBENV="$DOCKER STUB_SHIRUDO_OK=1 STUB_SHIRUDO_UPATCHES=possessio-edge-exec,possessio-edge-egress" run "$(bin uname docker cosign timedatectl ss apparmor_parser systemctl shirudo)" apply
h_expect "base completa: apply com Shirudo" 0 "pronto:"
grep -qx 'POSSESSIO_BASE=shirudo' "$R/etc/possessio/host.env" && [ ! -d "$R/etc/tetragon/tetragon.tp.d" ] && h_pass "Shirudo: host.env registra e nenhuma política do Tetragon" || h_failed "host.env shirudo"

echo "== trava do SO (host-prepare)"
host "$R" ubuntu 24.04 apparmor
BH=$(bin uname docker cosign timedatectl ss apparmor_parser systemctl sysctl sshd ufw apt-get)
mkdir -p "$R/var/lib/apt/periodic" && touch "$R/var/lib/apt/periodic/update-success-stamp"
STUBENV="STUB_PENDING=12" hp "$BH" status; h_expect "status roda" 0
printf '%s' "$H_OUT" | grep -q '^block|host.updates|12 pacote' && h_pass "12 atualizações pendentes bloqueiam" || h_failed "pendentes" "$H_OUT"
printf '%s' "$H_OUT" | grep -q '^block|host.sysctl' && h_pass "sysctl fora da base bloqueia" || h_failed "sysctl" "$H_OUT"
touch -t 202001010000 "$R/var/lib/apt/periodic/update-success-stamp"
STUBENV="" hp "$BH" status; printf '%s' "$H_OUT" | grep -q '^block|host.updates|não foi possível saber' && h_pass "cache velho = não sabe = bloqueia" || h_failed "cache velho" "$H_OUT"
touch "$R/var/lib/apt/periodic/update-success-stamp"
mkdir -p "$R/var/run" && : >"$R/var/run/reboot-required"
STUBENV="" hp "$BH" status; printf '%s' "$H_OUT" | grep -q '^block|host.reboot' && h_pass "reinício pendente bloqueia" || h_failed "reboot" "$H_OUT"
rm -f "$R/var/run/reboot-required"; mkdir -p "$R/boot" && : >"$R/boot/vmlinuz-6.8.0-60-generic"
STUBENV="" hp "$BH" status; printf '%s' "$H_OUT" | grep -q 'kernel 6.8.0-60-generic instalado' && h_pass "kernel novo instalado e não carregado bloqueia" || h_failed "kernel novo" "$H_OUT"
rm -f "$R/boot/vmlinuz-6.8.0-60-generic"
# Achado na homologação: porta fora de 1..65535 passava até o sshd -t.
for bad in 0 70000; do STUBENV="" hp "$BH" harden --dry-run --ssh-port "$bad"; h_expect "porta SSH $bad recusada" 2 "porta inválida"; done
STUBENV="" hp "$BH" harden --dry-run --ssh-port 2222; [ "$H_RC" != 2 ] && h_pass "porta SSH 2222 aceita" || h_failed "porta 2222 recusada" "$H_OUT"

# Host em conformidade: arquivos da base, serviços ativos, sysctl e sshd conformes.
mkdir -p "$R/etc/modprobe.d" "$R/etc/audit/rules.d" "$R/etc/apt/apt.conf.d" "$R/etc/security/limits.d" "$R/etc/docker" "$R/etc/ssh" "$R/home/ops/.ssh"
: >"$R/etc/modprobe.d/90-possessio-blacklist.conf"; : >"$R/etc/audit/rules.d/90-possessio.rules"; : >"$R/etc/security/limits.d/90-possessio.conf"
echo 'APT::Periodic::Unattended-Upgrade "1";' >"$R/etc/apt/apt.conf.d/20auto-upgrades"
echo 'ssh-ed25519 AAAA test' >"$R/home/ops/.ssh/authorized_keys"
printf '{ "live-restore": true, "no-new-privileges": true, "userland-proxy": false }\n' >"$R/etc/docker/daemon.json"
sed -n '/^SYSCTL=/,/^fs.suid_dumpable/p' "$C/host-prepare.sh" | sed 's/^SYSCTL="//; s/"$//; s/\$KPTR/1/' >"$H_TMP/sysctl.base"  # 1: hosts de teste têm Tetragon (base provisória, S-0053)
OKENV="STUB_SERVICES_OK=1 STUB_SYSCTL_OK=1 STUB_BASELINE_SYSCTL=$H_TMP/sysctl.base STUB_SSHD_OK=1 STUB_DOCKER_VERSION=27.3.1"
STUBENV=$OKENV hp "$BH" status
printf '%s' "$H_OUT" | grep -q '^block' && h_failed "host em conformidade sem bloqueio" "$H_OUT" || h_pass "host em conformidade sem bloqueio"
SKIPHP=0 STUBENV="$OKENV $DOCKER" run "$BH" check; h_expect "install check lê a trava do SO e libera" 0 "host pronto"
SKIPHP=0 STUBENV="$DOCKER STUB_PENDING=3 STUB_DOCKER_VERSION=27.3.1" run "$BH" apply; h_expect "apply recusado com SO desatualizado" 1 "3 pacote(s) com atualização pendente"
rm -f "$R/home/ops/.ssh/authorized_keys"
STUBENV=$OKENV hp "$BH" status
printf '%s' "$H_OUT" | grep -q '^warn|host.ssh.keys' && h_pass "sem chave SSH a senha é mantida (não tranca o operador)" || h_failed "ssh sem chave" "$H_OUT"

STUBENV="STUB_DOCKER_VERSION=27.3.1" hp "$BH" harden --dry-run
h_expect "daemon.json de terceiros não é sobrescrito" 1 "não é da suíte"
# BK-CD87: rodar de novo não reinicia o Docker, a não ser que a configuração mude ou ainda não esteja em vigor.
sed -n '/^      put 0644 "\$j" <<EOF$/,/^EOF$/{/EOF$/d;s/\$se$//;p;}' "$C/host-prepare.sh" >"$R/etc/docker/daemon.json"; echo x >"$R/etc/docker/daemon.json.possessio"
STUBENV="STUB_DOCKER_VERSION=27.3.1 STUB_DOCKER_LIVE=true" hp "$BH" harden --dry-run
printf '%s' "$H_OUT" | grep -q "reinicia o Docker" && h_failed "Docker reiniciado à toa" "$H_OUT" || h_pass "configuração igual e em vigor: o Docker não é reiniciado"
STUBENV="STUB_DOCKER_VERSION=27.3.1 STUB_DOCKER_LIVE=false" hp "$BH" harden --dry-run
printf '%s' "$H_OUT" | grep -q "reinicia o Docker" && h_pass "igual, mas fora de vigor: reinicia" || h_failed "não reiniciou fora de vigor" "$H_OUT"
echo '{ "live-restore": false }' >"$R/etc/docker/daemon.json"; STUBENV="STUB_DOCKER_VERSION=27.3.1 STUB_DOCKER_LIVE=true" hp "$BH" harden --dry-run
printf '%s' "$H_OUT" | grep -q "reinicia o Docker" && h_pass "configuração mudou: reinicia" || h_failed "não reiniciou com mudança" "$H_OUT"
rm -f "$R/etc/docker/daemon.json" "$R/etc/docker/daemon.json.possessio"; # BK-CD44: com Tetragon no host o kptr_restrict esperado é 1 (o agente lê kallsyms); sem, 2.
sed 's/^kernel.kptr_restrict = 2/kernel.kptr_restrict = 1/' "$H_TMP/sysctl.base" >"$H_TMP/sysctl.tet"
mkdir -p "$R/etc/tetragon"
STUBENV="STUB_SERVICES_OK=1 STUB_SYSCTL_OK=1 STUB_BASELINE_SYSCTL=$H_TMP/sysctl.tet STUB_SSHD_OK=1 STUB_DOCKER_VERSION=27.3.1" hp "$BH" status
printf '%s' "$H_OUT" | grep -q '^ok|host.sysctl' && h_pass "com Tetragon, kptr_restrict 1 é a linha de base" || h_failed "kptr com Tetragon" "$H_OUT"
sed 's/^kernel.kptr_restrict = 1/kernel.kptr_restrict = 2/' "$H_TMP/sysctl.base" >"$H_TMP/sysctl.k2"
STUBENV="STUB_SERVICES_OK=1 STUB_SYSCTL_OK=1 STUB_BASELINE_SYSCTL=$H_TMP/sysctl.k2 STUB_SSHD_OK=1 STUB_DOCKER_VERSION=27.3.1" hp "$BH" status
printf '%s' "$H_OUT" | grep -q '^block|host.sysctl|.*kernel.kptr_restrict=2' && h_pass "com Tetragon, kptr_restrict 2 é apontado" || h_failed "kptr 2 com Tetragon" "$H_OUT"
rm -rf "$R/etc/tetragon"
: >"$STUB_LOG"
STUBENV="STUB_DOCKER_VERSION=27.3.1" hp "$BH" harden --dry-run --allow-port 9443
h_expect "harden --dry-run lista as ações" 0 "ufw: nega entrada, libera 22/tcp, 8443/tcp e 9443"
# Troca da porta do SSH: a antiga segue no firewall e no sshd até o administrador entrar pela nova.
STUBENV="STUB_DOCKER_VERSION=27.3.1" hp "$BH" harden --dry-run --ssh-port 2222 --ssh-keep-port 22
h_expect "porta nova do SSH mantém a antiga aberta no firewall" 0 "libera 2222/tcp, 8443/tcp e 22"
grep -q '"Port $ssh_port" ${ssh_keep:+"Port $ssh_keep"}' "$C/host-prepare.sh" && h_pass "sshd ouve a porta antiga junto com a nova" || h_failed "sshd sem a porta antiga"
STUBENV="STUB_DOCKER_VERSION=27.3.1" hp "$BH" harden --dry-run --ssh-port 22 --ssh-keep-port 22
printf '%s' "$H_OUT" | grep -q "libera 22/tcp, 8443/tcp e" && h_failed "mesma porta duplicada no firewall" "$H_OUT" || h_pass "mesma porta não duplica"
for a in "sysctl --system" "liga o auditd" "SSH" "unattended-upgrades" "AppArmor ligado no boot" "coredump" "journald.conf.d" "daemon.json"; do
  printf '%s' "$H_OUT" | grep -qi "$a" || h_failed "harden inclui: $a" "$H_OUT"
done
h_pass "harden cobre sysctl, auditd, SSH, atualização automática, LSM, firewall, core dump, journal e Docker"
# Oracle 9 na Magalu traz 01-permitrootlogin.conf ("prohibit-password"): no sshd vale a primeira ocorrência, então o
# arquivo da suíte precisa vir antes de qualquer 01-* para o "PermitRootLogin no" valer; o 10- antigo sai.
printf '%s' "$H_OUT" | grep -q 'arquivo /etc/ssh/sshd_config.d/00-possessio.conf' && h_pass "SSH da suíte lido antes dos arquivos da imagem" || h_failed "SSH da suíte depois de 01-*" "$H_OUT"
mkdir -p "$R/etc/ssh/sshd_config.d" && : >"$R/etc/ssh/sshd_config.d/10-possessio.conf"
STUBENV="STUB_DOCKER_VERSION=27.3.1" hp "$BH" harden --dry-run --allow-port 9443
printf '%s' "$H_OUT" | grep -q 'remove o 10-possessio.conf antigo' && h_pass "arquivo SSH antigo da suíte removido na atualização" || h_failed "10-possessio.conf antigo fica" "$H_OUT"
rm -f "$R/etc/ssh/sshd_config.d/10-possessio.conf"; : >"$STUB_LOG"
STUBENV="STUB_DOCKER_VERSION=27.3.1" hp "$BH" harden --dry-run --allow-port 9443
[ -s "$STUB_LOG" ] && grep -qv '^uname\|^docker --version\|^sshd -T\|^sysctl -n' "$STUB_LOG" && h_failed "dry-run não executa nada" "$(cat "$STUB_LOG")" || h_pass "dry-run não executa nada"
# Ubuntu 22.04: o apport é só script SysV; o harden também tem de desligá-lo (bateria de SOs, 2026-12-01)
mkdir -p "$R/etc/init.d" && : >"$R/etc/init.d/apport"
STUBENV="STUB_DOCKER_VERSION=27.3.1" hp "$BH" harden --dry-run
printf '%s' "$H_OUT" | grep -q "desliga o apport" && h_pass "apport só em /etc/init.d também é desligado" || h_failed "apport SysV" "$H_OUT"
rm -f "$R/etc/init.d/apport"
# Docker instalado depois do prepare: o bloqueio diz o que fazer
printf '{ "live-restore": true }\n' >"$R/etc/docker/daemon.json"
STUBENV=$OKENV hp "$BH" status
printf '%s' "$H_OUT" | grep -q "^block|host.docker|.*rode install.sh prepare de novo" && h_pass "daemon do Docker sem a base aponta o prepare" || h_failed "dica do prepare" "$H_OUT"
rm -f "$R/etc/docker/daemon.json"
# apt espera a trava em vez de falhar quando a atualização automática roda no boot
: >"$STUB_LOG"; STUBENV="STUB_PENDING=0" hp "$BH" update
grep -q "apt-get -o DPkg::Lock::Timeout=600 update" "$STUB_LOG" && grep -q "apt-get -o DPkg::Lock::Timeout=600 -y -q" "$STUB_LOG" \
  && h_pass "apt-get espera a trava (DPkg::Lock::Timeout)" || h_failed "apt espera a trava" "$(cat "$STUB_LOG")"
# ST-742: o bloqueio de módulos cobre o SCTP (nginx2root) e o AF_ALG, no host-prepare e no Flatcar.
for m in sctp algif_aead; do
  grep -q "^MODULES='.*\b$m\b" "$C/host-prepare.sh" && h_pass "host-prepare bloqueia o módulo $m (ST-742)" || h_failed "host-prepare bloqueia $m"
  grep -q "install $m /bin/false" "$C/../hardening/host/flatcar.bu" && h_pass "Flatcar bloqueia o módulo $m (ST-742)" || h_failed "Flatcar bloqueia $m"
done
STUBENV="" hp "$BH" update --accept-no-updates "espelho interno em manutenção"; h_expect "dispensa de atualização registrada" 0
STUBENV="STUB_PENDING=5" hp "$BH" status; printf '%s' "$H_OUT" | grep -q '^warn|host.updates|atualização dispensada pelo operador' && h_pass "dispensa vira aviso, não silêncio" || h_failed "dispensa" "$H_OUT"

echo "== pré-requisitos que o instalador alcança sozinho (base protegida, fail2ban, resumo)"
SKIPHP=1   # o SKIPHP=0 dos testes da trava do SO persiste no sh do macOS
# sc <PATH> <script> <args...>: um script de deploy/container com o root falso em $R
sc() { local p=$1 f=$2; shift 2; H_OUT=$(env -i PATH="$p" HOME="$H_TMP" TMPDIR="$H_TMP" STUB_LOG="$STUB_LOG" POSSESSIO_HOST_ROOT="$R" \
  $STUBENV "$SH" "$C/$f" "$@" 2>&1); H_RC=$?; }
installable_host() { host "$R" "$@"; mkdir -p "$R/sys/kernel/btf" "$R/run/systemd/system" && : >"$R/sys/kernel/btf/vmlinux"; }
# VAR=valor antes de uma função persiste no sh do macOS (bash em modo POSIX): o host sem base liga e desliga o NOBASE.
nobase() { NOBASE=1; "$@"; unset NOBASE; }
# Sem unidade tetragon (STUB_NO_TETRAGON_UNIT): host sem nenhum Tetragon instalado.
NU="STUB_NO_TETRAGON_UNIT=1"; DOCKERNU="$DOCKER $NU"
BI=$(bin uname docker cosign timedatectl ss apparmor_parser systemctl df tar sha256sum curl)

nobase installable_host ubuntu 24.04 apparmor
STUBENV=$DOCKERNU run "$BI" check; h_expect "sem base num host apto: aponta o prepare, que instala o Tetragon" 1 "rode install.sh prepare, que instala o Tetragon"
printf '%s' "$H_OUT" | grep -q "^requisitos mínimos não atingidos:" && printf '%s' "$H_OUT" | grep -q "^  - sem base protegida" \
  && h_pass "resumo no fim lista cada requisito não atingido" || h_failed "resumo dos requisitos" "$H_OUT"
STUBENV="$NU" sc "$BI" base-install.sh can-install; h_expect "base-install can-install: apto" 0
STUBENV="$NU" sc "$BI" base-install.sh ensure --dry-run
h_expect "ensure --dry-run baixa o pacote fixado da release oficial" 0 "releases/download/v1.8.0/tetragon-v1.8.0-amd64.tar.gz"
printf '%s' "$H_OUT" | grep -q "e88691c5f05a2a61aba58974a080603050b924c7f13ecc06f3d05172feb05f59" && h_pass "SHA-256 fixado conferido" || h_failed "SHA-256 do Tetragon" "$H_OUT"
STUBENV="$NU STUB_UNAME_M=aarch64" sc "$BI" base-install.sh ensure --dry-run; h_expect "arm64 usa o pacote arm64" 0 "tetragon-v1.8.0-arm64.tar.gz"
for a in amd64 arm64; do
  v=$(sed -n "s/^TETRAGON_SHA256_$(printf %s "$a" | tr a-z A-Z)=//p" "$C/base-install.sh")
  grep -q "$v" "$H_ROOT/docs/self-install.md" && h_pass "SHA-256 $a igual ao do guia de instalação" || h_failed "SHA-256 $a diverge do docs/self-install.md"
done
grep -v '^ *#' "$C/base-install.sh" | grep -Eq '(^|[ ;(])(ba)?sh [^|]*install\.sh' && h_failed "base-install.sh não executa script baixado" || h_pass "base-install.sh não executa o install.sh baixado"

# Sem requisito mínimo: para e lista cada um (pedido do operador: dizer por que não instalou).
nobase host "$R" ubuntu 24.04 apparmor
STUBENV="$DOCKERNU STUB_UNAME_R=5.3.0-1-generic" run "$BI" check
h_expect "kernel velho e sem BTF: recusa sem oferecer a instalação" 1 "não pode ser instalado sozinho"
for w in "kernel 5.4 ou mais novo" "BTF do kernel" "systemd como init" "Shirudo (base completa) não é instalado por script"; do
  printf '%s' "$H_OUT" | grep -q "$w" && h_pass "lista o requisito: $w" || h_failed "requisito $w" "$H_OUT"
done
STUBENV="$NU STUB_UNAME_R=5.3.0-1-generic" sc "$BI" base-install.sh ensure
h_expect "ensure sem requisito: não instala e diz por quê" 1 "não consegui instalar a base protegida"
printf '%s' "$H_OUT" | grep -q "  - kernel 5.4 ou mais novo: este host tem 5.3.0-1-generic" && h_pass "diz o que o host tem e o que precisa" || h_failed "detalhe do requisito" "$H_OUT"
nobase installable_host ubuntu 24.04 apparmor
mkdir -p "$R/sys/kernel/security" && echo "none integrity [confidentiality]" >"$R/sys/kernel/security/lockdown"
STUBENV="$NU" sc "$BI" base-install.sh check; h_expect "lockdown confidentiality impede o eBPF" 1 "lockdown fora do modo confidentiality"
nobase installable_host rocky 8.10 selinux
echo 'VERSION_ID="8.10"' >>"$R/etc/os-release"
STUBENV="$NU STUB_UNAME_R=4.18.0-553.el8_10.x86_64" sc "$BI" base-install.sh can-install; h_expect "Enterprise Linux 8 (4.18 com BTF portado) é apto" 0
STUBENV="$NU" sc "$BI" base-install.sh ensure --dry-run
POSSESSIO_BASE_INSTALL=no STUBENV="$NU POSSESSIO_BASE_INSTALL=no" sc "$BI" base-install.sh ensure; h_expect "POSSESSIO_BASE_INSTALL=no não instala e diz o que fazer" 1 "POSSESSIO_BASE_INSTALL=no"
installable_host ubuntu 24.04 apparmor
STUBENV="$NU" sc "$BI" base-install.sh ensure --dry-run; h_expect "Tetragon já rodando: nada a instalar" 0 "já rodando"
nobase installable_host ubuntu 24.04 apparmor
STUBENV="" sc "$BI" base-install.sh ensure --dry-run; h_expect "Tetragon instalado e parado: só liga" 0 "serviço parado: liga"
BSI=$(bin uname systemctl df tar sha256sum curl shirudo)
nobase installable_host ubuntu 24.04 apparmor
STUBENV="$NU" sc "$BSI" base-install.sh ensure --dry-run; h_expect "Shirudo presente: não instala o Tetragon (bases exclusivas)" 0 "o Tetragon não é instalado"

# fail2ban obrigatório (S-0052, BK-BAN30..BAN32)
BA=$(bin uname docker cosign timedatectl ss apparmor_parser systemctl df apt-get dnf rpm sshd)
BNF=$(NOF2B=1 bin uname docker cosign timedatectl ss apparmor_parser systemctl df apt-get dnf sshd)
installable_host ubuntu 24.04 apparmor
STUBENV=$DOCKER run "$BNF" check; h_expect "sem fail2ban: recusa e aponta o prepare" 1 "fail2ban ausente (obrigatório): rode install.sh prepare"
STUBENV="$DOCKER STUB_F2B_DOWN=1" run "$BA" check; h_expect "fail2ban parado: recusa" 1 "serviço não está ativo"
STUBENV="$DOCKER STUB_F2B_JAILS=" run "$BA" check; h_expect "fail2ban sem a jail do SSH: recusa" 1 "sem a jail do SSH"
STUBENV=$DOCKER run "$BA" check; h_expect "fail2ban com a jail do SSH: ok" 0 "fail2ban ativo com a jail do SSH"
printf '%s' "$H_OUT" | grep -q "possessio-edge ainda não ativa: o install.sh apply liga" && h_pass "jail da borda: o apply liga" || h_failed "aviso da jail da borda" "$H_OUT"
STUBENV="$DOCKER STUB_F2B_JAILS=sshd,possessio-edge" run "$BA" check; h_expect "jail da borda ativa" 0 "jail possessio-edge ativa"
STUBENV="" sc "$BNF" fail2ban-install.sh ensure --dry-run
h_expect "Ubuntu: instala fail2ban e python3-systemd da distribuição" 0 "instala fail2ban e python3-systemd"
printf '%s' "$H_OUT" | grep -q "jail do SSH em /etc/fail2ban/jail.d/possessio-sshd.local (portas ssh, journal)" && h_pass "jail do SSH pelo journal" || h_failed "jail do SSH" "$H_OUT"
# Jail do SSH que o cliente já mantém ativa fica como está: nada de possessio-sshd.local por cima (BK-BAN31).
STUBENV="" sc "$BA" fail2ban-install.sh ensure --dry-run
h_expect "fail2ban do cliente com a jail do SSH ativa: mantida" 0 "jail do SSH já ativa na configuração deste host: mantida como está"
printf '%s' "$H_OUT" | grep -q "possessio-sshd.local" && h_failed "jail do SSH do cliente sobrescrita" "$H_OUT" || h_pass "jail do SSH do cliente sem arquivo por cima"
installable_host rocky 9.5 selinux
STUBENV="" sc "$BNF" fail2ban-install.sh ensure --dry-run; h_expect "Rocky: liga o EPEL pelo pacote da distribuição" 0 "repositório EPEL (epel-release"
installable_host ol 9.5 selinux
STUBENV="" sc "$BNF" fail2ban-install.sh ensure --dry-run; h_expect "Oracle Linux: EPEL da Oracle" 0 "oracle-epel-release-el9"
installable_host rhel 9.5 selinux
STUBENV="" sc "$BNF" fail2ban-install.sh ensure --dry-run; h_expect "RHEL sem EPEL: para e diz como ligar" 1 "repositório EPEL no RHEL"
installable_host amzn 2023 selinux
STUBENV="$DOCKER" run "$BNF" check; h_expect "Amazon Linux: recusa com o motivo" 1 "Amazon Linux 2023 não tem fail2ban"
STUBENV="POSSESSIO_FAIL2BAN_INSTALL=no" sc "$BNF" fail2ban-install.sh can-install; h_expect "POSSESSIO_FAIL2BAN_INSTALL=no: não instalável" 1

# apply grava o ban.env padrão (borda, bloqueio local, Cloudflare desligada); um ban.env da console fica como está.
installable_host ubuntu 24.04 apparmor
STUBENV=$DOCKER run "$BA" apply; h_expect "apply com fail2ban conclui" 0 "pronto:"
grep -qx 'POSSESSIO_BAN_EDGE=on' "$R/etc/possessio/ban.env" && grep -qx 'POSSESSIO_BAN_CF=off' "$R/etc/possessio/ban.env" \
  && h_pass "ban.env padrão: borda ligada, Cloudflare desligada" || h_failed "ban.env padrão" "$(cat "$R/etc/possessio/ban.env" 2>&1)"
printf '%s\n' POSSESSIO_BAN_EDGE=on POSSESSIO_BAN_CF=on POSSESSIO_BAN_CF_ZONE=0123456789abcdef0123456789abcdef >"$R/etc/possessio/ban.env"
STUBENV=$DOCKER run "$BA" apply; h_expect "ban.env da console fica como está" 0 "ban.env já configurado"
grep -qx 'POSSESSIO_BAN_CF=on' "$R/etc/possessio/ban.env" && h_pass "Cloudflare do administrador preservada" || h_failed "ban.env sobrescrito"

# Ordem do prepare e do assistente: Docker -> base -> harden -> fail2ban.
ln() { grep -n "$1" "$2" | head -1 | cut -d: -f1; }
a=$(ln 'docker-install.sh" ensure' "$C/install.sh"); b=$(ln 'base-install.sh" ensure' "$C/install.sh"); c=$(ln 'host-prepare.sh" harden' "$C/install.sh"); d=$(ln 'fail2ban-install.sh" ensure' "$C/install.sh")
[ -n "$a" ] && [ "$a" -lt "$b" ] && [ "$b" -lt "$c" ] && [ "$c" -lt "$d" ] && h_pass "prepare: Docker, base, harden, fail2ban" || h_failed "ordem do prepare ($a $b $c $d)"
a=$(ln 'docker-install.sh" ensure' "$C/wizard.sh"); b=$(ln 'base-install.sh" ensure' "$C/wizard.sh"); c=$(ln 'host-prepare.sh" harden' "$C/wizard.sh"); d=$(ln 'fail2ban-install.sh" ensure' "$C/wizard.sh")
[ -n "$a" ] && [ "$a" -lt "$b" ] && [ "$b" -lt "$c" ] && [ "$c" -lt "$d" ] && h_pass "assistente: Docker, base, harden, fail2ban" || h_failed "ordem do assistente ($a $b $c $d)"
unset -f ln

# S-0064 (BK-CA06, ST-906): o certificado público respondido passa por check-cert-curves.sh com --borda-publica (só a
# cadeia que os navegadores veem cai no corte do Chrome) e a recusa para o wizard; o autoassinado de teste é P-384.
# (o wizard tem dois blocos com esse if: o das perguntas e o que instala; vale o que instala o certificado)
tls=$(awk '/^(el)?if \[ "\$POSSESSIO_TLS" = files \]; then$/{on=1; b=""} on{b=b $0 "\n"} on&&/^fi$/{on=0; if (b ~ /install -m 0644 "\$POSSESSIO_TLS_CERT"/) {printf "%s", b; exit}}' "$C/wizard.sh")
printf '%s\n' "$tls" | grep -q 'check-cert-curves.sh" --borda-publica "$POSSESSIO_TLS_CERT" 2>&1) || die' \
  && h_pass "certificado público conferido com --borda-publica, recusa para o wizard" || h_failed "certificado público sem --borda-publica ou sem die"
printf '%s\n' "$tls" | grep -q 'ec_paramgen_curve:P-384' && ! printf '%s\n' "$tls" | grep -q 'ec_paramgen_curve:P-256' \
  && h_pass "autoassinado de teste em P-384" || h_failed "autoassinado de teste fora de P-384"

rm -rf "$H_TMP"
printf '%s: %d/%d\n' "$(basename "$0")" $((H_COUNT - H_FAILS)) "$H_COUNT"
[ "$H_FAILS" -eq 0 ]
