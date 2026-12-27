#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Instalador da pilha de proteção em contêiner (S-0040, spec/suite/container-delivery.md, BK-CD10..CD28).
# Lê o host (CPU, distribuição, runtime de contêiner, Compose, LSM, seccomp, cgroups, eBPF, Tetragon, Falco,
# Shirudo, cosign, relógio, memória, porta) e prepara o que o perfil de produção do S-0011 precisa. POSIX sh: roda
# no dash, no ash do BusyBox e no bash. Não reconfigura Podman, kernel ou LSM. O que falta e dá para instalar, o
# prepare instala: Docker Engine (docker-install.sh), Tetragon como base protegida (base-install.sh, release oficial
# com SHA-256 fixado) e fail2ban com a jail do SSH (fail2ban-install.sh). O check confere também saídas de rede,
# portas e recursos, e termina com a lista dos requisitos mínimos não atingidos.
#
#   install.sh prepare [--dry-run] [--ssh-port N] [--allow-port N]   # atualiza o SO, instala o que falta e endurece
#   install.sh check [--json] [--runtime docker|podman] [--accept-no-lsm]
#   install.sh apply [--dry-run] [--runtime docker|podman] [--accept-no-lsm] [--apparmor-mode enforce|complain]
#                    [--install-cosign] [--tetragon monitor|enforce] [--egress-allow CIDR,...] [--systemd]
#                    [--signer-issuer URL --signer-identity REGEX]   # identidade do CI que assina as imagens
#                    [--trust-policy ARQ]   # política própria (ex.: key-offline em rede isolada), copiada para /etc/possessio
#                    [--idp none|keycloak]   # login: none (padrão, passkey no gate) ou Keycloak opcional
#                    [--deceive auto|on|off] # engano ativo: auto liga quando cabe (padrão); on exige; off desliga
#                    [--auto-update]         # timer que busca a release assinada e executor das trocas (update.sh)
#
# Ordem: prepare (pode pedir reinício: saída 3; reinicie e rode prepare de novo) -> check -> apply -> start.sh.
# apply só libera com o SO atualizado, sem reinício pendente e com a linha de base de hardening em vigor (BK-CD40).
# Saída: 0 = nada bloqueia; 1 = algo bloqueia (ou uma ação falhou); 2 = uso errado; 3 = reinicie a máquina.
# POSSESSIO_HOST_ROOT=DIR lê /etc, /proc, /sys e /run sob DIR e escreve sob DIR (só para os testes).
# Os sh -c de apply recebem os valores como argumentos posicionais de propósito.
# shellcheck disable=SC2016
set -u
# sudo no RHEL e derivados (secure_path) não inclui /usr/local/bin, onde ficam cosign e docker-compose.
if [ "$(id -u)" = 0 ] && [ -z "${POSSESSIO_HOST_ROOT:-}" ]; then PATH="/usr/local/sbin:/usr/local/bin:$PATH"; export PATH; fi

ROOT=${POSSESSIO_HOST_ROOT:-}
HERE=$(cd "$(dirname "$0")" && pwd)
BUNDLE=$(cd "$HERE/../.." && pwd)
HARD="$BUNDLE/deploy/hardening"
COSIGN_VERSION=v2.6.5
# SHA-256 do binário oficial, de cosign_checksums.txt da release (github.com/sigstore/cosign/releases/tag/v2.6.5).
COSIGN_SHA256_AMD64=c3b4f5410e608af03a5eb0aaac84a4313d8da131248e08ff1759ac70c79d1644
COSIGN_SHA256_ARM64=426193b4c5da4d4d643e822f48fe0cc8a476ca1782a272704831f5a0cef716d7
MIN_KERNEL=4.18

cmd=${1:-check}
[ $# -gt 0 ] && shift
if [ "$cmd" = prepare ]; then
  # Atualização primeiro: se pedir reinício, o hardening espera a próxima rodada (kernel novo carregado).
  "$(cd "$(dirname "$0")" && pwd)/host-prepare.sh" update "$@"; rc=$?
  [ "$rc" = 0 ] || exit "$rc"
  # Sem Docker, instala o Docker Engine do repositório oficial (chave conferida); Docker existente só é conferido.
  # Vem antes do harden, que endurece o daemon.json do Docker instalado.
  dry_arg=""; for a in "$@"; do [ "$a" = --dry-run ] && dry_arg=--dry-run; done
  sh "$(cd "$(dirname "$0")" && pwd)/docker-install.sh" ensure $dry_arg || exit 1
  # Base protegida (S-0053): sem Shirudo nem Tetragon, instala o Tetragon antes do harden (o kptr_restrict da linha
  # de base depende de haver Tetragon). Requisito mínimo não atingido: para e diz qual.
  sh "$(cd "$(dirname "$0")" && pwd)/base-install.sh" ensure $dry_arg || exit 1
  "$(cd "$(dirname "$0")" && pwd)/host-prepare.sh" harden "$@" || exit $?
  # fail2ban obrigatório (S-0052): depois do harden, para a jail do SSH já pegar a porta nova.
  sh "$(cd "$(dirname "$0")" && pwd)/fail2ban-install.sh" ensure $dry_arg || exit 1
  exit 0
fi
json=0 dry=0 want_runtime="" accept_no_lsm=0 aa_mode=enforce install_cosign=0 tetragon="" systemd=0 egress_allow="" auto_update=0
signer_issuer=${POSSESSIO_SIGNER_ISSUER:-} signer_identity=${POSSESSIO_SIGNER_IDENTITY:-} trust_policy="" idp=${POSSESSIO_IDP:-}
deceive=${POSSESSIO_DECEIVE_MODE:-auto} DECEIVE=off
while [ $# -gt 0 ]; do
  case "$1" in
    --json) json=1 ;;
    --dry-run) dry=1 ;;
    --runtime) want_runtime=${2:-}; shift ;;
    --accept-no-lsm) accept_no_lsm=1 ;;
    --apparmor-mode) aa_mode=${2:-}; shift ;;
    --install-cosign) install_cosign=1 ;;
    --tetragon) tetragon=${2:-}; shift ;;
    --systemd) systemd=1 ;;
    --auto-update) auto_update=1 ;;
    --egress-allow) egress_allow=${2:-}; shift ;;
    --signer-issuer) signer_issuer=${2:-}; shift ;;
    --signer-identity) signer_identity=${2:-}; shift ;;
    --trust-policy) trust_policy=${2:-}; shift ;;
    --idp) idp=${2:-}; shift ;;
    --deceive) deceive=${2:-}; shift ;;
    -h|--help) sed -n '5,21p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "install: argumento desconhecido: $1" >&2; exit 2 ;;
  esac
  shift
done
case "$cmd" in check|apply) ;; *) echo "install: use prepare, check ou apply" >&2; exit 2 ;; esac
case "$want_runtime" in ""|docker|podman) ;; *) echo "install: --runtime docker|podman" >&2; exit 2 ;; esac
case "$aa_mode" in enforce|complain) ;; *) echo "install: --apparmor-mode enforce|complain" >&2; exit 2 ;; esac
case "$tetragon" in ""|monitor|enforce) ;; *) echo "install: --tetragon monitor|enforce" >&2; exit 2 ;; esac
# Destinos extras de saída da borda e do gate na base provisória (backend legado, proxy do KMS): só CIDR IPv4.
for c in $(printf '%s' "$egress_allow" | tr ',' ' '); do
  printf '%s\n' "$c" | grep -Eqx '([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}' || { echo "install: --egress-allow só aceita CIDR IPv4 (a.b.c.d/n): $c" >&2; exit 2; }
  [ "${c#*/}" -ge 8 ] || { echo "install: --egress-allow $c abre a saída para a internet; use o endereço do backend ou do proxy" >&2; exit 2; }
done
# Escolhas de uma rodada anterior (BK-CD80): sem a opção nem a variável agora, rodar o apply de novo mantém o login e a
# identidade do assinante do host.env, em vez de voltar ao padrão (Keycloak sumiria da pilha; um fork passaria a
# conferir as atualizações contra a identidade oficial). Lido sem executar o arquivo; valor fora do esperado é ignorado.
prev_env() { sed -n "s/^$1=//p" "$ROOT/etc/possessio/host.env" 2>/dev/null | tail -1; }
if [ -z "$idp" ]; then
  idp=$(prev_env POSSESSIO_IDP); case "$idp" in none|keycloak) ;; *) idp=none ;; esac
fi
[ -n "$signer_issuer" ] || signer_issuer=$(prev_env POSSESSIO_SIGNER_ISSUER)
[ -n "$signer_identity" ] || signer_identity=$(prev_env POSSESSIO_SIGNER_IDENTITY)
case "$idp" in none|keycloak) ;; *) echo "install: --idp none|keycloak" >&2; exit 2 ;; esac
# Uma linha por chave no host.env: valor com quebra de linha ou outro controle acrescentaria chaves (BK-CD80).
for v in "$signer_issuer" "$signer_identity" "${DOCKER_HOST:-}"; do
  [ "$(printf '%s' "$v" | LC_ALL=C tr -d '[:cntrl:]')" = "$v" ] || { echo "install: assinante ou DOCKER_HOST com caractere de controle" >&2; exit 2; }
done
case "$deceive" in auto|on|off) ;; *) echo "install: --deceive auto|on|off" >&2; exit 2 ;; esac

# Testes sob POSSESSIO_HOST_ROOT sem root não trocam dono (chown exigiria privilégio).
OWN="chown"
[ -n "$ROOT" ] && [ "$(id -u)" != 0 ] && OWN="true"

FIND=$(mktemp "${TMPDIR:-/tmp}/possessio-install.XXXXXX") || exit 1
trap 'rm -f "$FIND" "$FIND.env"' EXIT INT TERM

# ------------------------------------------------------------------ achados

# add <nível ok|warn|block|info> <id> <detalhe>
add() { printf '%s|%s|%s\n' "$1" "$2" "$3" >>"$FIND"; }
any_file() { for f in "$@"; do [ -f "$f" ] && return 0; done; return 1; }
has() { command -v "$1" >/dev/null 2>&1; }
rd() { [ -r "$ROOT$1" ] && head -c 4096 "$ROOT$1" 2>/dev/null; }
# ver_ge A B: A >= B, comparando números separados por ponto (2.20.3 >= 2.20).
ver_ge() {
  awk -v a="$1" -v b="$2" 'BEGIN { n = split(a, x, "."); m = split(b, y, "."); k = n > m ? n : m
    for (i = 1; i <= k; i++) { p = x[i] + 0; q = y[i] + 0; if (p > q) exit 0; if (p < q) exit 1 } exit 0 }'
}
num_version() { printf '%s\n' "$1" | grep -Eo '[0-9]+(\.[0-9]+)+' | head -1; }
os_field() { # os_field CHAVE: valor de /etc/os-release sem aspas, sem executar o arquivo
  sed -n "s/^$1=//p" "$ROOT/etc/os-release" 2>/dev/null | head -1 | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'\$//"
}

# ------------------------------------------------------------------ detecção

ARCH="" OS_ID="" OS_VER="" RUNTIME="" ROOTLESS=0 COMPOSE="" SOCKET="" LSM=none RT_OPTS=""

detect_arch() { # BK-CD10
  if [ "$(uname -s 2>/dev/null)" != Linux ]; then add block os.kernel "$(uname -s 2>/dev/null) não é Linux: a pilha roda num host Linux"; fi
  m=$(uname -m 2>/dev/null)
  case "$m" in
    x86_64|amd64) ARCH=amd64; add ok arch "CPU $m (linux/amd64)" ;;
    aarch64|arm64) ARCH=arm64; add ok arch "CPU $m (linux/arm64)" ;;
    *) add block arch "CPU $m sem imagens da pilha (só amd64 e arm64); para este servidor use os pacotes do possessio-sensor" ;;
  esac
  for f in "$ROOT"/proc/sys/fs/binfmt_misc/qemu-*; do
    [ -f "$f" ] || continue
    if head -1 "$f" 2>/dev/null | grep -q '^enabled'; then
      add warn arch.emulation "emulação $(basename "$f") registrada no binfmt_misc: imagem de outra CPU rodaria sem aviso"
      return
    fi
  done
}

# Sistemas aceitos na máquina da proteção (BK-CD11): só os listados, até o fim do suporte do fornecedor (padrão ou
# LTS público, sem contrato pago). Fora da lista, versão vencida ou CPU sem imagem: recusa, sem opção de forçar.
# id versão fim-do-suporte (datas das páginas de ciclo de vida dos fornecedores, conferidas em 2026-11).
OS_TABLE="ubuntu 22.04 2027-04-30
ubuntu 24.04 2029-04-30
ubuntu 26.04 2031-04-30
debian 12 2028-06-30
debian 13 2030-06-30
rhel 8 2029-05-31
rhel 9 2032-05-31
rhel 10 2035-05-31
rocky 8 2029-05-31
rocky 9 2032-05-31
rocky 10 2035-05-31
almalinux 8 2029-03-01
almalinux 9 2032-05-31
almalinux 10 2035-05-31
ol 8 2029-07-31
ol 9 2032-06-30
ol 10 2035-06-30
centos 9 2027-05-31
centos 10 2030-01-01
amzn 2023 2029-06-30
opensuse-leap 16.0 2027-10-31
sles 15.7 2031-07-31
sles 16.0 2032-11-30"
# Fora da máquina da proteção de propósito: Alpine (sem systemd para a linha de base e sem LSM ligado por padrão;
# o sensor continua instalando nele), Fedora (ciclo curto), versões não LTS do Ubuntu. Homologado em 2026-11-30.
TODAY=${POSSESSIO_TODAY:-$(date -u +%Y-%m-%d)}

detect_os() { # BK-CD11
  if [ ! -r "$ROOT/etc/os-release" ]; then add block os "sem /etc/os-release: não dá para saber se o sistema tem suporte"; return; fi
  OS_ID=$(os_field ID); OS_VER=$(os_field VERSION_ID); pretty=$(os_field PRETTY_NAME)
  major=${OS_VER%%.*}
  accepted=$(printf '%s\n' "$OS_TABLE" | awk -v t="$TODAY" '$3 >= t { printf "%s %s, ", $1, $2 }' | sed 's/, $//')
  # A tabela fixa a versão maior (Enterprise Linux, Debian) ou a versão exata (Ubuntu, Leap, SLES, Alpine).
  minor=$(printf '%s' "$OS_VER" | cut -d. -f1-2)
  row=$(printf '%s\n' "$OS_TABLE" | awk -v id="$OS_ID" -v v="$OS_VER" -v m="$major" -v mm="$minor" '$1 == id && ($2 == v || $2 == m || $2 == mm) { print; exit }')
  # Derivada (Linux Mint, Pop!_OS, EuroLinux e afins): vale a base pelo ID_LIKE e pelo codinome ou versão maior dela.
  base=""
  if [ -z "$row" ]; then
    like=" $(os_field ID_LIKE) "
    case "$like" in
      *" ubuntu "*) case "$(os_field UBUNTU_CODENAME)" in jammy) base="ubuntu 22.04" ;; noble) base="ubuntu 24.04" ;; resolute) base="ubuntu 26.04" ;; esac ;;
      *" debian "*) case "$(os_field VERSION_CODENAME)" in bookworm) base="debian 12" ;; trixie) base="debian 13" ;; esac ;;
      *" rhel "*|*" centos "*) case "$major" in 8|9|10) base="rhel $major" ;; esac ;;
    esac
    [ -n "$base" ] && row=$(printf '%s\n' "$OS_TABLE" | awk -v b="$base" '$1 " " $2 == b { print; exit }')
  fi
  if [ -z "$row" ]; then
    why=""; [ "$OS_ID" = alpine ] && why=" (Alpine: sem systemd para a linha de base e sem LSM ligado por padrão; use-o para o sensor, não para a proteção)"
    add block os "${pretty:-$OS_ID $OS_VER}: sistema ou versão fora da lista de suporte$why. Aceitos hoje: $accepted"
    return
  fi
  eol=${row##* }
  if [ "$(printf '%s\n%s\n' "$TODAY" "$eol" | sort | tail -1)" != "$eol" ]; then
    add block os "${pretty:-$OS_ID $OS_VER}: fora de manutenção pelo fornecedor desde $eol. Aceitos hoje: $accepted"
    return
  fi
  if [ -n "$base" ]; then add warn os "${pretty:-$OS_ID $OS_VER}: derivada de $base, tratada como ela (suportado até $eol); a homologação é feita na base"
  else add ok os "${pretty:-$OS_ID $OS_VER}: suportado até $eol"; fi
  return 0
}

detect_kernel() { # kernel mínimo, seccomp do kernel (BK-CD14), cgroup v2 (BK-CD15)
  kr=$(uname -r 2>/dev/null); kv=$(num_version "$kr")
  if [ -n "$kv" ] && ver_ge "$kv" "$MIN_KERNEL"; then add ok kernel "kernel $kr"; else add block kernel "kernel ${kr:-desconhecido} abaixo de $MIN_KERNEL"; fi
  sc=$(rd /proc/self/status | sed -n 's/^Seccomp:[[:space:]]*//p')
  if [ -n "$sc" ]; then add ok seccomp.kernel "seccomp no kernel"; else add block seccomp.kernel "kernel sem filtros seccomp (Seccomp: ausente em /proc/self/status)"; fi
  if [ -f "$ROOT/sys/fs/cgroup/cgroup.controllers" ]; then add ok cgroup "cgroup v2"
  else add warn cgroup "cgroup v1: limites de memória e pids dependem do runtime"; fi
}

docker_is_podman() { docker --version 2>/dev/null | grep -qi podman; }

detect_runtime() { # BK-CD12
  case "${DOCKER_HOST:-}" in
    ""|unix://*) ;;
    *) add block runtime.socket "DOCKER_HOST=$DOCKER_HOST: só socket unix local (TCP expõe root a quem alcança a porta)"; return ;;
  esac
  dv="" pv=""
  if [ "$want_runtime" != podman ] && has docker && ! docker_is_podman; then
    dv=$(docker version --format '{{.Server.Version}}' 2>/dev/null)
  fi
  if [ "$want_runtime" != docker ] && has podman; then
    pv=$(podman version --format '{{.Server.Version}}' 2>/dev/null)
    [ -n "$pv" ] || pv=$(podman version --format '{{.Client.Version}}' 2>/dev/null)
  fi
  if [ -n "$dv" ]; then
    RUNTIME=docker
    if ver_ge "$(num_version "$dv")" 20.10; then add ok runtime "Docker Engine $dv"
    else add block runtime "Docker Engine $dv abaixo de 20.10; o instalador não troca um Docker existente sozinho: atualize pelo repositório oficial do Docker e rode de novo"; fi
    RT_OPTS=$(docker info --format '{{json .SecurityOptions}}' 2>/dev/null)
    printf '%s' "$RT_OPTS" | grep -q 'name=rootless' && ROOTLESS=1
    SOCKET=${DOCKER_HOST:-}
  elif [ -n "$pv" ]; then
    RUNTIME=podman
    # Só Docker Engine na máquina da proteção (S-0040). O Podman com Compose
    # não aplica os perfis seccomp da borda e recusa o uid do tmpfs do PostgreSQL; volta com unidades Quadlet se um
    # cliente pedir. A detecção abaixo fica para esse dia.
    add block runtime "Podman $pv ainda não é aceito na máquina da proteção (os perfis seccomp da borda não se aplicam pelo Compose): instale o Docker Engine do repositório oficial do Docker"
    [ "$(podman info --format '{{.Host.Security.Rootless}}' 2>/dev/null)" = true ] && ROOTLESS=1
    aa=$(podman info --format '{{.Host.Security.AppArmorEnabled}}' 2>/dev/null)
    se=$(podman info --format '{{.Host.Security.SELinuxEnabled}}' 2>/dev/null)
    sc=$(podman info --format '{{.Host.Security.SECCOMPEnabled}}' 2>/dev/null)
    RT_OPTS="podman"
    [ "$aa" = true ] && RT_OPTS="$RT_OPTS name=apparmor"
    [ "$se" = true ] && RT_OPTS="$RT_OPTS name=selinux"
    [ "$sc" = true ] && RT_OPTS="$RT_OPTS name=seccomp"
    [ "$ROOTLESS" = 1 ] && RT_OPTS="$RT_OPTS name=rootless"
    if [ "$ROOTLESS" = 0 ]; then
      SOCKET=unix:///run/podman/podman.sock
      [ -S "$ROOT/run/podman/podman.sock" ] || add block runtime.socket "Podman sem /run/podman/podman.sock: rode 'systemctl enable --now podman.socket' (o Compose v2 fala com o Podman por ele)"
    fi
  else
    if has docker || has podman; then add block runtime "runtime instalado, mas o serviço não respondeu (daemon parado ou sem permissão)"
    elif sh "$HERE/docker-install.sh" can-install >/dev/null 2>&1; then
      add block runtime "nenhum runtime: rode install.sh prepare (ou o assistente), que instala o Docker Engine do repositório oficial do Docker com a chave conferida"
    else add block runtime "nenhum runtime: instale Docker Engine (>= 20.10) ou Podman (>= 4.4) pelos repositórios oficiais"; fi
    return
  fi
  detect_compose
}

detect_compose() { # BK-CD12: Compose v2 >= 2.20
  cv=""
  if [ "$RUNTIME" = docker ] && cv=$(docker compose version --short 2>/dev/null) && [ -n "$cv" ]; then COMPOSE="docker compose"
  elif has docker-compose && cv=$(docker-compose version --short 2>/dev/null) && [ -n "$cv" ]; then COMPOSE="docker-compose"
  elif [ "$RUNTIME" = podman ] && has docker && cv=$(docker compose version --short 2>/dev/null) && [ -n "$cv" ]; then COMPOSE="docker compose"
  fi
  if [ -z "$COMPOSE" ]; then add block compose "sem Compose v2 (plugin 'docker compose' ou binário 'docker-compose' >= 2.20)"; return; fi
  if ver_ge "$(num_version "$cv")" 2.20; then add ok compose "Compose $cv ($COMPOSE)"
  else add block compose "Compose $cv abaixo de 2.20; o instalador não troca um Docker existente sozinho: atualize docker-compose-plugin pelo repositório oficial do Docker"; fi
}

detect_lsm() { # BK-CD13, BK-CD14 (lado do runtime)
  k_aa=0 k_se=0 se_enf=""
  [ "$(rd /sys/module/apparmor/parameters/enabled | head -c 1)" = Y ] && k_aa=1
  if [ -r "$ROOT/sys/fs/selinux/enforce" ]; then k_se=1; se_enf=$(rd /sys/fs/selinux/enforce | head -c 1); fi
  r_aa=0 r_se=0 r_sc=0
  printf '%s' "$RT_OPTS" | grep -q 'name=apparmor' && r_aa=1
  printf '%s' "$RT_OPTS" | grep -q 'name=selinux' && r_se=1
  printf '%s' "$RT_OPTS" | grep -q 'name=seccomp' && r_sc=1
  if [ -z "$RUNTIME" ]; then add info lsm "LSM decidido depois que houver runtime (kernel: $( [ "$k_aa" = 1 ] && echo AppArmor || { [ "$k_se" = 1 ] && echo SELinux; } || echo nenhum))"; return; fi
  if [ -n "$RUNTIME" ]; then
    if [ "$r_sc" = 1 ]; then add ok seccomp.runtime "$RUNTIME aplica seccomp"; else add block seccomp.runtime "$RUNTIME não relata seccomp"; fi
  fi
  if [ "$r_aa" = 1 ] && [ "$k_aa" = 1 ]; then
    LSM=apparmor
    if [ "$ROOTLESS" = 1 ]; then add block lsm "AppArmor com runtime rootless: os perfis da suíte não são aplicados; use o runtime em modo root"; return; fi
    if has apparmor_parser; then add ok lsm "AppArmor ativo no kernel e no $RUNTIME"; else add block lsm "AppArmor ativo, mas sem apparmor_parser para carregar os perfis (pacote apparmor/apparmor-parser)"; fi
    [ "$aa_mode" = complain ] && add warn lsm.mode "AppArmor em complain por pedido: a borda só registra, não nega"
    return
  fi
  if [ "$r_se" = 1 ] && [ "$k_se" = 1 ] && [ "$se_enf" = 1 ]; then
    LSM=selinux
    add ok lsm "SELinux em enforcing no kernel e no $RUNTIME (container_t com MCS)"
    [ "$ROOTLESS" = 1 ] && add warn lsm.rootless "runtime rootless com SELinux: aceito; confira portas e limites"
    add info lsm.edge "SELinux: a borda fica em container_t + seccomp próprio; a negação de exec dentro do contêiner é só do AppArmor"
    has semanage || add warn lsm.semanage "sem semanage (policycoreutils-python-utils): rótulos por chcon não sobrevivem a um relabel completo"
    return
  fi
  LSM=none why=""
  if [ "$k_se" = 1 ] && [ "$se_enf" != 1 ]; then why="SELinux em permissive (registra, não protege)"
  elif [ "$k_se" = 1 ] && [ "$r_se" = 0 ]; then why="SELinux no kernel, mas o $RUNTIME não o aplica (Docker: \"selinux-enabled\": true no daemon.json)"
  elif [ "$k_aa" = 1 ] && [ "$r_aa" = 0 ]; then why="AppArmor no kernel, mas o $RUNTIME não o aplica"
  else why="nenhum LSM ativo"; fi
  if [ "$accept_no_lsm" = 1 ]; then add warn lsm "$why; aceito por --accept-no-lsm (fica registrado em host.env)"
  else add block lsm "$why; ative AppArmor ou SELinux, ou aceite o risco com --accept-no-lsm"; fi
}

detect_shields() { # BK-CD16: eBPF, Tetragon e Falco relatados; a base protegida é decidida em detect_base
  kv=$(num_version "$(uname -r 2>/dev/null)")
  btf=0; [ -r "$ROOT/sys/kernel/btf/vmlinux" ] && btf=1
  if [ "$btf" = 1 ] && ver_ge "${kv:-0}" 5.4; then add info ebpf "kernel ${kv} com BTF: Tetragon possível"
  else add info ebpf "kernel ${kv:-?} $( [ "$btf" = 1 ] && echo com || echo sem ) BTF: Tetragon pede 5.4+ com BTF"; fi
  TETRAGON=0
  # Só o agente conta como base: o socket dele ou o processo rodando. Um /etc/tetragon vazio (ou de uma instalação
  # desfeita) não contém nada e não passa como base provisória.
  for p in /var/run/tetragon/tetragon.sock /var/run/cilium/tetragon/tetragon.sock; do
    [ -e "$ROOT$p" ] && { TETRAGON=1; add info tetragon "Tetragon presente ($p)"; break; }
  done
  if [ "$TETRAGON" = 0 ] && [ -z "$ROOT" ] && command -v pgrep >/dev/null 2>&1 && pgrep -x tetragon >/dev/null 2>&1; then
    TETRAGON=1; add info tetragon "Tetragon rodando (processo tetragon)"
  fi
  if [ "$TETRAGON" = 0 ] && [ -e "$ROOT/etc/tetragon" ]; then
    add info tetragon "achei /etc/tetragon, mas nenhum agente Tetragon rodando (sem socket nem processo): não conta como base"
  elif [ "$TETRAGON" = 0 ]; then add info tetragon "Tetragon ausente"; fi
  [ -n "$tetragon" ] && [ "$TETRAGON" = 0 ] && add block tetragon.request "--tetragon pedido, mas nenhum agente Tetragon foi encontrado"
  f=""; for p in /etc/falco/falco.yaml /run/falco/falco.sock /var/run/falco; do [ -e "$ROOT$p" ] && { f=$p; break; }; done
  if [ -n "$f" ]; then add info falco "Falco presente ($f)"; else add info falco "Falco ausente (opcional)"; fi
}

# Base protegida (S-0053, BK-PB01..PB08): a máquina da borda e do gate só recebe a pilha sobre uma base que contém o
# pós-exploração (exec e saída de rede do Envoy, do WAF e do gate). Completa = Shirudo íntegro com as upatches da
# suíte carregadas; provisória = Tetragon com as políticas da suíte. Sem nenhuma das duas, bloqueia, sem opção de
# forçar. O legado não entra aqui: o sensor dele continua sem eBPF (S-0026).
SHIRUDO_UPATCHES="possessio-edge-exec possessio-edge-egress"
BASE="" SHIRUDO=0 BASE_MODE=""
detect_base() {
  sh_cmd=${POSSESSIO_SHIRUDO_CMD:-shirudo}
  s=""; for p in /etc/shirudo /var/lib/shirudo /run/shirudo /usr/lib/shirudo /opt/shirudo; do [ -e "$ROOT$p" ] && { s=$p; break; }; done
  if has "$sh_cmd"; then
    # Um diretório não prova nada (ST-623): só vale o veredito de status --check, que sai 1 com a cadeia adulterada.
    if "$sh_cmd" status --check >/dev/null 2>&1; then
      SHIRUDO=1
      missing=""; loaded=$("$sh_cmd" upatch list 2>/dev/null)
      for u in $SHIRUDO_UPATCHES; do printf '%s\n' "$loaded" | grep -q "$u" || missing="$missing $u"; done
      if [ -n "$missing" ]; then
        add block base.shirudo "Shirudo íntegro, mas faltam as upatches da suíte:$missing; assine e carregue as de deploy/hardening/shirudo (BK-PB04)"
      else BASE=shirudo; add ok base "base protegida completa: Shirudo íntegro com as upatches da suíte (BK-PB02)"; fi
    else
      add block base.shirudo "Shirudo instalado, mas status --check não confirma a cadeia (adulterada ou sem init); corrija antes de instalar (BK-PB03)"
    fi
  elif [ -n "$s" ]; then
    add warn base.shirudo "achei $s, mas não o comando shirudo: não conta como base (BK-PB03)"
  fi
  if [ "$SHIRUDO" = 1 ]; then
    [ -n "$tetragon" ] && add block base.exclusive "--tetragon num host com Shirudo: o Shirudo recusa carga BPF não assinada e a contenção vem das upatches (BK-PB05)"
    return
  fi
  if [ "$TETRAGON" = 1 ]; then
    BASE=provisoria BASE_MODE=$tetragon
    [ -z "$BASE_MODE" ] && any_file "$ROOT/etc/tetragon/tetragon.tp.d"/possessio-*-exec-enforce.yaml && BASE_MODE=enforce
    [ -z "$BASE_MODE" ] && BASE_MODE=monitor
    add warn base "base provisória: Tetragon com as políticas da suíte em $BASE_MODE; a base completa é o Shirudo (BK-PB06)"
    return
  fi
  # O que o base-install.sh diz: instalável (o prepare instala o Tetragon) ou cada requisito mínimo não atingido.
  if sh "$HERE/base-install.sh" can-install >/dev/null 2>&1; then
    add block base "sem base protegida: rode install.sh prepare, que instala o Tetragon (base provisória) da release oficial; não há opção para pular (BK-PB01)"
  else
    add block base "sem base protegida, e o Tetragon não pode ser instalado sozinho neste host (requisitos abaixo); não há opção para pular (BK-PB01)"
    sh "$HERE/base-install.sh" check 2>/dev/null | grep -E '^(block|info)\|base\.(requisito|shirudo)\|' >>"$FIND"
  fi
}

# fail2ban obrigatório (S-0052, BK-BAN30..BAN32): instalado, ativo e com a jail do SSH; a jail da borda é do apply.
detect_fail2ban() {
  out=$(sh "$HERE/fail2ban-install.sh" check 2>/dev/null)
  printf '%s\n' "$out" | grep -E '^(ok|warn|block|info)\|fail2ban' >>"$FIND" || add block fail2ban "fail2ban-install.sh check não respondeu"
}

# Saídas de rede (BK-CD70): cada destino da instalação e do start responde por HTTPS. Qualquer resposta HTTP conta
# (404 também); só falha de DNS, conexão ou TLS bloqueia. POSSESSIO_NETWORK_CHECK=no pula (espelho próprio).
NET_HOSTS="github.com|cosign, Tetragon e releases do Possessio
release-assets.githubusercontent.com|downloads das releases do GitHub
ghcr.io|imagens do Possessio
pkg-containers.githubusercontent.com|camadas das imagens do Possessio
cgr.dev|imagens do Redis e do PostgreSQL
registry-1.docker.io|imagem do Envoy
tuf-repo-cdn.sigstore.dev|raiz de confiança do Sigstore (verificação das assinaturas)
rekor.sigstore.dev|registro de transparência do Sigstore"
NET_DOC=https://github.com/possessiosec/possessio/blob/main/docs/network-egress.md
reach() { # reach <host>: 0 = respondeu por HTTPS (qualquer código)
  if has curl; then curl -sS -o /dev/null --proto =https --connect-timeout 5 --max-time 10 "https://$1/" >/dev/null 2>&1
  else wget -q --spider --timeout=10 --tries=1 "https://$1/" >/dev/null 2>&1; r=$?; [ "$r" = 0 ] || [ "$r" = 8 ]; fi
}
detect_network() {
  if [ -n "$ROOT" ] || [ "${POSSESSIO_NETWORK_CHECK:-yes}" = no ]; then add info network "saídas de rede não conferidas"; return; fi
  if ! has curl && ! has wget; then add warn network "sem curl nem wget: saídas de rede não conferidas"; return; fi
  hosts=$NET_HOSTS
  [ "$RUNTIME" = docker ] || hosts="$hosts
download.docker.com|repositório oficial do Docker (o prepare instala o Docker Engine)"
  [ "$idp" = keycloak ] && hosts="$hosts
quay.io|imagem do Keycloak"
  dead=0
  while IFS='|' read -r h why; do
    [ -n "$h" ] || continue
    reach "$h" || { dead=1; add block network.egress "sem saída HTTPS (porta 443) para $h: $why; libere no firewall (lista completa: $NET_DOC)"; }
  done <<EOF
$hosts
EOF
  [ "$dead" = 1 ] || add ok network "saídas HTTPS para os destinos da instalação, das imagens e do Sigstore"
}

detect_tools() { # BK-CD17, BK-CD18
  if has cosign; then
    cvv=$(cosign version 2>/dev/null | sed -n 's/^GitVersion:[[:space:]]*//p' | head -1)
    if [ "$cvv" = "$COSIGN_VERSION" ]; then add ok cosign "cosign $cvv"
    else add warn cosign "cosign ${cvv:-?} diferente do fixado $COSIGN_VERSION (start.sh recusa versão diferente)"; fi
  elif [ "$install_cosign" = 1 ]; then add ok cosign "cosign ausente; será instalado ($COSIGN_VERSION) pelo apply"
  else add block cosign "sem cosign: o start verifica cada imagem antes de subir; use --install-cosign"; fi
  if has timedatectl; then
    case "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" in
      yes) add ok clock "relógio sincronizado" ;;
      no) add warn clock "relógio não sincronizado: certificados e assinaturas keyless dependem dele" ;;
      *) add info clock "sincronização do relógio desconhecida" ;;
    esac
  else add info clock "sem timedatectl: confira a sincronização do relógio (chrony/ntp)"; fi
  detect_ports
}

# Portas da pilha (BK-CD71): 8443 (borda) e 9443 (sensores). Com a pilha do Possessio rodando, são dela; senão, outro
# programa escutando nelas faria o start falhar no meio: bloqueia e diz qual.
detect_ports() {
  has ss || { add info port "sem ss: portas 8443 e 9443 não conferidas"; return; }
  if has systemctl && systemctl is-active --quiet possessio-stack 2>/dev/null; then add ok port "portas 8443 e 9443 com a pilha do Possessio"; return; fi
  busy=0
  for p in 8443 9443; do
    l=$(ss -Hltnp 2>/dev/null | awk -v p="$p" '$4 ~ ("[:.]" p "$") { print; exit }')
    [ -n "$l" ] || continue
    who=$(printf '%s' "$l" | sed -n 's/.*users:(("\([^"]*\)".*/\1/p')
    # O assistente sobe a pilha com o start.sh: a porta é do dockerd (ou docker-proxy) e publicada por um contêiner
    # da pilha, com ou sem o serviço possessio-stack ativo. Só isso conta como "da pilha"; outro contêiner bloqueia.
    case "$who" in dockerd|docker-proxy)
      if [ -n "$(docker ps -q --filter label=possessio.component --filter publish="$p" 2>/dev/null)" ]; then
        add ok port "porta $p com a pilha do Possessio"; continue
      fi ;;
    esac
    busy=1
    add block port "porta $p já em uso${who:+ por $who}: a pilha precisa dela livre (8443 borda, 9443 sensores); pare ou mova esse programa e rode de novo"
  done
  [ "$busy" = 1 ] || add ok port "portas 8443 e 9443 livres"
}

# BK-OP01, BK-OP02 (S-0047): CPU, memória e disco para a pilha, as cotas de dados e um canário completo ao lado da
# versão em execução até a migração acabar. As contas são as de go/ops/capacity (mesmo capacity.conf, mesmos
# limites do compose, mesmas mensagens); faltando qualquer um, recusa e diz exatamente quanto falta.
detect_capacity() {
  conf="$HARD/capacity.conf" c="$HARD/compose/compose.production.yaml"
  kc=""; [ "$idp" = keycloak ] && kc="$HARD/compose/compose.keycloak.yaml"
  [ -f "$conf" ] && [ -f "$c" ] || { add block capacity "falta capacity.conf ou o compose no pacote"; return; }
  mem=$(rd /proc/meminfo | awk '/^MemTotal:/ { print $2 }')
  cpus=$(rd /proc/cpuinfo | grep -c '^processor' 2>/dev/null)
  if [ "${cpus:-0}" = 0 ] && [ -z "$ROOT" ] && has getconf; then cpus=$(getconf _NPROCESSORS_ONLN 2>/dev/null); fi
  data=${POSSESSIO_DATA_DIR:-/var/lib/possessio} d="$ROOT$data"
  while [ ! -d "$d" ] && [ "$d" != / ] && [ -n "$d" ]; do d=$(dirname "$d"); done
  free=""; has df && free=$(df -Pk "$d" 2>/dev/null | awk 'NR == 2 { print $4 }')
  on=" "; [ "${POSSESSIO_EGRESS:-$(prev_env POSSESSIO_EGRESS)}" = on ] && on=" POSSESSIO_EGRESS "
  out=$(awk -v on="$on" -v mem="${mem:-}" -v cpus="${cpus:-0}" -v free="${free:-}" -v want="$deceive" '
    function ceil(x) { return (x == int(x)) ? x : int(x) + 1 }
    function human(k,   g, s) { # KiB -> texto, arredondado para cima (igual a capacity.Human)
      if (k < 1048576) return ceil(k / 1024) " MiB"
      g = ceil(k / 1048576 * 100) / 100; s = sprintf("%.2f", g); sub(/0+$/, "", s); sub(/\.$/, "", s); sub(/\./, ",", s)
      return s " GiB" }
    FILENAME == ARGV[1] {
      if ($0 ~ /^[ \t]*(#|$)/) next
      split($0, kv, "="); k = kv[1]; v = substr($0, length(k) + 2); conf[k] = v
      if (k ~ /^quota_/) qn[substr(k, 7)] = v * 1024
      if (k == "shared_services") { n = split(v, sv, " "); for (i = 1; i <= n; i++) shared[sv[i]] = 1 }
      next }
    /^services:/ { ins = 1; next }
    /^[^ #]/ { ins = 0; next }
    ins && /^  [a-z0-9][a-z0-9-]*:[ \t]*$/ { svc = $1; sub(/:$/, "", svc); next }
    # opcional, zero réplicas por padrão (NOME_REPLICAS:-0): só entra na conta com NOME=on (BK-CD85)
    ins && match($0, /replicas: "[$][{][A-Z_]+_REPLICAS:-0[}]"/) {
      k = substr($0, RSTART + 13, RLENGTH - 13); sub(/_REPLICAS.*/, "", k)
      if (index(on, " " k " ") == 0) { svc = ""; next } }
    ins && /limits:/ && svc != "" {
      m = $0; sub(/.*memory:[ \t]*/, "", m); u = m; sub(/[^0-9].*/, "", m); sub(/^[0-9]+/, "", u); u = substr(u, 1, 1)
      kib = m * (u == "G" ? 1048576 : (u == "M" ? 1024 : 1)); blue += kib; if (!(svc in shared)) green += kib; svc = "" }
    END {
      n = split(conf["deceive_quotas"], dq, " "); for (i = 1; i <= n; i++) isdq[dq[i]] = 1
      for (q in qn) { if (q in isdq) dquotas += qn[q]; else quotas += qn[q] }
      reserve = conf["host_mem_reserve_mib"] * 1024
      needm = blue + green + reserve
      needc = conf["cpu_min_cores"] + conf["cpu_canary_extra_cores"]
      images = conf["images_mib"] * 1024 * conf["images_versions"]
      dres = conf["disk_reserve_mib"] * 1024
      needd = images + quotas + dres
      printf "need|%d|%d|%d\n", needc, needm, needd
      if (cpus + 0 == 0) print "warn|capacity.cpu|número de núcleos desconhecido: precisa " needc
      else if (cpus < needc) printf "block|capacity.cpu|faltam %d núcleo(s) de CPU: tem %d, precisa %d (mínimo da pilha %d + a mais durante o canário %d)\n", needc - cpus, cpus, needc, conf["cpu_min_cores"], conf["cpu_canary_extra_cores"]
      else printf "ok|capacity.cpu|%d núcleos (precisa %d)\n", cpus, needc
      if (mem == "") print "warn|capacity.memory|memória desconhecida: precisa " human(needm)
      else if (mem < needm) print "block|capacity.memory|faltam " human(needm - mem) " de memória: tem " human(mem) ", precisa " human(needm) " (limites da versão em execução " human(blue) " + limites do canário (sem o estado compartilhado) " human(green) " + reserva do sistema " human(reserve) ")"
      else print "ok|capacity.memory|" human(mem) " de memória (precisa " human(needm) " com o canário)"
      if (free == "") print "warn|capacity.disk|espaço livre desconhecido: precisa " human(needd)
      else if (free < needd) print "block|capacity.disk|faltam " human(needd - free) " de disco livre: tem " human(free) ", precisa " human(needd) " (imagens (" conf["images_versions"] " versões) " human(images) " + cotas de dados " human(quotas) " + reserva final " human(dres) ")"
      else print "ok|capacity.disk|" human(free) " livres (precisa " human(needd) ")"
      # BK-OP06..OP08: engano ativo por cima da pilha (memória em dobro por causa do canário, núcleos, cotas dele).
      basebad = (cpus + 0 > 0 && cpus < needc) || (mem != "" && mem < needm) || (free != "" && free < needd)
      if (want == "off") { print "info|capacity.deceive|engano ativo desligado por --deceive off"; print "dec|off"; exit }
      if (basebad) { print "dec|off"; exit }
      xm = conf["deceive_mem_mib"] * 1024 * 2; xc = conf["deceive_cpu_cores"] + 0; xd = dquotas
      lvl = (want == "on") ? "block" : "warn"; short = 0
      if (cpus + 0 > 0 && cpus < needc + xc) { short = 1
        printf "%s|capacity.deceive|faltam %d núcleo(s) de CPU para o engano ativo: tem %d, precisa %d (pilha %d + engano %d)\n", lvl, needc + xc - cpus, cpus, needc + xc, needc, xc }
      if (mem != "" && mem < needm + xm) { short = 1
        print lvl "|capacity.deceive|faltam " human(needm + xm - mem) " de memória para o engano ativo: tem " human(mem) ", precisa " human(needm + xm) " (pilha " human(needm) " + engano " human(xm) ")" }
      if (free != "" && free < needd + xd) { short = 1
        print lvl "|capacity.deceive|faltam " human(needd + xd - free) " de disco livre para o engano ativo: tem " human(free) ", precisa " human(needd + xd) " (pilha " human(needd) " + engano " human(xd) ")" }
      if (short) { if (want != "on") print "warn|capacity.deceive|engano ativo desligado: a pilha instala sem ele (o serviço possessio-deceive ainda não vem nesta versão)"; print "dec|off" }
      else { print "ok|capacity.deceive|engano ativo: há folga e a decisão fica ligada no host.env; o serviço possessio-deceive ainda não vem nesta versão, então nada roda agora (com ele: " (needc + xc) " núcleos, " human(needm + xm) " de memória, " human(needd + xd) " de disco)"; print "dec|on" }
    }' "$conf" "$c" ${kc:+"$kc"})
  printf '%s\n' "$out" | while IFS='|' read -r lvl id det; do
    case "$lvl" in need|dec) ;; *) add "$lvl" "$id" "$det" ;; esac
  done
  DECEIVE=$(printf '%s\n' "$out" | sed -n 's/^dec|//p' | tail -1)
  [ "$DECEIVE" = on ] || DECEIVE=off
  # Imagem de nuvem com a raiz menor que o disco (Oracle 9 na Magalu: 36 de 100 GiB): diz onde está o espaço.
  if printf '%s\n' "$out" | grep -q '^block|capacity.disk|' && has lsblk; then
    lsblk -b -n -r -o NAME,SIZE,TYPE,PKNAME 2>/dev/null | awk '
      function gib(b,   g, s) { g = int(b / 1073741824 * 100 + 0.999999) / 100; s = sprintf("%.2f", g); sub(/0+$/, "", s); sub(/\.$/, "", s); sub(/\./, ",", s); return s }
      $3 == "disk" { size[$1] = $2; order[++n] = $1 }
      $3 == "part" && $4 != "" { used[$4] += $2; parts[$4]++ }
      END { for (i = 1; i <= n; i++) { d = order[i]; left = size[d] - used[d]
        if (parts[d] > 0 && left >= 1073741824) print d "|" gib(left) } }' | while IFS='|' read -r dk gb; do
      add info capacity.disk "o disco $dk tem $gb GiB fora das partições: estenda a raiz para usá-los (growpart /dev/$dk <partição>; com LVM, pvresize e lvextend -r -l +100%FREE; sem LVM, xfs_growfs / ou resize2fs) e rode de novo"
    done
  fi
}

detect_bundle() { # o que o perfil precisa e vem do operador ou do Vault Agent (BK-CD26)
  c="$HARD/compose/compose.production.yaml"
  kc=""; [ "$idp" = keycloak ] && kc="$HARD/compose/compose.keycloak.yaml"
  for f in "$c" ${kc:+"$kc"} "$HARD/compose/start.sh" "$HERE/telemetry-setup.sh" "$HERE/service-setup.sh" "$HERE/csp.sh" "$HERE/guard.sh" "$HERE/egress.sh" "$HERE/tetragon-log.sh" "$HERE/certs.sh" "$HERE/units.sh" "$HARD/verify.sh" "$HARD/trust-policy.txt" "$HARD/seccomp/envoy.json" \
           "$HARD/seccomp/possessio-waf.json" "$HARD/seccomp/possessio-relay.json" "$HARD/apparmor/possessio-default" \
           "$HARD/apparmor/possessio-envoy" "$HARD/apparmor/possessio-waf" "$HARD/apparmor/possessio-relay" \
           "$BUNDLE/tools/ci/versions.env"; do
    [ -f "$f" ] || add block bundle "falta ${f#"$BUNDLE"/} no pacote"
  done
  if [ -n "$trust_policy" ] && [ ! -f "$trust_policy" ]; then add block trust "política $trust_policy não encontrada"; fi
  if [ -z "$signer_issuer" ] || [ -z "$signer_identity" ]; then add warn signer "sem --signer-issuer/--signer-identity: o start.sh vai pedir POSSESSIO_SIGNER_ISSUER e POSSESSIO_SIGNER_IDENTITY"; fi
  if [ -f "$BUNDLE/release.env" ]; then add ok release "release.env presente"
  else add warn release "sem release.env: defina POSSESSIO_GATE_IMAGE e POSSESSIO_WAF_IMAGE por digest${kc:+ (e POSSESSIO_KEYCLOAK_IMAGE)}"; fi
  [ -f "$c" ] || return 0
  sdir=${POSSESSIO_SECRETS_DIR:-/run/possessio-secrets}
  miss=$(sed -n 's/.*{ file: "\${POSSESSIO_SECRETS_DIR:-[^}]*}\/\([^"]*\)".*/\1/p' "$c" ${kc:+"$kc"} | while read -r s; do
    [ -f "$ROOT$sdir/$s" ] || printf '%s ' "$s"; done)
  if [ -n "$miss" ]; then add warn secrets "segredos ainda não escritos em $sdir (Vault Agent): $miss"; else add ok secrets "segredos presentes"; fi
  cdir=${POSSESSIO_CONFIG_DIR:-/etc/possessio}
  for f in possessio-gate.json possessio-waf.json; do [ -f "$ROOT$cdir/$f" ] || add warn config "falta $cdir/$f (configuração do operador)"; done
  pdir=${POSSESSIO_PKI_DIR:-/etc/possessio/pki}
  zs="envoy waf gate redis postgres"; [ "$idp" = keycloak ] && zs="$zs keycloak"
  for z in $zs; do
    [ -f "$ROOT$pdir/$z/ca.crt" ] || { add warn pki "certificados internos ausentes em $pdir/<componente> (SPIRE ou mtls/lab-ca.sh)"; break; }
  done
  # Validade da CA (aviso com 90 dias) e dos certificados internos (BK-CR04).
  [ -s "$ROOT$cdir/ca/ca.crt" ] || return 0
  # pasta não declarada aqui: o certs.sh lê a do host.env
  if msg=$(POSSESSIO_CONFIG_DIR="$ROOT$cdir" POSSESSIO_PKI_DIR="$ROOT$pdir" \
    POSSESSIO_SECRETS_DIR="${POSSESSIO_SECRETS_DIR:+$ROOT$POSSESSIO_SECRETS_DIR}" sh "$HERE/certs.sh" check 2>&1); then add ok certs "$msg"
  else add warn certs "$(printf '%s' "$msg" | tr '\n|' '; ')"; fi
}

detect_host_baseline() { # BK-CD40: atualizações, reinício e linha de base vêm do host-prepare.sh status
  if [ "${POSSESSIO_SKIP_HOST_PREPARE:-}" = 1 ]; then add warn host "preparo do SO não conferido (POSSESSIO_SKIP_HOST_PREPARE=1, só testes)"; return; fi
  "$HERE/host-prepare.sh" status >>"$FIND" 2>/dev/null || add block host "host-prepare.sh status falhou"
}

run_checks() {
  detect_host_baseline; detect_arch; detect_os; detect_kernel; detect_runtime; detect_lsm; detect_shields; detect_base; detect_fail2ban; detect_tools; detect_capacity; detect_network; detect_bundle
}

report() {
  if [ "$json" = 1 ]; then
    awk -F'|' 'function esc(s) { gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); gsub(/\t/, " ", s); return s }
      BEGIN { printf "{\"findings\":[" }
      { printf "%s{\"level\":\"%s\",\"id\":\"%s\",\"detail\":\"%s\"}", (NR > 1 ? "," : ""), esc($1), esc($2), esc(substr($0, length($1) + length($2) + 3)) }
      END { printf "]" }' "$FIND"
    printf ',"arch":"%s","lsm":"%s","runtime":"%s","compose":"%s","deceive":"%s","blocking":%s}\n' "$ARCH" "$LSM" "$RUNTIME" "$COMPOSE" "$DECEIVE" "$(blocking && echo true || echo false)"
  else
    awk -F'|' '{ l = $1; t = (l == "ok" ? "ok   " : l == "warn" ? "aviso" : l == "block" ? "BLOQ " : "info ")
      printf "  [%s] %-18s %s\n", t, $2, substr($0, length($1) + length($2) + 3) }' "$FIND"
    if blocking; then
      # Resumo no fim (BK-CD72): por que não instalou e cada requisito mínimo não atingido, um por linha.
      echo "requisitos mínimos não atingidos:"
      awk -F'|' '$1 == "block" { printf "  - %s\n", substr($0, length($1) + length($2) + 3) }' "$FIND"
      echo "resultado: há bloqueios; o host ainda não pode rodar a pilha (o que o install.sh prepare consegue instalar sozinho, ele instala; o resto está na lista)"
    else echo "resultado: host pronto (lsm=$LSM, runtime=$RUNTIME, cpu=$ARCH)"; fi
  fi
}
blocking() { grep -q '^block|' "$FIND"; }

# ------------------------------------------------------------------ apply

act() { # act <descrição> <comando...>: executa (ou só mostra em --dry-run); falha conta como erro
  _desc=$1; shift
  if [ "$dry" = 1 ]; then printf '  + %s\n' "$_desc"; return 0; fi
  printf '  - %s\n' "$_desc"
  "$@" || { echo "install: falhou: $_desc" >&2; FAILED=1; return 1; }
}
FAILED=0

mkd() { # mkd <modo> <dono:grupo> <dir>
  act "diretório $3 ($1, $2)" sh -c 'mkdir -p "$1" && chmod "$2" "$1" && "$4" "$3" "$1"' _ "$ROOT$3" "$1" "$2" "$OWN"
}

put() { # put <modo> <origem> <destino>
  act "arquivo $3 ($1)" sh -c 'mkdir -p "$(dirname "$2")" && cp "$1" "$2.tmp" && chmod "$3" "$2.tmp" && "$4" 0:0 "$2.tmp" && mv -f "$2.tmp" "$2"' _ "$2" "$ROOT$3" "$1" "$OWN"
}

write() { # write <modo> <destino> (conteúdo na entrada padrão)
  t=$(mktemp "${TMPDIR:-/tmp}/possessio-w.XXXXXX") || return 1
  cat >"$t"
  put "$1" "$t" "$2"
  rm -f "$t"
}

apply_dirs() { # BK-CD21, BK-CD26
  mkd 0755 0:0 /etc/possessio
  mkd 0755 0:0 /etc/possessio/seccomp
  mkd 0755 0:0 /etc/possessio/pki
  zs="envoy waf gate redis collector console"; [ "$idp" = keycloak ] && zs="$zs keycloak"
  for z in $zs; do mkd 0750 0:65532 "/etc/possessio/pki/$z"; done
  mkd 0750 0:70 /etc/possessio/pki/postgres
  mkd 0755 0:0 /srv/possessio
  mkd 0700 70:70 /srv/possessio/postgres
  # Coletor e console (65532): o JSONL do coletor (0600) só é lido pela console com o mesmo usuário.
  for d in collector console fence-commands gate-log waf-log advisor telemetry; do mkd 0700 65532:65532 "/srv/possessio/$d"; done
  # Log do WAF para a console (-waf-log, BK-CO22): o WAF grava só na saída padrão (journal, etiqueta possessio-waf) e a
  # unidade possessio-waf-log (root) acrescenta aqui; a console (65532) lê só leitura. Giro diário, 14 dias.
  act "arquivo /srv/possessio/waf-log/waf.log (0600, escrito pela unidade possessio-waf-log)" sh -c 'touch "$1" && chmod 0600 "$1" && "$2" 65532:65532 "$1"' _ "$ROOT/srv/possessio/waf-log/waf.log" "$OWN"
  printf '%s\n' '# possessio: log do WAF lido pela console' '/srv/possessio/waf-log/waf.log {' \
    '  daily' '  rotate 14' '  compress' '  delaycompress' '  missingok' '  notifempty' '  copytruncate' '  su 65532 65532' '}' \
    | write 0644 /etc/logrotate.d/possessio-waf
  # Pacote de suporte (S-0068): support-spool.sh (root) copia a saída dos contêineres; a console (65532) só lê.
  mkd 0750 0:65532 /srv/possessio/support-spool
  # Backup da configuração (S-0072): backup.sh (root) grava as cópias cifradas; a console (65532) só lista e envia.
  mkd 0750 0:65532 /srv/possessio/backup
  # Camada de runtime do L7 (BK-L7-22): dono o escritor (gate, 65532), grupo possessio-l7 (1729) que o Envoy recebe
  # por group_add, 2750 com setgid para cada versão herdar o grupo (pastas 0750, arquivos 0640 pelo escritor).
  mkd 2750 65532:1729 /srv/possessio/envoy-runtime
  # Recusas da borda (S-0052, BK-BAN12): saída padrão do Envoy, no journal com a etiqueta possessio-edge (o fail2ban
  # lê de lá). Instalação de antes tinha um arquivo de recusas com giro: o giro sai; o arquivo fica para consulta.
  if [ -f "$ROOT/etc/logrotate.d/possessio-edge" ]; then act "remove o giro do arquivo antigo de recusas" rm -f "$ROOT/etc/logrotate.d/possessio-edge"; fi
  # ban.env (S-0052) existe desde a instalação para a console montar o arquivo (sem ele o Docker criaria um diretório).
  [ -f "$ROOT/etc/possessio/ban.env" ] || printf '%s\n' '# Possessio: bloqueio de atacantes ainda não aplicado. Prepare na console e aplique com deploy/container/ban.sh apply.' \
    | write 0644 /etc/possessio/ban.env
  # Lista do fornecedor na frente (provider.sh): a pasta existe desde a instalação para a console montar só leitura.
  mkd 0755 0:0 /etc/possessio/providers
  # Contratos por aplicação (BK-G94): gate e console montam só leitura; quem grava é o guard.sh (root).
  mkd 0755 0:0 /etc/possessio/guard
  # Chaves públicas da raiz do pacote do plano de controle (BK-CO39): a pasta existe vazia para a console montar só
  # leitura; quem liga o sync grava trust.json com possessio-gate sync-trust. Vazia, a console diz "não verificado".
  mkd 0755 0:0 /etc/possessio/sync-trust
  # Conselheira de IA (S-0067, opcional e desligada): a pasta existe para a console montar só leitura; a chave da API
  # vai para /etc/possessio/secrets pelo advisor.sh key, nunca para cá.
  mkd 0755 0:0 /etc/possessio/advisor
  [ -f "$ROOT/etc/possessio/sensor-keys.json" ] || printf '{}\n' | write 0644 /etc/possessio/sensor-keys.json
  mkd 0755 0:0 /opt/possessio
  mkd 0700 0:0 /run/possessio-secrets
  printf '%s\n' '# possessio (S-0040): segredos de vida curta escritos pelo Vault Agent' 'd /run/possessio-secrets 0700 root root -' \
    | write 0644 /etc/tmpfiles.d/possessio.conf
}

apply_seccomp() { # BK-CD24
  for p in envoy.json possessio-waf.json possessio-relay.json; do put 0644 "$HARD/seccomp/$p" "/etc/possessio/seccomp/$p"; done
}

apply_apparmor() { # BK-CD22
  for p in possessio-default possessio-envoy possessio-waf possessio-relay; do
    put 0644 "$HARD/apparmor/$p" "/etc/apparmor.d/$p"
    if [ "$aa_mode" = complain ]; then act "carrega $p em complain" apparmor_parser -r -W -C "$ROOT/etc/apparmor.d/$p"
    else act "carrega $p em enforce" apparmor_parser -r -W "$ROOT/etc/apparmor.d/$p"; fi
  done
  [ "$dry" = 1 ] && return 0
  for p in possessio-default possessio-envoy possessio-waf possessio-relay; do
    grep -q "^$p ($aa_mode)" "$ROOT/sys/kernel/security/apparmor/profiles" 2>/dev/null \
      || { echo "install: perfil $p não aparece em $aa_mode no kernel" >&2; FAILED=1; }
  done
}

apply_selinux() { # BK-CD23
  for d in /etc/possessio /srv/possessio /opt/possessio /run/possessio-secrets; do
    if has semanage; then
      # /run é equivalente a /var/run na política: a regra persistente vai pelo caminho de /var/run (achado no Rocky 9).
      fc=$d; case "$d" in /run/*) fc="/var$d" ;; esac
      act "contexto container_file_t para $d" sh -c 'semanage fcontext -a -t container_file_t "$1(/.*)?" 2>/dev/null || semanage fcontext -m -t container_file_t "$1(/.*)?"' _ "$fc"
      act "restorecon $d" restorecon -R "$ROOT$d"
    else
      act "chcon container_file_t em $d (sem semanage: não persiste num relabel)" chcon -R -t container_file_t "$ROOT$d"
    fi
  done
}

apply_bundle() { # cópia do pacote em /opt/possessio/<versão> e o link current
  ver=$(sed -n 's/^POSSESSIO_VERSION=//p' "$BUNDLE/release.env" 2>/dev/null | head -1)
  ver=${ver:-dev}
  case "$ver" in *[!A-Za-z0-9._-]*) echo "install: POSSESSIO_VERSION inválida em release.env" >&2; FAILED=1; return ;; esac
  dst="/opt/possessio/$ver"
  if [ "$(cd "$BUNDLE" && pwd -P)" != "$(cd "$ROOT$dst" 2>/dev/null && pwd -P)" ]; then
    act "copia o pacote para $dst" sh -c 'rm -rf "$2.tmp" && mkdir -p "$2.tmp" && cd "$1" && for p in deploy/hardening deploy/container deploy/sql tools/ci/versions.env release.env bin remote-support; do [ -e "$p" ] && mkdir -p "$2.tmp/$(dirname "$p")" && cp -R "$p" "$2.tmp/$p"; done; "$3" -R 0:0 "$2.tmp" && chmod -R go-w "$2.tmp" && rm -rf "$2" && mv "$2.tmp" "$2"' _ "$BUNDLE" "$ROOT$dst" "$OWN"
  fi
  # Digest do pacote conferido pelo comando de entrada (bootstrap.sh): a guarda e o executor das trocas (update.sh)
  # só voltam para uma versão guardada com o digest que a assinatura cobriu.
  if printf '%s\n' "${POSSESSIO_RELEASE_DIGEST:-}" | grep -Eqx 'sha256:[0-9a-f]{64}'; then
    act "digest conferido de $ver" sh -c 'printf "%s\n" "$1" >"$2/.release-digest"' _ "$POSSESSIO_RELEASE_DIGEST" "$ROOT$dst"
  fi
  act "link /opt/possessio/current -> $ver" ln -sfn "$ver" "$ROOT/opt/possessio/current"
}

apply_host_env() { # BK-CD25
  case "$LSM" in
    apparmor) d=apparmor=possessio-default e=apparmor=possessio-envoy w=apparmor=possessio-waf r=apparmor=possessio-relay ;;
    selinux) d=label=type:container_t e=label=type:container_t w=label=type:container_t r=label=type:container_t ;;
    *) d=no-new-privileges:true e=no-new-privileges:true w=no-new-privileges:true r=no-new-privileges:true ;;
  esac
  {
    echo "# Gerado por deploy/container/install.sh (S-0040). Sem segredos. Chaves de outros e linhas à mão ficam (BK-CD80)."
    echo "POSSESSIO_HOST_ENV_VERSION=1"
    echo "POSSESSIO_ARCH=$ARCH"
    echo "POSSESSIO_RUNTIME=$RUNTIME"
    echo "POSSESSIO_COMPOSE=$COMPOSE"
    [ -n "$SOCKET" ] && echo "DOCKER_HOST=$SOCKET"
    echo "POSSESSIO_LSM=$LSM"
    [ "$LSM" = apparmor ] && echo "POSSESSIO_APPARMOR_MODE=$aa_mode"
    echo "POSSESSIO_SECOPT_DEFAULT=$d"
    echo "POSSESSIO_SECOPT_ENVOY=$e"
    echo "POSSESSIO_SECOPT_WAF=$w"
    echo "POSSESSIO_SECOPT_RELAY=$r"
    echo "POSSESSIO_SECCOMP_DIR=/etc/possessio/seccomp"
    # O aceite guarda a data da primeira vez: rodar de novo não a troca.
    [ "$LSM" = none ] && echo "POSSESSIO_ACCEPT_NO_LSM=$(prev_env POSSESSIO_ACCEPT_NO_LSM | grep -Ex '[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z' || date -u +%Y-%m-%dT%H:%M:%SZ)"
    [ -n "$tetragon" ] && echo "POSSESSIO_TETRAGON=$tetragon"
    echo "POSSESSIO_BASE=$BASE"
    [ "$BASE" = provisoria ] && echo "POSSESSIO_BASE_MODE=$BASE_MODE"
    echo "POSSESSIO_IDP=$idp"
    echo "POSSESSIO_DECEIVE=$DECEIVE"
    [ -n "$signer_issuer" ] && echo "POSSESSIO_SIGNER_ISSUER=$signer_issuer"
    [ -n "$signer_identity" ] && echo "POSSESSIO_SIGNER_IDENTITY=$signer_identity"
    [ -n "$trust_policy" ] && echo "POSSESSIO_TRUST_POLICY=/etc/possessio/trust-policy.txt"
  } >"$FIND.env"
  # O que o assistente, a console e o operador puseram fica (BK-CD80): pasta dos segredos e da PKI, borda gerada, Vault,
  # serviço desligado, DOCKER_HOST, comentários, na ordem em que estavam. Uma chave escrita acima nesta rodada não volta
  # do arquivo antigo; as que dependem do que esta rodada detectou (LSM, base, Tetragon, engano) também não, mesmo
  # quando ela não as escreve. Linha que não é comentário nem CHAVE=valor sai.
  {
    cat "$FIND.env"
    sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' "$FIND.env" | awk -v f="$ROOT/etc/possessio/host.env" '
      { mine[$0] = 1 }
      END {
        while ((getline l < f) > 0) {
          if (l ~ /^# Gerado por deploy\/container\/install\.sh /) continue
          if (l ~ /^#/) { print l; continue }
          if (l !~ /^[A-Za-z_][A-Za-z0-9_]*=/) continue
          k = substr(l, 1, index(l, "=") - 1)
          if (k in mine) continue
          if (k ~ /^POSSESSIO_(HOST_ENV_VERSION|ARCH|RUNTIME|COMPOSE|LSM|APPARMOR_MODE|SECOPT_[A-Z]+|SECCOMP_DIR|ACCEPT_NO_LSM|TETRAGON|BASE|BASE_MODE|IDP|DECEIVE)$/) continue
          print l
        }
      }'
  } | write 0644 /etc/possessio/host.env
  rm -f "$FIND.env"
}

apply_cosign() { # BK-CD17
  [ "$install_cosign" = 1 ] || return 0
  if has cosign && [ "$(cosign version 2>/dev/null | sed -n 's/^GitVersion:[[:space:]]*//p' | head -1)" = "$COSIGN_VERSION" ]; then return 0; fi
  case "$ARCH" in amd64) sum=$COSIGN_SHA256_AMD64 ;; arm64) sum=$COSIGN_SHA256_ARM64 ;; *) return 0 ;; esac
  url="https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign-linux-$ARCH"
  act "baixa cosign $COSIGN_VERSION ($ARCH) e confere o SHA-256 fixado" sh -c '
    t=$(mktemp) || exit 1
    if command -v curl >/dev/null 2>&1; then curl -fsSL --proto =https -o "$t" "$1"; else wget -q --https-only -O "$t" "$1"; fi || { rm -f "$t"; exit 1; }
    got=$(sha256sum "$t" | cut -d" " -f1)
    [ "$got" = "$2" ] || { echo "install: SHA-256 do cosign não confere ($got)" >&2; rm -f "$t"; exit 1; }
    install -m 0755 -o 0 -g 0 "$t" "$3/usr/local/bin/cosign"; s=$?; rm -f "$t"; exit $s' _ "$url" "$sum" "$ROOT"
}

apply_tetragon() { # BK-CD27
  [ -n "$tetragon" ] || return 0
  dir=/etc/tetragon/tetragon.tp.d
  if [ "$tetragon" = enforce ] && ! any_file "$ROOT$dir"/possessio-*-exec-monitor.yaml "$ROOT$dir"/possessio-*-exec-enforce.yaml; then
    echo "install: --tetragon enforce só depois de uma rodada com --tetragon monitor" >&2; FAILED=1; return
  fi
  for f in "$HARD/tetragon/standalone/$tetragon"/*.yaml; do
    [ -f "$f" ] || continue
    case "$f" in
      *-egress-*) # BK-PB07: a lista de destinos é do host; o marcador vira loopback, redes do Docker e --egress-allow
        t=$(mktemp "${TMPDIR:-/tmp}/possessio-eg.XXXXXX") || { FAILED=1; return; }
        awk -v extra="$egress_allow" '/"POSSESSIO_EGRESS_ALLOW"/ { sub(/- "POSSESSIO_EGRESS_ALLOW"/, ""); ind = $0
            n = split("127.0.0.0/8,172.16.0.0/12" (extra == "" ? "" : "," extra), a, ",")
            for (i = 1; i <= n; i++) printf "%s- \"%s\"\n", ind, a[i]; next } { print }' "$f" >"$t"
        put 0644 "$t" "$dir/$(basename "$f")"; rm -f "$t" ;;
      *) put 0644 "$f" "$dir/$(basename "$f")" ;;
    esac
  done
  # Mesmo evento nos dois modos: em enforce a política de monitor sai, para não duplicar.
  if [ "$tetragon" = enforce ]; then
    for f in "$ROOT$dir"/possessio-*-exec-monitor.yaml "$ROOT$dir"/possessio-*-egress-monitor.yaml; do [ -f "$f" ] && act "remove $(basename "$f")" rm -f "$f"; done
  fi
  # Tetragon com unidade systemd: reload. Tetragon em contêiner (sem unidade) só lê as políticas novas quando o
  # contêiner reinicia; antes ele seguia sem as políticas da suíte (achado no ensaio amd64).
  if has systemctl && systemctl cat tetragon >/dev/null 2>&1; then
    act "pede ao Tetragon que releia as políticas" sh -c 'systemctl try-reload-or-restart tetragon 2>/dev/null; true'
  elif has docker; then
    for _id in $(docker ps --format '{{.ID}}|{{.Image}}' 2>/dev/null | awk -F'|' '$2 ~ /(^|\/)cilium\/tetragon(:|@|$)/ { print $1 }'); do
      act "reinicia o contêiner do Tetragon $_id para reler as políticas" docker restart "$_id"
    done
  fi
}

# Jail da borda obrigatória (S-0052, BK-BAN31): sem ban.env configurado, grava o padrão (recusas do WAF na borda,
# bloqueio local na cadeia DOCKER-USER, Cloudflare desligada) e aplica pelo ban.sh, que confere com fail2ban-client -t
# e volta a anterior se o fail2ban recusar. ban.env já configurado (pela console) fica como está. A Cloudflare liga
# depois, pela console e pelo token do administrador (ban.sh token), nunca aqui.
BAN_DEFAULT="# Possessio (S-0052): padrão do instalador. Recusas do WAF na borda, bloqueio local; Cloudflare desligada.
# Para ligar a Cloudflare: prepare na console, grave o token com ban.sh token e aplique com ban.sh apply.
POSSESSIO_BAN_EDGE=on
POSSESSIO_BAN_LOCAL=on
POSSESSIO_BAN_CF=off"
apply_fail2ban() {
  if grep -qs '^POSSESSIO_BAN_' "$ROOT/etc/possessio/ban.env"; then
    printf '  = %s\n' "ban.env já configurado: o fail2ban segue o que está nele"; return 0
  fi
  if [ "$dry" = 1 ]; then printf '  + %s\n' "jail possessio-edge (recusas do WAF, bloqueio local) pelo ban.sh apply"; return 0; fi
  if [ -n "$ROOT" ]; then printf '%s\n' "$BAN_DEFAULT" | write 0644 /etc/possessio/ban.env; return 0; fi   # testes: sem fail2ban real
  bsh="/opt/possessio/current/deploy/container/ban.sh"; [ -f "$bsh" ] || bsh="$HERE/ban.sh"
  t=$(mktemp "${TMPDIR:-/tmp}/possessio-ban.XXXXXX") || { FAILED=1; return; }
  printf '%s\n' "$BAN_DEFAULT" >"$t"
  act "liga a jail possessio-edge (recusas do WAF na borda, bloqueio local)" sh "$bsh" apply "$t" --yes
  rm -f "$t"
}

apply_systemd() { # BK-CD28
  [ "$systemd" = 1 ] || return 0
  case "$RUNTIME" in docker) after=docker.service ;; *) after=podman.socket ;; esac
  write 0644 /etc/systemd/system/possessio-stack.service <<EOF
# Gerado por deploy/container/install.sh (S-0040).
[Unit]
Description=Possessio protection stack (Compose, verified images only)
# Wants, não Requires: com Requires, parar ou reiniciar o Docker (também o apt, ao atualizá-lo) pararia esta unidade antes, e
# o ExecStop removeria os contêineres que o live-restore mantém no ar (BK-OP119).
Wants=$after network-online.target
After=$after network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
Environment=POSSESSIO_HOST_ENV=/etc/possessio/host.env
ExecStart=/opt/possessio/current/deploy/hardening/compose/start.sh
ExecStop=/opt/possessio/current/deploy/hardening/compose/start.sh --down
TimeoutStartSec=600

[Install]
WantedBy=multi-user.target
EOF
  # Pacote de suporte (S-0068, BK-SUP14): a cada 5 minutos a saída dos contêineres vai para /srv/possessio/support-spool.
  write 0644 /etc/systemd/system/possessio-support-spool.service <<EOF
# Gerado por deploy/container/install.sh (S-0068).
[Unit]
Description=Possessio: copia os logs dos contêineres para o pacote de suporte

[Service]
Type=oneshot
Environment=POSSESSIO_HOST_ENV=/etc/possessio/host.env
ExecStart=/opt/possessio/current/deploy/container/support-spool.sh run
Nice=10
IOSchedulingClass=idle
EOF
  write 0644 /etc/systemd/system/possessio-support-spool.timer <<EOF
# Gerado por deploy/container/install.sh (S-0068).
[Unit]
Description=Possessio: logs dos contêineres para o pacote de suporte, a cada 5 minutos

[Timer]
OnBootSec=2min
OnUnitActiveSec=5min
RandomizedDelaySec=30s

[Install]
WantedBy=timers.target
EOF
  act "systemctl daemon-reload e enable possessio-stack" sh -c 'systemctl daemon-reload && systemctl enable possessio-stack.service'
  act "enable possessio-support-spool.timer" sh -c 'systemctl enable possessio-support-spool.timer'
  # Log do WAF para a console (BK-CO22): copia do journal (etiqueta possessio-waf, escrito pelo motor de contêineres
  # como root) para o arquivo que a console lê. O cursor evita repetir ou perder linhas entre reinícios.
  write 0644 /etc/systemd/system/possessio-waf-log.service <<'UNIT'
# Gerado por deploy/container/install.sh (BK-CO22).
[Unit]
Description=Possessio: copia o log do WAF do journal para a console
After=systemd-journald.service

[Service]
ExecStart=/bin/sh -c 'exec journalctl --no-pager -f -o cat --cursor-file=/var/lib/possessio-waf-log/cursor CONTAINER_TAG=possessio-waf _UID=0 >>/srv/possessio/waf-log/waf.log'
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateNetwork=yes
StateDirectory=possessio-waf-log
StateDirectoryMode=0700
ReadWritePaths=/srv/possessio/waf-log

[Install]
WantedBy=multi-user.target
UNIT
  act "systemctl enable --now possessio-waf-log.service" sh -c 'systemctl daemon-reload && systemctl enable --now possessio-waf-log.service'
  # Cópia do Tetragon e renovação dos certificados (BK-T86, BK-CR05): o start.sh também chama a cada subida, para chegar a
  # quem só atualiza.
  act "unidades da cópia do Tetragon e da renovação dos certificados" env POSSESSIO_HOST_ROOT="$ROOT" sh "$HERE/units.sh" ensure --install
  # Promoção agendada do WAF (S-0021, BK-WAF30..WAF37): de hora em hora, possessio-waf evaluate sobre o journal desde o
  # início do monitor; promove escrevendo o arquivo de modo só quando a decisão é promote, nunca rebaixa. Root porque
  # lê o journal, fala com o motor de contêineres e escreve o arquivo de modo. Sem PrivateTmp: o temporário que o
  # contêiner do evaluate monta fica no StateDirectory, visível para o daemon. A cópia de volta (possessio-waf.json.prev)
  # nasce aqui: com ProtectSystem=strict a unidade só escreve em arquivo que já existe e está em ReadWritePaths.
  act "arquivo /etc/possessio/possessio-waf.json.prev (0600, cópia do modo antes da troca)" sh -c '[ -e "$1" ] || { touch "$1" && chmod 0600 "$1"; }' _ "$ROOT/etc/possessio/possessio-waf.json.prev"
  write 0644 /etc/systemd/system/possessio-waf-promote.service <<'UNIT'
# Gerado por deploy/container/install.sh (S-0021). Avalia a prontidão do WAF e promove monitor -> enforce.
[Unit]
Description=Possessio: prontidão do WAF e promoção monitor -> enforce
ConditionPathExists=/etc/possessio/possessio-waf.json
After=possessio-stack.service

[Service]
Type=oneshot
Environment=POSSESSIO_HOST_ENV=/etc/possessio/host.env
ExecStart=/opt/possessio/current/deploy/container/waf-promote.sh run
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateNetwork=yes
StateDirectory=possessio-waf-eval
StateDirectoryMode=0700
ReadWritePaths=/etc/possessio/possessio-waf.json /etc/possessio/possessio-waf.json.prev
UNIT
  write 0644 /etc/systemd/system/possessio-waf-promote.timer <<'UNIT'
# Gerado por deploy/container/install.sh (S-0021).
[Unit]
Description=Possessio: avalia a prontidão do WAF de hora em hora

[Timer]
OnBootSec=20min
OnUnitActiveSec=1h
RandomizedDelaySec=5min
Persistent=true

[Install]
WantedBy=timers.target
UNIT
  act "systemctl enable --now possessio-waf-promote.timer" sh -c 'systemctl daemon-reload && systemctl enable --now possessio-waf-promote.timer'
  # Modelo positivo do WAF (BK-PM31): mesmo molde. Só roda depois de o modelo ser ligado uma vez (POSSESSIO_POSITIVE e
  # start.sh criam /srv/possessio/positive); desligado no host.env, a rodada não faz nada. Escreve só modelo e estado.
  write 0644 /etc/systemd/system/possessio-positive-promote.service <<'UNIT'
# Gerado por deploy/container/install.sh (BK-PM31). Aprende o modelo positivo do WAF, avalia e promove observe -> enforce.
[Unit]
Description=Possessio: aprendizado e prontidão do modelo positivo do WAF
ConditionPathIsDirectory=/srv/possessio/positive
After=possessio-stack.service

[Service]
Type=oneshot
Environment=POSSESSIO_HOST_ENV=/etc/possessio/host.env
ExecStart=/opt/possessio/current/deploy/container/positive-promote.sh run
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateNetwork=yes
StateDirectory=possessio-positive-eval
StateDirectoryMode=0700
ReadWritePaths=/srv/possessio/positive
UNIT
  write 0644 /etc/systemd/system/possessio-positive-promote.timer <<'UNIT'
# Gerado por deploy/container/install.sh (BK-PM31).
[Unit]
Description=Possessio: aprende e avalia o modelo positivo do WAF de hora em hora

[Timer]
OnBootSec=25min
OnUnitActiveSec=1h
RandomizedDelaySec=5min
Persistent=true

[Install]
WantedBy=timers.target
UNIT
  act "systemctl enable --now possessio-positive-promote.timer" sh -c 'systemctl daemon-reload && systemctl enable --now possessio-positive-promote.timer'
}

apply_backup() { # S-0072, BK-BKP30: as chaves do backup nascem aqui, com ou sem systemd; com ele, o timer também
  sub=init; what="chaves do backup (a de recuperação fica em /root/possessio-recovery.key até ser guardada fora)"
  [ "$systemd" = 1 ] && { sub=enable; what="$what e timer possessio-backup, de hora em hora"; }
  if [ ! -x "$BUNDLE/bin/possessio-ops-linux-$ARCH" ]; then
    echo "install: aviso, pacote sem bin/possessio-ops-linux-$ARCH: sem chaves nem backup automático" >&2; return 0
  fi
  act "$what" env ${ROOT:+POSSESSIO_BACKUP_TEST=1} \
    POSSESSIO_HOST_ENV="$ROOT/etc/possessio/host.env" POSSESSIO_CONFIG_DIR="$ROOT/etc/possessio" POSSESSIO_DATA_DIR="$ROOT/srv/possessio" \
    POSSESSIO_SYSTEMD_DIR="$ROOT/etc/systemd/system" POSSESSIO_INSTALL_STATE="$ROOT/var/lib/possessio-install" \
    POSSESSIO_BACKUP_RECOVERY_OUT="$ROOT/root/possessio-recovery.key" sh "$ROOT/opt/possessio/current/deploy/container/backup.sh" "$sub"
}

apply_auto_update() { # S-0012, S-0047 §5: busca assinada + executor das trocas; quem decide é a guarda do possessio-ops
  [ "$auto_update" = 1 ] || return 0
  act "busca assinada, executor das trocas e guarda (units.sh auto-update)" env POSSESSIO_HOST_ROOT="$ROOT" sh "$HERE/units.sh" auto-update
}

# ------------------------------------------------------------------ principal

run_checks
if [ "$cmd" = check ]; then
  report
  blocking && exit 1
  exit 0
fi

[ "$json" = 1 ] && json=0
# Base provisória sem --tetragon: começa em monitor, ou mantém enforce se já estava (BK-PB06).
[ "$BASE" = provisoria ] && [ -z "$tetragon" ] && tetragon=$BASE_MODE
report
if blocking; then echo "install: apply recusado; resolva os bloqueios acima" >&2; exit 1; fi
if [ "$dry" = 0 ] && [ -z "$ROOT" ] && [ "$(id -u)" != 0 ]; then echo "install: apply precisa de root (ou use --dry-run)" >&2; exit 1; fi
echo "ações:"
apply_dirs
apply_seccomp
case "$LSM" in apparmor) apply_apparmor ;; selinux) ;; esac
apply_bundle
[ "$LSM" = selinux ] && apply_selinux
[ -n "$trust_policy" ] && put 0644 "$trust_policy" /etc/possessio/trust-policy.txt
apply_host_env
apply_cosign
apply_tetragon
apply_fail2ban
apply_systemd
apply_backup
apply_auto_update
if [ "$FAILED" = 1 ]; then echo "install: terminou com falhas" >&2; exit 1; fi
[ "$dry" = 1 ] && echo "dry-run: nada foi alterado" || echo "pronto: suba com /opt/possessio/current/deploy/hardening/compose/start.sh"
exit 0
