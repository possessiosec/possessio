#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Docker Engine na máquina da proteção (S-0040, BK-CD12, BK-CD67). Sem Docker, instala o Docker Engine e o plugin
# Compose do repositório oficial do Docker (download.docker.com), com a chave de assinatura conferida pela impressão
# digital fixada abaixo antes de entrar no sistema; nada de script baixado executado (get.docker.com). Cobre Ubuntu
# 22.04, 24.04 e 26.04, Debian 12 e 13 e Enterprise Linux 8, 9 e 10 (RHEL, Rocky, AlmaLinux, Oracle, CentOS Stream e
# derivadas pelo ID_LIKE), em amd64 e arm64. Docker já instalado nunca é trocado nem atualizado aqui: se estiver
# abaixo do mínimo, para com o motivo e o que fazer; com o serviço parado, liga uma vez. Podman ou containerd/runc da
# distribuição: para também (o containerd.io do Docker os substituiria). Amazon Linux e SUSE: diz o pacote da
# própria distribuição.
#
#   docker-install.sh can-install           # sai 0 se não há Docker e este host recebe a instalação automática
#   docker-install.sh can-start             # sai 0 se há Docker Engine com o serviço parado e unidade para ligá-lo
#   docker-install.sh ensure [--dry-run]    # Docker em condição de uso: confere, ou instala quando falta
#
# POSSESSIO_DOCKER_INSTALL=no desliga a instalação (rede isolada com espelho próprio, por exemplo).
# POSSESSIO_HOST_ROOT=DIR lê o os-release sob DIR (só para os testes).
# Saída: 0 = Docker pronto (ou instalável, em can-install); 1 = falta, velho, recusado ou falhou; 2 = uso errado.
# shellcheck disable=SC2016
set -u
if [ "$(id -u)" = 0 ]; then PATH="/usr/local/sbin:/usr/local/bin:$PATH"; export PATH; fi

MIN_ENGINE=20.10
MIN_COMPOSE=2.20
# Impressões digitais das chaves do repositório oficial, das páginas de instalação do Docker
# (docs.docker.com/engine/install/ubuntu, .../rhel, .../centos) e conferidas na chave baixada.
FPR_DEB=9DC858229FC7DD38854AE2D88D81803C0EBFCD88
FPR_RPM=060A61C51B558A7F742B77AAC52FEB6B621E9F35
REPO=${POSSESSIO_DOCKER_REPO:-https://download.docker.com}
PKGS="docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin"

cmd=${1:-}
[ $# -gt 0 ] && shift
dry=0
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) dry=1 ;;
    -h|--help) sed -n '5,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "docker-install: argumento desconhecido: $1" >&2; exit 2 ;;
  esac
  shift
done
case "$cmd" in can-install|can-start|ensure) ;; *) echo "docker-install: use can-install, can-start ou ensure" >&2; exit 2 ;; esac

has() { command -v "$1" >/dev/null 2>&1; }
say() { printf '%s\n' "docker-install: $*"; }
die() { printf '%s\n' "docker-install: $*" >&2; exit 1; }
os_field() { sed -n "s/^$1=//p" "${POSSESSIO_HOST_ROOT:-}/etc/os-release" 2>/dev/null | head -1 | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'\$//"; }
ver_ge() {
  awk -v a="$1" -v b="$2" 'BEGIN { n = split(a, x, "."); m = split(b, y, "."); k = n > m ? n : m
    for (i = 1; i <= k; i++) { p = x[i] + 0; q = y[i] + 0; if (p > q) exit 0; if (p < q) exit 1 } exit 0 }'
}
num_version() { printf '%s\n' "$1" | grep -Eo '[0-9]+(\.[0-9]+)+' | head -1; }
run() { # run <descrição> <comando...>
  _d=$1; shift
  if [ "$dry" = 1 ]; then printf '  + %s\n' "$_d"; return 0; fi
  printf '  - %s\n' "$_d"
  "$@" || die "falhou: $_d"
}
OFFICIAL="instale o Docker Engine (>= $MIN_ENGINE) e o plugin Compose (>= $MIN_COMPOSE) pelo repositório oficial do Docker (docs.docker.com/engine/install)"

# ------------------------------------------------------------------ o que já existe

# present: 0 = há algum Docker (ou imitação) neste host; o resto do script nunca o troca.
present() { has docker || has dockerd; }
# masked: alguém mascarou o serviço (systemctl mask docker); o instalador nunca o desmascara nem o liga.
masked() { has systemctl && [ "$(systemctl is-enabled docker 2>/dev/null)" = masked ]; }
has_unit() { has systemctl && systemctl cat docker >/dev/null 2>&1 && ! masked; }
# stopped: Docker Engine (não o Podman) instalado, serviço sem responder e unidade systemd para ligá-lo.
stopped() { present && ! docker --version 2>/dev/null | grep -qi podman && ! docker version --format '{{.Server.Version}}' >/dev/null 2>&1 && has_unit; }

check_existing() { # check_existing [rótulo]: Docker já instalado, só confere; nunca atualiza nem reinstala
  if docker --version 2>/dev/null | grep -qi podman; then
    die "o comando docker é o Podman (podman-docker); a máquina da proteção usa o Docker Engine e o instalador não remove o Podman sozinho: remova podman-docker e podman e rode de novo, ou $OFFICIAL"
  fi
  dv=$(docker version --format '{{.Server.Version}}' 2>/dev/null); started=""
  # Cliente com o Docker instalado e o serviço parado (desligado no boot, máquina recém-clonada): liga uma vez e espera.
  if [ -z "$dv" ] && masked; then
    die "Docker instalado com o serviço mascarado (systemctl mask docker); o instalador não liga um serviço desligado de propósito: se ele deve rodar, rode 'systemctl unmask docker' e 'systemctl enable --now docker' como root e rode de novo"
  fi
  if [ -z "$dv" ] && has_unit; then
    run "liga o Docker que estava parado (systemctl enable --now docker)" systemctl enable --now docker
    i=0; while [ -z "$dv" ] && [ "$i" -lt "${POSSESSIO_DOCKER_WAIT:-30}" ]; do
      dv=$(docker version --format '{{.Server.Version}}' 2>/dev/null); [ -n "$dv" ] && break; i=$((i + 1)); sleep 1
    done
    [ -n "$dv" ] && started=" (o serviço estava parado e foi ligado pelo instalador)"
  fi
  if [ -z "$dv" ]; then
    die "Docker instalado, mas o serviço não respondeu (daemon parado ou sem permissão): rode 'systemctl enable --now docker' como root e confira 'docker version'"
  fi
  if ! ver_ge "$(num_version "$dv")" "$MIN_ENGINE"; then
    die "Docker Engine $dv abaixo de $MIN_ENGINE; o Possessio não troca um Docker existente sozinho (outros contêineres podem depender dele): atualize pelo repositório oficial do Docker (docs.docker.com/engine/install) e rode de novo"
  fi
  cv=""; c=""
  if cv=$(docker compose version --short 2>/dev/null) && [ -n "$cv" ]; then c="docker compose"
  elif has docker-compose && cv=$(docker-compose version --short 2>/dev/null) && [ -n "$cv" ]; then c="docker-compose"; fi
  [ -n "$c" ] || die "Docker Engine $dv sem Compose v2; o Possessio não mexe num Docker existente: instale o pacote docker-compose-plugin do repositório oficial do Docker e rode de novo"
  ver_ge "$(num_version "$cv")" "$MIN_COMPOSE" \
    || die "Compose $cv abaixo de $MIN_COMPOSE; o Possessio não troca um Docker existente sozinho: atualize docker-compose-plugin pelo repositório oficial do Docker e rode de novo"
  say "Docker Engine $dv e Compose $cv ($c) ${1:-já instalados; nada a fazer}$started"
}

# ------------------------------------------------------------------ alvo da instalação automática

ID=$(os_field ID); VER=$(os_field VERSION_ID); CODENAME=$(os_field VERSION_CODENAME); PRETTY=$(os_field PRETTY_NAME)
LIKE=" $(os_field ID_LIKE) "; UCODE=$(os_field UBUNTU_CODENAME); MAJOR=${VER%%.*}
FAMILY="" DIST="" REL="" WHY=""
# Alvo no repositório oficial do Docker: deb (ubuntu|debian + codinome) ou rpm (rhel|centos + versão maior).
# Enterprise Linux 8 vai ao repositório rhel: o centos/8 do Docker parou na 26.1. Derivadas entram pelo ID_LIKE e
# pelo codinome ou versão maior da base (Linux Mint, Pop!_OS, CentOS Stream, EuroLinux e afins).
deb_target() { # deb_target <ubuntu|debian> <codinome>
  case "$1:$2" in ubuntu:jammy|ubuntu:noble|ubuntu:resolute|debian:bookworm|debian:trixie) FAMILY=deb DIST=$1 CODENAME=$2 ;; *) return 1 ;; esac
}
el_target() { # el_target <rhel|clone> <versão maior>
  case "$2" in 8) FAMILY=rpm DIST=rhel REL=8 ;; 9|10) FAMILY=rpm REL=$2; if [ "$1" = rhel ]; then DIST=rhel; else DIST=centos; fi ;; *) return 1 ;; esac
}
case "$(uname -m 2>/dev/null)" in x86_64|amd64|aarch64|arm64) ;; *) WHY="CPU $(uname -m 2>/dev/null) fora da instalação automática (só amd64 e arm64)" ;; esac
if [ -z "$WHY" ]; then
  case "$ID:$VER" in
    ubuntu:22.04) deb_target ubuntu jammy ;;
    ubuntu:24.04) deb_target ubuntu noble ;;
    ubuntu:26.04) deb_target ubuntu resolute ;;
    debian:12|debian:12.*) deb_target debian bookworm ;;
    debian:13|debian:13.*) deb_target debian trixie ;;
    rhel:*) el_target rhel "$MAJOR" ;;
    rocky:*|almalinux:*|ol:*|centos:*) el_target clone "$MAJOR" ;;
    amzn:*) WHY="Amazon Linux não tem repositório oficial do Docker: instale o da distribuição (dnf install docker; systemctl enable --now docker) e o plugin Compose (docs.docker.com/compose/install/linux), e rode de novo" ;;
    sles:*|opensuse-leap:*) WHY="${PRETTY:-$ID $VER} não tem repositório oficial do Docker para amd64 e arm64: instale o da distribuição (zypper install docker docker-compose; systemctl enable --now docker) e rode de novo" ;;
    *)
      case "$LIKE" in
        *" ubuntu "*) [ -n "$UCODE" ] && deb_target ubuntu "$UCODE" ;;
        *" debian "*) [ -n "$CODENAME" ] && deb_target debian "$CODENAME" ;;
        *" rhel "*|*" centos "*) el_target clone "$MAJOR" ;;
      esac ;;
  esac
  [ -n "$FAMILY" ] || [ -n "$WHY" ] || WHY="${PRETTY:-$ID $VER} fora da instalação automática do Docker (Ubuntu 22.04, 24.04 e 26.04, Debian 12 e 13, Enterprise Linux 8, 9 e 10 e derivadas)"
fi

blockers() { # pacotes que o containerd.io do Docker substituiria; o instalador não os remove
  b=""
  if [ "$FAMILY" = deb ]; then
    for p in docker.io docker-compose docker-compose-v2 podman-docker podman containerd runc; do
      dpkg-query -W -f '${Status}\n' "$p" 2>/dev/null | grep -q 'install ok installed' && b="$b $p"
    done
  elif [ "$FAMILY" = rpm ]; then
    for p in podman podman-docker buildah runc containerd moby-engine docker; do rpm -q "$p" >/dev/null 2>&1 && b="$b $p"; done
  fi
  printf '%s' "$b"
}

installable() { # 0 = dá para instalar sozinho; senão imprime o motivo
  if [ "${POSSESSIO_DOCKER_INSTALL:-yes}" = no ]; then echo "instalação automática desligada (POSSESSIO_DOCKER_INSTALL=no)"; return 1; fi
  [ -z "$WHY" ] || { echo "$WHY"; return 1; }
  b=$(blockers)
  if [ -n "$b" ]; then
    echo "pacotes da distribuição que o Docker substituiria:$b (o instalador não os remove sozinho; numa máquina só para a proteção, remova-os e rode de novo)"
    return 1
  fi
  return 0
}

# ------------------------------------------------------------------ chave e repositório

fetch() { # fetch <url> <arquivo>: só HTTPS
  case "$1" in https://*) ;; *) die "só baixo por HTTPS: $1" ;; esac
  if has curl; then curl -fsSL --proto =https --tlsv1.2 --retry 3 -o "$2" "$1"
  elif has wget; then wget -q --https-only -O "$2" "$1"
  else return 1; fi
}

# key_ok <arquivo> <impressão>: o arquivo traz uma única chave primária, com a impressão digital esperada.
key_ok() {
  got=$(gpg --batch --show-keys --with-colons "$1" 2>/dev/null | awk -F: '$1 == "pub" { p = 1; n++ } p && $1 == "fpr" { print $10; p = 0 } END { if (n != 1) print "N=" n }')
  [ "$got" = "$2" ] || { echo "docker-install: impressão digital da chave do Docker não confere: esperada $2, recebida ${got:-nenhuma}" >&2; return 1; }
}

get_key() { # get_key <url> <impressão> <destino>: baixa, confere e só então instala a chave
  t=$(mktemp "${TMPDIR:-/tmp}/possessio-docker-key.XXXXXX") || return 1
  fetch "$1" "$t" || { rm -f "$t"; echo "docker-install: não consegui baixar $1 (rede ou proxy; em rede isolada, $OFFICIAL)" >&2; return 1; }
  key_ok "$t" "$2" || { rm -f "$t"; return 1; }
  mkdir -p "$(dirname "$3")" && install -m 0644 "$t" "$3"; s=$?; rm -f "$t"; return "$s"
}

install_deb() {
  export DEBIAN_FRONTEND=noninteractive
  lock="-o DPkg::Lock::Timeout=600"
  arch=$(dpkg --print-architecture 2>/dev/null)
  # shellcheck disable=SC2086
  run "apt-get update" apt-get $lock update -q
  # shellcheck disable=SC2086
  run "ca-certificates, curl e gpg (para conferir a chave do Docker)" apt-get $lock install -y -q --no-install-recommends ca-certificates curl gpg
  run "chave do repositório do Docker, impressão digital $FPR_DEB conferida" get_key "$REPO/linux/$DIST/gpg" "$FPR_DEB" /etc/apt/keyrings/docker.asc
  run "repositório oficial do Docker em /etc/apt/sources.list.d/docker.sources ($DIST $CODENAME, $arch)" sh -c '
    printf "%s\n" "# possessio (S-0040): Docker Engine do repositório oficial; chave conferida pelo install" \
      "Types: deb" "URIs: $1/linux/$4" "Suites: $2" "Components: stable" "Architectures: $3" \
      "Signed-By: /etc/apt/keyrings/docker.asc" >/etc/apt/sources.list.d/docker.sources.tmp &&
    chmod 0644 /etc/apt/sources.list.d/docker.sources.tmp && mv -f /etc/apt/sources.list.d/docker.sources.tmp /etc/apt/sources.list.d/docker.sources' _ "$REPO" "$CODENAME" "$arch" "$DIST"
  # shellcheck disable=SC2086
  run "apt-get update (com o repositório do Docker)" apt-get $lock update -q
  # shellcheck disable=SC2086
  run "instala $PKGS" apt-get $lock install -y -q $PKGS
}

install_rpm() {
  pm=dnf; has dnf || pm=yum
  has gpg || run "gnupg2 (para conferir a chave do Docker)" "$pm" -y -q install gnupg2
  has curl || has wget || run "curl" "$pm" -y -q install curl
  run "chave do repositório do Docker, impressão digital $FPR_RPM conferida" get_key "$REPO/linux/$DIST/gpg" "$FPR_RPM" /etc/pki/rpm-gpg/possessio-docker-ce.asc
  run "importa a chave no rpm" rpm --import /etc/pki/rpm-gpg/possessio-docker-ce.asc
  run "repositório oficial do Docker em /etc/yum.repos.d/docker-ce.repo ($DIST $REL)" sh -c '
    printf "%s\n" "# possessio (S-0040): Docker Engine do repositório oficial; chave conferida pelo install" \
      "[docker-ce-stable]" "name=Docker CE Stable - \$basearch" "baseurl=$1/linux/$2/$3/\$basearch/stable" "enabled=1" \
      "gpgcheck=1" "gpgkey=file:///etc/pki/rpm-gpg/possessio-docker-ce.asc" >/etc/yum.repos.d/docker-ce.repo.tmp &&
    chmod 0644 /etc/yum.repos.d/docker-ce.repo.tmp && mv -f /etc/yum.repos.d/docker-ce.repo.tmp /etc/yum.repos.d/docker-ce.repo' _ "$REPO" "$DIST" "$REL"
  # shellcheck disable=SC2086
  run "instala $PKGS" "$pm" -y -q install $PKGS
}

start_docker() {
  run "liga e inicia o Docker (systemctl enable --now docker)" systemctl enable --now docker
  [ "$dry" = 1 ] && return 0
  i=0; while ! docker version --format '{{.Server.Version}}' >/dev/null 2>&1; do
    i=$((i + 1)); [ "$i" -ge 30 ] && die "Docker instalado, mas o serviço não respondeu em 30 s: confira 'systemctl status docker'"; sleep 1
  done
}

# ------------------------------------------------------------------ principal

if [ "$cmd" = can-start ]; then stopped && exit 0; exit 1; fi
if [ "$cmd" = can-install ]; then
  present && exit 1
  installable >/dev/null && exit 0
  exit 1
fi

if present; then check_existing; exit 0; fi
why=$(installable) || die "nenhum Docker neste host e $why; $OFFICIAL"
[ "$dry" = 1 ] || [ "$(id -u)" = 0 ] || die "instalar o Docker precisa de root"
say "nenhum Docker encontrado: instala o Docker Engine do repositório oficial (${PRETTY:-$ID $VER})"
case "$FAMILY" in deb) install_deb ;; rpm) install_rpm ;; esac
start_docker
[ "$dry" = 1 ] && { echo "dry-run: nada foi alterado"; exit 0; }
check_existing "instalados do repositório oficial e em uso"
