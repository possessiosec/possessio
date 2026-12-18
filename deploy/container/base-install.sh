#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Base protegida da máquina da proteção (S-0053, BK-PB01, BK-PB13..PB15). O install.sh não instala o Possessio sem
# ela. Shirudo íntegro já presente = base completa, nada a instalar aqui (o install.sh check confere a cadeia e as
# upatches). Sem Shirudo e sem Tetragon, este script instala o Tetragon (base provisória) do pacote oficial da
# release (github.com/cilium/tetragon), com o SHA-256 fixado abaixo conferido antes de extrair, liga o serviço e
# espera o agente responder. Antes de baixar qualquer coisa, confere os requisitos mínimos; faltando algum, para e
# lista cada requisito não atingido, com o que o host tem e o que precisa. O Shirudo não é instalado por script: ele
# troca o kernel e o boot (kernel com o carregador BPF assinado, TPM 2.0, UKI com Secure Boot).
#
#   base-install.sh check                 # nível|id|detalhe de cada requisito (lido por install.sh check)
#   base-install.sh can-install           # sai 0 se não há base e este host recebe o Tetragon sozinho
#   base-install.sh ensure [--dry-run]    # base em condição de uso: confere, liga, ou instala o Tetragon
#
# POSSESSIO_BASE_INSTALL=no desliga a instalação automática (rede isolada, pacote próprio do Tetragon).
# POSSESSIO_HOST_ROOT=DIR lê /etc, /proc, /sys e /run sob DIR (só para os testes).
# Saída: 0 = base pronta (ou instalável, em can-install); 1 = requisito não atingido ou falha; 2 = uso errado.
set -u
if [ "$(id -u)" = 0 ] && [ -z "${POSSESSIO_HOST_ROOT:-}" ]; then PATH="/usr/local/sbin:/usr/local/bin:$PATH"; export PATH; fi
ROOT=${POSSESSIO_HOST_ROOT:-}

# Tetragon fixado: versão e SHA-256 de tetragon-v<V>-<arq>.tar.gz.sha256sum da página da release, conferidos no
# pacote baixado. Trocar a versão = trocar os dois valores juntos.
TETRAGON_VERSION=1.8.0
TETRAGON_SHA256_AMD64=e88691c5f05a2a61aba58974a080603050b924c7f13ecc06f3d05172feb05f59
TETRAGON_SHA256_ARM64=f894ff7fc0fe1d7c778bee183fd6710b4b70fc3269ce06994e8637c485c1f2af
TETRAGON_URL=${POSSESSIO_TETRAGON_URL:-https://github.com/cilium/tetragon/releases/download}
MIN_KERNEL=5.4
NEED_USR_MIB=400   # binários e objetos BPF do Tetragon em /usr/local (cerca de 300 MiB extraídos)
NEED_TMP_MIB=200   # o pacote (cerca de 90 MiB) e a extração temporária
SOCKETS="/var/run/tetragon/tetragon.sock /var/run/cilium/tetragon/tetragon.sock"

cmd=${1:-}
[ $# -gt 0 ] && shift
dry=0
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) dry=1 ;;
    -h|--help) sed -n '5,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "base-install: argumento desconhecido: $1" >&2; exit 2 ;;
  esac
  shift
done
case "$cmd" in check|can-install|ensure) ;; *) echo "base-install: use check, can-install ou ensure" >&2; exit 2 ;; esac

has() { command -v "$1" >/dev/null 2>&1; }
say() { printf '%s\n' "base-install: $*"; }
die() { printf '%s\n' "base-install: $*" >&2; exit 1; }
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
free_mib() { # free_mib <dir>: MiB livres no sistema de arquivos do diretório (ou do primeiro pai que existe)
  d="$ROOT$1"; while [ ! -d "$d" ] && [ "$d" != / ] && [ -n "$d" ]; do d=$(dirname "$d"); done
  has df || return 1
  df -Pk "$d" 2>/dev/null | awk 'NR == 2 { print int($4 / 1024) }'
}

# ------------------------------------------------------------------ o que já existe

agent_up() { # o agente responde: socket ou processo (um /etc/tetragon de instalação desfeita não conta)
  for p in $SOCKETS; do [ -e "$ROOT$p" ] && return 0; done
  [ -z "$ROOT" ] && has pgrep && pgrep -x tetragon >/dev/null 2>&1
}
unit_present() { has systemctl && systemctl cat tetragon >/dev/null 2>&1; }
# Só o comando conta (como no install.sh, ST-623): um diretório de instalação desfeita não impede o Tetragon.
shirudo_present() { has "${POSSESSIO_SHIRUDO_CMD:-shirudo}"; }

# ------------------------------------------------------------------ requisitos mínimos do Tetragon

ARCH="" SUM=""
case "$(uname -m 2>/dev/null)" in
  x86_64|amd64) ARCH=amd64 SUM=$TETRAGON_SHA256_AMD64 ;;
  aarch64|arm64) ARCH=arm64 SUM=$TETRAGON_SHA256_ARM64 ;;
esac
# unmet: uma linha por requisito não atingido, "requisito: o que o host tem; o que fazer".
unmet() {
  case "$(uname -s 2>/dev/null)" in Linux) ;; *) echo "Linux: este host roda $(uname -s 2>/dev/null)" ;; esac
  [ -n "$ARCH" ] || echo "CPU amd64 ou arm64: este host é $(uname -m 2>/dev/null) (o Tetragon só publica essas duas)"
  kr=$(uname -r 2>/dev/null); kv=$(num_version "$kr")
  # Enterprise Linux 8 fica no 4.18 com o eBPF e o BTF portados pelo fornecedor (8.2 em diante): aceito com BTF.
  el8=0
  case " $(sed -n 's/^ID_LIKE=//p; s/^ID=//p' "$ROOT/etc/os-release" 2>/dev/null | tr -d '"' | tr '\n' ' ') " in
    *" rhel "*|*" centos "*) case "$(sed -n 's/^VERSION_ID=//p' "$ROOT/etc/os-release" 2>/dev/null | tr -d '"')" in 8|8.*) el8=1 ;; esac ;;
  esac
  if [ "$el8" = 1 ] && [ -n "$kv" ] && ver_ge "$kv" 4.18; then :
  elif [ -z "$kv" ] || ! ver_ge "$kv" "$MIN_KERNEL"; then
    echo "kernel $MIN_KERNEL ou mais novo: este host tem ${kr:-desconhecido}; atualize para o kernel suportado da distribuição (install.sh prepare aplica as atualizações) e reinicie"
  fi
  [ -r "$ROOT/sys/kernel/btf/vmlinux" ] \
    || echo "BTF do kernel (/sys/kernel/btf/vmlinux): ausente; use um kernel compilado com CONFIG_DEBUG_INFO_BTF=y (os kernels padrão do Ubuntu 22.04+, Debian 12+ e Enterprise Linux 8.2+ têm)"
  cfg="$ROOT/boot/config-$kr"
  if [ -n "$kr" ] && [ -r "$cfg" ]; then
    miss=""
    for o in CONFIG_BPF CONFIG_BPF_SYSCALL CONFIG_BPF_EVENTS CONFIG_KPROBES; do grep -q "^$o=y" "$cfg" || miss="$miss $o"; done
    [ -z "$miss" ] || echo "eBPF no kernel: falta em $cfg:$miss=y; use o kernel padrão da distribuição"
  fi
  if grep -qs '\[confidentiality\]' "$ROOT/sys/kernel/security/lockdown"; then
    echo "kernel lockdown fora do modo confidentiality: este host está em confidentiality, que impede o eBPF de ler a memória do kernel; use lockdown=integrity (o padrão com Secure Boot)"
  fi
  if [ -e "$ROOT/.dockerenv" ] || [ -e "$ROOT/run/.containerenv" ]; then
    echo "máquina virtual ou física: este instalador está rodando dentro de um contêiner; o Tetragon precisa do kernel do host"
  fi
  [ -d "$ROOT/run/systemd/system" ] || echo "systemd como init: não encontrado (/run/systemd/system); o serviço do Tetragon é uma unidade systemd"
  has tar || echo "comando tar: ausente; instale o pacote tar"
  has sha256sum || echo "comando sha256sum: ausente; instale o pacote coreutils"
  has curl || has wget || echo "comando curl ou wget: ausente; instale um dos dois"
  if u=$(free_mib /usr/local) && [ -n "$u" ] && [ "$u" -lt "$NEED_USR_MIB" ]; then
    echo "$NEED_USR_MIB MiB livres em /usr/local: há $u MiB"
  fi
  if t=$(free_mib "${TMPDIR:-/tmp}") && [ -n "$t" ] && [ "$t" -lt "$NEED_TMP_MIB" ]; then
    echo "$NEED_TMP_MIB MiB livres em ${TMPDIR:-/tmp}: há $t MiB"
  fi
  [ "${POSSESSIO_BASE_INSTALL:-yes}" != no ] || echo "instalação automática ligada: desligada por POSSESSIO_BASE_INSTALL=no; instale o Tetragon $TETRAGON_VERSION você mesmo (docs/self-install.md)"
}

shirudo_note() {
  echo "o Shirudo (base completa) não é instalado por script: exige kernel com o carregador BPF assinado, TPM 2.0 e boot assinado (UKI com Secure Boot), e os kernels das distribuições não trazem esse carregador"
}

report_unmet() { # report_unmet <lista>: por que não instalou e cada requisito não atingido
  {
    echo "base-install: não consegui instalar a base protegida (Tetragon $TETRAGON_VERSION), porque estes requisitos mínimos não foram atingidos:"
    printf '%s\n' "$1" | sed 's/^/  - /'
    echo "  ($(shirudo_note))"
    echo "base-install: corrija os itens acima e rode de novo; sem base protegida o Possessio não é instalado (S-0053)"
  } >&2
}

# ------------------------------------------------------------------ instalação

fetch() { # fetch <url> <arquivo>: só HTTPS
  case "$1" in https://*) ;; *) echo "base-install: só baixo por HTTPS: $1" >&2; return 1 ;; esac
  if has curl; then curl -fsSL --proto =https --tlsv1.2 --retry 3 -o "$2" "$1"
  elif has wget; then wget -q --https-only -O "$2" "$1"
  else return 1; fi
}

install_tetragon() {
  name="tetragon-v$TETRAGON_VERSION-$ARCH"
  url="$TETRAGON_URL/v$TETRAGON_VERSION/$name.tar.gz"
  if [ "$dry" = 1 ]; then
    printf '  + %s\n' "baixa $url e confere o SHA-256 fixado ($SUM)" "copia os binários para /usr/local e a unidade tetragon.service" \
      "cria /etc/tetragon/tetragon.conf.d e /etc/tetragon/tetragon.tp.d" "systemctl enable --now tetragon e espera o agente responder"
    return 0
  fi
  w=$(mktemp -d "${TMPDIR:-/tmp}/possessio-tetragon.XXXXXX") || die "mktemp"
  trap 'rm -rf "$w"' EXIT INT TERM
  printf '  - %s\n' "baixa o Tetragon $TETRAGON_VERSION ($ARCH) da release oficial"
  fetch "$url" "$w/$name.tar.gz" || die "não consegui baixar $url: libere a saída HTTPS para github.com e release-assets.githubusercontent.com e rode de novo"
  got=$(sha256sum "$w/$name.tar.gz" | cut -d' ' -f1)
  [ "$got" = "$SUM" ] || die "SHA-256 do pacote do Tetragon não confere (esperado $SUM, recebido $got): nada foi instalado"
  printf '  - %s\n' "SHA-256 conferido ($SUM)"
  # Só caminhos esperados no pacote: nada absoluto, nada com .. (a extração fica dentro de $w).
  bad=$(tar -tzf "$w/$name.tar.gz" | awk -v n="$name" '{ ok = ($0 == n || $0 == n "/" || index($0, n "/usr/") == 1 || $0 == n "/usr/" || $0 == n "/install.sh" || $0 == n "/uninstall.sh") }
    !ok || $0 ~ /(^|\/)\.\.(\/|$)/ { print; if (++c == 3) exit }')
  [ -z "$bad" ] || die "pacote do Tetragon com caminhos inesperados ($bad): nada foi instalado"
  run "extrai o pacote" tar -xzf "$w/$name.tar.gz" -C "$w"
  s="$w/$name"
  [ -x "$s/usr/local/bin/tetragon" ] && [ -f "$s/usr/local/lib/tetragon/systemd/tetragon.service" ] || die "pacote do Tetragon sem o binário ou a unidade systemd"
  # O mesmo que o install.sh do pacote faz (lido nesta versão), sem executar script baixado.
  run "copia os binários e os objetos BPF para /usr/local" cp -Rf "$s/usr/local/." /usr/local/
  run "unidade /usr/lib/systemd/system/tetragon.service" install -m 0644 "$s/usr/local/lib/tetragon/systemd/tetragon.service" /usr/lib/systemd/system/tetragon.service
  run "diretórios /etc/tetragon/tetragon.conf.d e tetragon.tp.d" install -d -m 0755 /etc/tetragon/tetragon.conf.d /etc/tetragon/tetragon.tp.d
  for f in "$s/usr/local/lib/tetragon/tetragon.conf.d"/*; do
    [ -f "$f" ] || continue
    [ -e "/etc/tetragon/tetragon.conf.d/$(basename "$f")" ] || install -m 0644 "$f" "/etc/tetragon/tetragon.conf.d/$(basename "$f")" || die "falhou: configuração $(basename "$f")"
  done
  # Marca de quem instalou: a desinstalação do Possessio só remove o Tetragon que ela mesma pôs.
  printf '%s\n' "# instalado por deploy/container/base-install.sh (S-0053) em $(date -u +%Y-%m-%dT%H:%M:%SZ)" "TETRAGON_VERSION=$TETRAGON_VERSION" "SHA256=$SUM" \
    >/etc/tetragon/installed-by-possessio || die "falhou: marca /etc/tetragon/installed-by-possessio"
  rm -rf "$w"; trap - EXIT INT TERM
}

start_tetragon() {
  run "liga e inicia o Tetragon (systemctl enable --now tetragon)" sh -c 'systemctl daemon-reload && systemctl enable --now tetragon'
  [ "$dry" = 1 ] && return 0
  i=0; while ! agent_up; do
    i=$((i + 1))
    if [ "$i" -ge "${POSSESSIO_TETRAGON_WAIT:-60}" ]; then
      {
        echo "base-install: o Tetragon foi instalado, mas o agente não respondeu em ${POSSESSIO_TETRAGON_WAIT:-60} s. Últimas linhas do serviço:"
        journalctl -u tetragon -n 15 --no-pager 2>/dev/null | sed 's/^/    /'
        echo "base-install: motivos comuns: kernel sem eBPF/BTF completo, lockdown em confidentiality ou memória insuficiente; confira 'systemctl status tetragon'"
      } >&2
      exit 1
    fi
    sleep 1
  done
}

# ------------------------------------------------------------------ principal

if [ "$cmd" = check ]; then
  if shirudo_present; then echo "info|base.install|Shirudo presente: a base completa é conferida pelo install.sh; o Tetragon não é instalado (as duas bases se excluem)"; exit 0; fi
  if agent_up; then echo "ok|base.install|Tetragon rodando (base provisória)"; exit 0; fi
  if unit_present; then echo "warn|base.install|Tetragon instalado com o serviço parado: install.sh prepare liga"; exit 0; fi
  u=$(unmet)
  if [ -z "$u" ]; then echo "info|base.install|sem base protegida: install.sh prepare instala o Tetragon $TETRAGON_VERSION da release oficial (SHA-256 fixado)"; exit 0; fi
  printf '%s\n' "$u" | while IFS= read -r l; do echo "block|base.requisito|$l"; done
  echo "info|base.shirudo|$(shirudo_note)"
  exit 1
fi

if [ "$cmd" = can-install ]; then
  shirudo_present && exit 1
  agent_up && exit 1
  unit_present && exit 0
  [ -z "$(unmet)" ] && exit 0
  exit 1
fi

# ensure
if shirudo_present; then say "Shirudo presente: a base completa é conferida pelo install.sh check; o Tetragon não é instalado (as duas bases se excluem)"; exit 0; fi
if agent_up; then say "Tetragon já rodando (base provisória); nada a instalar"; exit 0; fi
if unit_present; then
  say "Tetragon instalado com o serviço parado: liga"
  [ "$dry" = 1 ] || [ "$(id -u)" = 0 ] || die "ligar o Tetragon precisa de root"
  start_tetragon
  [ "$dry" = 1 ] && { echo "dry-run: nada foi alterado"; exit 0; }
  say "Tetragon rodando (base provisória)"; exit 0
fi
u=$(unmet)
[ "$dry" = 1 ] || [ "$(id -u)" = 0 ] || u=$(printf '%s\n%s' "$u" "rodar como root: rode com sudo" | sed '/^$/d')
if [ -n "$u" ]; then report_unmet "$u"; exit 1; fi
say "sem base protegida: instala o Tetragon $TETRAGON_VERSION ($ARCH), base provisória; as políticas da suíte entram pelo install.sh apply"
install_tetragon
start_tetragon
[ "$dry" = 1 ] && { echo "dry-run: nada foi alterado"; exit 0; }
say "Tetragon $TETRAGON_VERSION instalado e rodando (base provisória)"
exit 0
