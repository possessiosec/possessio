#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# fail2ban obrigatório na máquina da proteção (S-0052, BK-BAN30..BAN32). Sem fail2ban, instala o pacote da própria
# distribuição (no Enterprise Linux, do EPEL, ligado pelo pacote assinado da distribuição), liga o serviço e a jail do
# SSH com o journal (backend systemd, nas portas em que o sshd escuta). A jail da borda (possessio-edge, recusas do
# WAF, bloqueio na cadeia DOCKER-USER) entra pelo install.sh apply, que gera o ban.env padrão e chama o ban.sh. A
# Cloudflare continua opcional: o token é do administrador e nunca é pedido aqui. Faltando um requisito, para e lista
# cada um, com o que fazer.
#
#   fail2ban-install.sh check                 # nível|id|detalhe (lido por install.sh check)
#   fail2ban-install.sh can-install           # sai 0 se não há fail2ban e este host recebe a instalação automática
#   fail2ban-install.sh ensure [--dry-run]    # fail2ban instalado, ligado e com a jail do SSH ativa
#
# POSSESSIO_FAIL2BAN_INSTALL=no desliga a instalação do pacote (espelho próprio); a configuração continua obrigatória.
# POSSESSIO_HOST_ROOT=DIR lê o os-release sob DIR (só para os testes).
# Saída: 0 = pronto (ou instalável, em can-install); 1 = requisito não atingido ou falha; 2 = uso errado.
set -u
if [ "$(id -u)" = 0 ] && [ -z "${POSSESSIO_HOST_ROOT:-}" ]; then PATH="/usr/local/sbin:/usr/local/bin:$PATH"; export PATH; fi
ROOT=${POSSESSIO_HOST_ROOT:-}
F2B=${POSSESSIO_FAIL2BAN_DIR:-/etc/fail2ban}
SSH_JAIL="$F2B/jail.d/possessio-sshd.local"

cmd=${1:-}
[ $# -gt 0 ] && shift
dry=0
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) dry=1 ;;
    -h|--help) sed -n '5,19p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "fail2ban-install: argumento desconhecido: $1" >&2; exit 2 ;;
  esac
  shift
done
case "$cmd" in check|can-install|ensure) ;; *) echo "fail2ban-install: use check, can-install ou ensure" >&2; exit 2 ;; esac

has() { command -v "$1" >/dev/null 2>&1; }
say() { printf '%s\n' "fail2ban-install: $*"; }
die() { printf '%s\n' "fail2ban-install: $*" >&2; exit 1; }
os_field() { sed -n "s/^$1=//p" "$ROOT/etc/os-release" 2>/dev/null | head -1 | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'\$//"; }
run() { # run <descrição> <comando...>
  _d=$1; shift
  if [ "$dry" = 1 ]; then printf '  + %s\n' "$_d"; return 0; fi
  printf '  - %s\n' "$_d"
  "$@" || die "falhou: $_d"
}

ID=$(os_field ID); VER=$(os_field VERSION_ID); LIKE=" $(os_field ID_LIKE) "; PRETTY=$(os_field PRETTY_NAME); MAJOR=${VER%%.*}
PM="" EPEL="" WHY=""
case " $ID $LIKE " in
  *" debian "*|*" ubuntu "*) PM=apt ;;
  *" amzn "*) WHY="Amazon Linux 2023 não tem fail2ban nos repositórios da distribuição nem EPEL: use Ubuntu, Debian ou Enterprise Linux na máquina da proteção" ;;
  *" rhel "*|*" centos "*|*" fedora "*)
    PM=dnf; has dnf || PM=yum
    case "$ID" in
      rocky|almalinux|centos) EPEL=epel-release ;;
      ol) EPEL="oracle-epel-release-el$MAJOR" ;;
      rhel) EPEL=rhel ;;
      *) EPEL=epel-release ;;
    esac ;;
  *" suse "*|*" opensuse "*|*" sles "*) PM=zypper ;;
  *) WHY="${PRETTY:-$ID $VER} fora da instalação automática do fail2ban (Ubuntu, Debian, Enterprise Linux e openSUSE)" ;;
esac

epel_on() { # o repositório do EPEL já existe neste host
  rpm -q epel-release >/dev/null 2>&1 || rpm -q "oracle-epel-release-el$MAJOR" >/dev/null 2>&1 || ls "$ROOT"/etc/yum.repos.d/*epel*.repo >/dev/null 2>&1
}

installed() { has fail2ban-client && has fail2ban-server; }
active() { fail2ban-client ping >/dev/null 2>&1; }   # o servidor responde no socket
jail_on() { fail2ban-client status "$1" >/dev/null 2>&1; }

# unmet: uma linha por requisito não atingido para INSTALAR o fail2ban.
unmet() {
  [ -z "$WHY" ] || echo "distribuição com fail2ban empacotado: $WHY"
  [ "${POSSESSIO_FAIL2BAN_INSTALL:-yes}" != no ] || echo "instalação automática ligada: desligada por POSSESSIO_FAIL2BAN_INSTALL=no; instale o pacote fail2ban do seu espelho e rode de novo"
  [ -d "$ROOT/run/systemd/system" ] || echo "systemd como init: não encontrado; o fail2ban lê o journal e roda como unidade systemd"
  if [ "$EPEL" = rhel ] && ! epel_on; then
    echo "repositório EPEL no RHEL: o fail2ban vem do EPEL, que no RHEL depende da sua assinatura Red Hat; rode 'subscription-manager repos --enable codeready-builder-for-rhel-$MAJOR-\$(arch)-rpms' e 'dnf install https://dl.fedoraproject.org/pub/epel/epel-release-latest-$MAJOR.noarch.rpm' e rode de novo"
  fi
}

report_unmet() {
  {
    echo "fail2ban-install: não consegui instalar o fail2ban (obrigatório), porque estes requisitos mínimos não foram atingidos:"
    printf '%s\n' "$1" | sed 's/^/  - /'
    echo "fail2ban-install: corrija os itens acima e rode de novo; sem fail2ban o Possessio não é instalado"
  } >&2
}

install_pkg() {
  case "$PM" in
    apt)
      run "apt-get update" env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 update -q
      # python3-systemd: leitura do journal (backend systemd); sem ela, a jail do SSH procuraria um auth.log que não existe.
      run "instala fail2ban e python3-systemd (pacotes da distribuição)" env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 install -y -q fail2ban python3-systemd ;;
    dnf|yum)
      if ! epel_on; then
        [ "$EPEL" = rhel ] && die "RHEL sem EPEL (veja check)"
        run "repositório EPEL ($EPEL, pacote assinado da distribuição)" "$PM" -y -q install "$EPEL"
      fi
      fw=""; has firewall-cmd && fw=fail2ban-firewalld
      run "instala fail2ban-server ${fw:+$fw }e python3-systemd (EPEL)" "$PM" -y -q install fail2ban-server $fw python3-systemd ;;
    zypper) run "instala fail2ban (pacote da distribuição)" zypper -n install fail2ban python3-systemd ;;
  esac
}

ssh_ports() { # portas em que o sshd escuta agora (a troca de porta do prepare já valeu); padrão "ssh"
  p=$(sshd -T 2>/dev/null | awk 'tolower($1) == "port" { print $2 }' | sort -un | tr '\n' ',' | sed 's/,$//')
  printf '%s' "${p:-ssh}"
}

write_ssh_jail() {
  # Jail do SSH que o cliente já mantém ativa (jail.local, jail.d dele ou o padrão da distribuição) fica como está: um
  # possessio-sshd.local por cima trocaria porta, tentativas e tempo de bloqueio dela. Só a nossa é regravada.
  if [ ! -f "$ROOT$SSH_JAIL" ] && jail_on sshd; then
    printf "  = %s\n" "jail do SSH já ativa na configuração deste host: mantida como está"; return 0
  fi
  ports=$(ssh_ports)
  t=$(mktemp "${TMPDIR:-/tmp}/possessio-f2b.XXXXXX") || die "mktemp"
  cat >"$t" <<EOF
# Gerado por deploy/container/fail2ban-install.sh (S-0052). Jail do SSH obrigatória na máquina da proteção.
# Lê o journal (não há auth.log nas imagens mínimas) nas portas em que o sshd escuta. Rode o fail2ban-install.sh
# ensure de novo depois de trocar a porta do SSH.
[sshd]
enabled  = true
backend  = systemd
port     = $ports
maxretry = 5
findtime = 600
bantime  = 3600
EOF
  if cmp -s "$t" "$ROOT$SSH_JAIL" 2>/dev/null; then rm -f "$t"; return 0; fi
  if [ "$dry" = 1 ]; then printf '  + %s\n' "jail do SSH em $SSH_JAIL (portas $ports, journal)"; rm -f "$t"; return 0; fi
  printf '  - %s\n' "jail do SSH em $SSH_JAIL (portas $ports, journal)"
  mkdir -p "$ROOT$F2B/jail.d" || die "mkdir $F2B/jail.d"
  [ -f "$ROOT$SSH_JAIL" ] && cp -p "$ROOT$SSH_JAIL" "$ROOT$SSH_JAIL.prev"
  install -m 0644 "$t" "$ROOT$SSH_JAIL" || die "não consegui gravar $SSH_JAIL"
  rm -f "$t"
  if ! fail2ban-client -t >/dev/null 2>&1; then
    out=$(fail2ban-client -t 2>&1 | tail -5)
    if [ -f "$ROOT$SSH_JAIL.prev" ]; then mv -f "$ROOT$SSH_JAIL.prev" "$ROOT$SSH_JAIL"; else mv -f "$ROOT$SSH_JAIL" "$ROOT$SSH_JAIL.rejected"; fi
    die "o fail2ban recusou a configuração (a anterior voltou): $out"
  fi
}

start_f2b() {
  run "liga e inicia o fail2ban (systemctl enable --now fail2ban)" systemctl enable --now fail2ban
  [ "$dry" = 1 ] && return 0
  i=0; while ! fail2ban-client ping >/dev/null 2>&1; do
    i=$((i + 1)); [ "$i" -ge "${POSSESSIO_FAIL2BAN_WAIT:-30}" ] && die "o serviço fail2ban não respondeu em ${POSSESSIO_FAIL2BAN_WAIT:-30} s: confira 'systemctl status fail2ban'"; sleep 1
  done
  run "recarrega o fail2ban com a jail do SSH" fail2ban-client reload
  i=0; while ! jail_on sshd; do
    i=$((i + 1))
    if [ "$i" -ge "${POSSESSIO_FAIL2BAN_WAIT:-30}" ]; then
      {
        echo "fail2ban-install: o fail2ban está instalado, mas a jail do SSH não ficou ativa em ${POSSESSIO_FAIL2BAN_WAIT:-30} s. Últimas linhas:"
        journalctl -u fail2ban -n 15 --no-pager 2>/dev/null | sed 's/^/    /'
      } >&2
      exit 1
    fi
    sleep 1
  done
}

# ------------------------------------------------------------------ principal

if [ "$cmd" = check ]; then
  if ! installed; then
    u=$(unmet)
    if [ -z "$u" ]; then echo "block|fail2ban|fail2ban ausente (obrigatório): rode install.sh prepare, que instala o pacote da distribuição e liga a jail do SSH"
    else printf '%s\n' "$u" | while IFS= read -r l; do echo "block|fail2ban.requisito|$l"; done; fi
    exit 1
  fi
  if ! active; then echo "block|fail2ban|fail2ban instalado, mas o serviço não está ativo: rode install.sh prepare (liga o serviço)"; exit 1; fi
  if ! jail_on sshd; then echo "block|fail2ban.sshd|fail2ban ativo, mas sem a jail do SSH: rode install.sh prepare"; exit 1; fi
  echo "ok|fail2ban|fail2ban ativo com a jail do SSH"
  if jail_on possessio-edge; then echo "ok|fail2ban.edge|jail possessio-edge ativa (recusas do WAF na borda)"
  else echo "info|fail2ban.edge|jail possessio-edge ainda não ativa: o install.sh apply liga (ban.env padrão, bloqueio local)"; fi
  exit 0
fi

if [ "$cmd" = can-install ]; then
  installed && exit 1
  [ -z "$(unmet)" ] && exit 0
  exit 1
fi

# ensure
[ "$dry" = 1 ] || [ "$(id -u)" = 0 ] || { report_unmet "rodar como root: rode com sudo"; exit 1; }
if installed; then say "fail2ban já instalado"
else
  u=$(unmet)
  if [ -n "$u" ]; then report_unmet "$u"; exit 1; fi
  say "fail2ban ausente: instala o pacote da distribuição (${PRETTY:-$ID $VER})"
  install_pkg
  [ "$dry" = 1 ] || installed || die "o pacote foi instalado, mas fail2ban-client ou fail2ban-server não estão no PATH"
fi
write_ssh_jail
start_f2b
[ "$dry" = 1 ] && { echo "dry-run: nada foi alterado"; exit 0; }
say "fail2ban ativo com a jail do SSH (portas $(ssh_ports))"
exit 0
