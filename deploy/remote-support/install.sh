#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Instalador da ponte do suporte remoto (S-0069, BK-RSUP14). Vem no pacote que um admin baixa UMA vez da console
# (link de uso único). Confere a ASSINATURA cosign do pacote da release antes de instalar (o mesmo esquema das
# releases e do possessio-install.sh), confere o SHA256SUMS por dentro, instala o binário e o token de instalação
# desta instância (install.json, 0600) e liga o serviço. Assinatura que não confere: nada é instalado.
#
#   tar -xf possessio-remote-support.tar && cd possessio-remote-support
#   cosign verify-blob --bundle possessio-remote-support-install.sh.sigstore.json \
#     --certificate-identity-regexp '<identidade do CI>' --certificate-oidc-issuer <emissor> possessio-remote-support-install.sh
#   sudo sh possessio-remote-support-install.sh --identity '<identidade do CI>' --issuer <emissor>
#   sudo sh possessio-remote-support-install.sh --key lab-cosign.pub     # rede isolada, chave fixada
#   ... --no-start  (não liga o serviço)   --cosign /caminho/cosign   --console-group <gid ou grupo>
#
# Pela console (instalação padrão): roda a cópia do root que veio no pacote assinado da pilha
# (/opt/possessio/current/remote-support) e só o token vem do download (--token). Sem --identity e --issuer, valem os do
# host.env; um --identity ou --issuer diferente do host.env é recusado, para a console não escolher em quem confiar.
#   sudo sh /opt/possessio/current/remote-support/possessio-remote-support-install.sh --token possessio-remote-support/install.json
# Sem identidade no host.env nem na linha de comando, vale a chave fixada do servidor: POSSESSIO_UPDATE_KEY do update.env
# ou a que o comando de entrada guardou ao instalar com --key.
#   ... --upgrade   só troca o binário de uma ponte já instalada, com a mesma conferência (update.sh, BK-RSUP20): o token e
#                   a unidade ficam, e uma ponte parada ou desligada continua assim
set -eu
if [ "$(id -u)" = 0 ]; then PATH="/usr/local/sbin:/usr/local/bin:$PATH"; export PATH; fi
COSIGN_VERSION=v2.6.5
COSIGN_SHA256_AMD64=c3b4f5410e608af03a5eb0aaac84a4313d8da131248e08ff1759ac70c79d1644
COSIGN_SHA256_ARM64=426193b4c5da4d4d643e822f48fe0cc8a476ca1782a272704831f5a0cef716d7
SBIN=${POSSESSIO_SUPPORT_SBIN:-/usr/local/sbin}
ETC=${POSSESSIO_SUPPORT_ETC:-/etc/possessio-support}
UNITS=${POSSESSIO_SUPPORT_UNITS:-/etc/systemd/system} SYSTEMD_RUN=${POSSESSIO_SUPPORT_SYSTEMD_RUN:-/run/systemd/system} # testes

upgrade=0 token="" key="" identity="${POSSESSIO_SIGNER_IDENTITY:-}" issuer="${POSSESSIO_SIGNER_ISSUER:-}" cosign="" start=1 group=65532   # conta da console no contêiner (compose de produção)
while [ $# -gt 0 ]; do
  case "$1" in
    --key) key=${2:-}; shift ;;
    --identity) identity=${2:-}; shift ;;
    --issuer) issuer=${2:-}; shift ;;
    --cosign) cosign=${2:-}; shift ;;
    --console-group) group=${2:-}; shift ;;
    --token) token=${2:-}; shift ;;
    --no-start) start=0 ;;
    --upgrade) upgrade=1 ;;
    -h|--help) sed -n '5,26p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "possessio-remote-support: argumento desconhecido: $1" >&2; exit 2 ;;
  esac
  shift
done
say() { printf '%s\n' "possessio-remote-support: $*"; }
die() { printf '%s\n' "possessio-remote-support: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "rode como root (sudo)"
case "$group" in ""|*[!0-9]*) gid=$(getent group "$group" | cut -d: -f3 || true); [ -n "$gid" ] || die "grupo $group não existe neste servidor (--console-group)" ;; *) gid=$group ;; esac
[ "$(uname -s)" = Linux ] || die "só Linux"
case "$(uname -m)" in x86_64|amd64) arch=amd64; sum=$COSIGN_SHA256_AMD64 ;; aarch64|arm64) arch=arm64; sum=$COSIGN_SHA256_ARM64 ;;
  *) die "CPU $(uname -m) sem binário da ponte (só amd64 e arm64)" ;; esac
command -v sha256sum >/dev/null || die "falta sha256sum (coreutils)"
here=$(cd "$(dirname "$0")" && pwd)
if [ "$upgrade" = 1 ]; then
  [ -x "$SBIN/possessio-support-bridge" ] && [ -f "$ETC/install.json" ] || die "--upgrade: a ponte não está instalada neste servidor"
else
  token=${token:-$here/install.json}
  [ -f "$token" ] || die "falta install.json: baixe o pacote pelo link da console"
fi
# A identidade em que se confia é a do host.env, gravada na instalação; a console só repete a mesma.
HOST_ENV=${POSSESSIO_HOST_ENV:-/etc/possessio/host.env}
hv() { [ -f "${2:-$HOST_ENV}" ] && sed -n "s/^$1=//p" "${2:-$HOST_ENV}" | tail -1 || true; }
h=$(hv POSSESSIO_SIGNER_IDENTITY)
if [ -n "$h" ]; then [ -z "$identity" ] && identity=$h; [ "$identity" = "$h" ] || die "--identity diferente do POSSESSIO_SIGNER_IDENTITY de $HOST_ENV: recusado"; fi
h=$(hv POSSESSIO_SIGNER_ISSUER)
if [ -n "$h" ]; then [ -z "$issuer" ] && issuer=$h; [ "$issuer" = "$h" ] || die "--issuer diferente do POSSESSIO_SIGNER_ISSUER de $HOST_ENV: recusado"; fi
if [ -z "$key$identity" ]; then
  key=$(hv POSSESSIO_UPDATE_KEY "${POSSESSIO_UPDATE_ENV:-/etc/possessio/update.env}")
  k=${POSSESSIO_INSTALL_KEY:-/etc/possessio-install-key.pub}
  if [ -z "$key" ] && [ -f "$k" ]; then key=$k; fi
fi
pkg=
for f in "$here"/possessio-remote-support-*.tar.gz; do [ -f "$f" ] && pkg=$f; done
[ -n "$pkg" ] && [ -f "$pkg" ] || die "pacote possessio-remote-support-<versão>.tar.gz não encontrado"
[ -f "$pkg.sigstore.json" ] || die "assinatura $pkg.sigstore.json não encontrada: sem assinatura nada é instalado"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/possessio-remote-support.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM
# Uma leitura só: o que é conferido é o que é extraído (a pasta de origem pode ser de outro usuário).
if ! { cp "$pkg" "$tmp/pkg.tar.gz" && cp "$pkg.sigstore.json" "$tmp/pkg.sigstore.json" && mkdir "$tmp/x"; }; then die "cópia do pacote falhou"; fi
sig=$tmp/pkg.sigstore.json pkg=$tmp/pkg.tar.gz

# 1. cosign fixado: versão e SHA-256 por CPU; um cosign já instalado só vale se for a mesma versão.
if [ -z "$cosign" ]; then
  if command -v cosign >/dev/null 2>&1 && [ "$(cosign version 2>/dev/null | sed -n 's/^GitVersion:[[:space:]]*//p' | head -1)" = "$COSIGN_VERSION" ]; then
    cosign=$(command -v cosign)
  else
    command -v curl >/dev/null 2>&1 || die "falta curl para baixar o cosign $COSIGN_VERSION (ou passe --cosign)"
    say "baixando o cosign $COSIGN_VERSION ($arch)"
    curl -fsSL --proto =https --tlsv1.2 -o "$tmp/cosign" "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign-linux-$arch"
    [ "$(sha256sum "$tmp/cosign" | cut -d' ' -f1)" = "$sum" ] || die "SHA-256 do cosign não confere: download recusado"
    chmod 0755 "$tmp/cosign"; cosign="$tmp/cosign"
  fi
fi

# 2. A assinatura do pacote: keyless pela identidade do CI, ou chave fixada em rede isolada (sem log de transparência).
if [ -n "$key" ]; then
  [ -f "$key" ] || die "chave $key não encontrada"
  "$cosign" verify-blob --key "$key" --bundle "$sig" --insecure-ignore-tlog=true "$pkg" >/dev/null 2>"$tmp/verify.err" \
    || { cat "$tmp/verify.err" >&2; die "ASSINATURA DO PACOTE INVÁLIDA para a chave $key: nada foi instalado"; }
  say "assinatura do pacote conferida pela chave fixada $key"
else
  [ -n "$identity" ] && [ -n "$issuer" ] || die "informe --identity e --issuer (identidade do CI que assina a release) ou --key"
  "$cosign" verify-blob --certificate-identity-regexp "$identity" --certificate-oidc-issuer "$issuer" --bundle "$sig" "$pkg" \
    >/dev/null 2>"$tmp/verify.err" || { cat "$tmp/verify.err" >&2; die "ASSINATURA DO PACOTE INVÁLIDA: nada foi instalado"; }
  say "assinatura do pacote conferida (keyless, $identity)"
fi

# 3. Extrai num diretório novo e confere o SHA256SUMS por dentro.
top=$(tar -tzf "$pkg" | head -1 | cut -d/ -f1)
case "$top" in possessio-remote-support-*) ;; *) die "pacote com estrutura inesperada" ;; esac
tar -tzf "$pkg" | grep -Eq '(^/|(^|/)\.\.(/|$))' && die "pacote com caminho absoluto ou ..: recusado"
tar -xzf "$pkg" -C "$tmp/x" --no-same-owner
(cd "$tmp/x/$top" && sha256sum -c --quiet SHA256SUMS) || die "SHA256SUMS interno não confere: nada foi instalado"
[ -f "$tmp/x/$top/possessio-support-bridge-linux-$arch" ] || die "pacote sem a ponte para $arch"

# 4. Instala a ponte e o token desta instância.
if [ "$upgrade" = 1 ]; then
  if cmp -s "$tmp/x/$top/possessio-support-bridge-linux-$arch" "$SBIN/possessio-support-bridge"; then say "ponte já na versão do pacote"; exit 0; fi
  b=$SBIN/possessio-support-bridge
  rm -f "$b.new" "$b.old" # nomes fixos na pasta do root: nada plantado é seguido
  if ! { install -m 0755 "$tmp/x/$top/possessio-support-bridge-linux-$arch" "$b.new" && cp -p "$b" "$b.old"; }; then die "--upgrade: cópia falhou; a ponte de antes fica"; fi
  mv -f "$b.new" "$b" || die "--upgrade: troca falhou; a ponte de antes fica"
  if command -v systemctl >/dev/null 2>&1 && [ -d "$SYSTEMD_RUN" ] && ! systemctl try-restart possessio-support-bridge.service; then
    # A nova não subiu: volta a de antes, que subia, e o serviço com ela (parado continua parado).
    mv -f "$b.old" "$b" && systemctl try-restart possessio-support-bridge.service
    die "a ponte de $top não reiniciou: a de antes voltou (systemctl status possessio-support-bridge)"
  fi
  rm -f "$b.old"
  say "ponte atualizada em $SBIN/possessio-support-bridge ($top)"
  exit 0
fi
install -d -m 0755 "$SBIN"
install -m 0755 "$tmp/x/$top/possessio-support-bridge-linux-$arch" "$SBIN/possessio-support-bridge"
install -d -m 0700 "$ETC"
install -m 0600 "$token" "$ETC/install.json"
rm -f "$token" # o token não fica na pasta de quem baixou
iid=$(sed -n 's/.*"iid":"\([^"]*\)".*/\1/p' "$ETC/install.json")
say "ponte instalada em $SBIN/possessio-support-bridge; instalação $iid"
if [ "$start" = 1 ] && command -v systemctl >/dev/null 2>&1 && [ -d "$SYSTEMD_RUN" ]; then
  sed -e "s#@SBIN@#$SBIN#g" -e "s#@GID@#$gid#g" -e "s#@ETC@#$ETC#g" "$tmp/x/$top/possessio-support-bridge.service" \
    > "$UNITS/possessio-support-bridge.service"
  systemctl daemon-reload
  systemctl enable --now possessio-support-bridge.service
  say "serviço possessio-support-bridge ligado; nada fica aberto até um administrador ligar o suporte remoto na console"
else
  say "serviço não ligado (--no-start ou sem systemd): rode $SBIN/possessio-support-bridge -install $ETC/install.json"
fi
found=0
for d in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do [ -x "$d/cloudflared" ] && found=1; done
[ "$found" = 1 ] || say "AVISO: sem cloudflared neste servidor, e o túnel da sessão depende dele. Instale o pacote oficial da Cloudflare, ou use -tunnel edge (docs/remote-support.md)"
