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
#   ... --no-start  (não liga o serviço)   --cosign /caminho/cosign   --console-group possessio
set -eu
if [ "$(id -u)" = 0 ]; then PATH="/usr/local/sbin:/usr/local/bin:$PATH"; export PATH; fi
COSIGN_VERSION=v2.6.5
COSIGN_SHA256_AMD64=c3b4f5410e608af03a5eb0aaac84a4313d8da131248e08ff1759ac70c79d1644
COSIGN_SHA256_ARM64=426193b4c5da4d4d643e822f48fe0cc8a476ca1782a272704831f5a0cef716d7
SBIN=${POSSESSIO_SUPPORT_SBIN:-/usr/local/sbin}
ETC=${POSSESSIO_SUPPORT_ETC:-/etc/possessio-support}

key="" identity="${POSSESSIO_SIGNER_IDENTITY:-}" issuer="${POSSESSIO_SIGNER_ISSUER:-}" cosign="" start=1 group=possessio
while [ $# -gt 0 ]; do
  case "$1" in
    --key) key=${2:-}; shift ;;
    --identity) identity=${2:-}; shift ;;
    --issuer) issuer=${2:-}; shift ;;
    --cosign) cosign=${2:-}; shift ;;
    --console-group) group=${2:-}; shift ;;
    --no-start) start=0 ;;
    -h|--help) sed -n '5,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "possessio-remote-support: argumento desconhecido: $1" >&2; exit 2 ;;
  esac
  shift
done
say() { printf '%s\n' "possessio-remote-support: $*"; }
die() { printf '%s\n' "possessio-remote-support: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "rode como root (sudo)"
[ "$(uname -s)" = Linux ] || die "só Linux"
case "$(uname -m)" in x86_64|amd64) arch=amd64; sum=$COSIGN_SHA256_AMD64 ;; aarch64|arm64) arch=arm64; sum=$COSIGN_SHA256_ARM64 ;;
  *) die "CPU $(uname -m) sem binário da ponte (só amd64 e arm64)" ;; esac
command -v sha256sum >/dev/null || die "falta sha256sum (coreutils)"
here=$(cd "$(dirname "$0")" && pwd)
[ -f "$here/install.json" ] || die "falta install.json: baixe o pacote pelo link da console"
pkg=
for f in "$here"/possessio-remote-support-*.tar.gz; do [ -f "$f" ] && pkg=$f; done
[ -n "$pkg" ] && [ -f "$pkg" ] || die "pacote possessio-remote-support-<versão>.tar.gz não encontrado"
[ -f "$pkg.sigstore.json" ] || die "assinatura $pkg.sigstore.json não encontrada: sem assinatura nada é instalado"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/possessio-remote-support.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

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
  "$cosign" verify-blob --key "$key" --bundle "$pkg.sigstore.json" --insecure-ignore-tlog=true "$pkg" >/dev/null 2>"$tmp/verify.err" \
    || { cat "$tmp/verify.err" >&2; die "ASSINATURA DO PACOTE INVÁLIDA para a chave $key: nada foi instalado"; }
  say "assinatura do pacote conferida pela chave fixada $key"
else
  [ -n "$identity" ] && [ -n "$issuer" ] || die "informe --identity e --issuer (identidade do CI que assina a release) ou --key"
  "$cosign" verify-blob --certificate-identity-regexp "$identity" --certificate-oidc-issuer "$issuer" --bundle "$pkg.sigstore.json" "$pkg" \
    >/dev/null 2>"$tmp/verify.err" || { cat "$tmp/verify.err" >&2; die "ASSINATURA DO PACOTE INVÁLIDA: nada foi instalado"; }
  say "assinatura do pacote conferida (keyless, $identity)"
fi

# 3. Extrai num diretório novo e confere o SHA256SUMS por dentro.
top=$(tar -tzf "$pkg" | head -1 | cut -d/ -f1)
case "$top" in possessio-remote-support-*) ;; *) die "pacote com estrutura inesperada" ;; esac
tar -tzf "$pkg" | grep -Eq '(^/|(^|/)\.\.(/|$))' && die "pacote com caminho absoluto ou ..: recusado"
tar -xzf "$pkg" -C "$tmp" --no-same-owner
(cd "$tmp/$top" && sha256sum -c --quiet SHA256SUMS) || die "SHA256SUMS interno não confere: nada foi instalado"
[ -f "$tmp/$top/possessio-support-bridge-linux-$arch" ] || die "pacote sem a ponte para $arch"

# 4. Instala a ponte e o token desta instância.
install -d -m 0755 "$SBIN"
install -m 0755 "$tmp/$top/possessio-support-bridge-linux-$arch" "$SBIN/possessio-support-bridge"
install -d -m 0700 "$ETC"
install -m 0600 "$here/install.json" "$ETC/install.json"
iid=$(sed -n 's/.*"iid":"\([^"]*\)".*/\1/p' "$ETC/install.json")
say "ponte instalada em $SBIN/possessio-support-bridge; instalação $iid"
if [ "$start" = 1 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  gid=$(getent group "$group" | cut -d: -f3 || true)
  sed -e "s#@SBIN@#$SBIN#g" -e "s#@GID@#${gid:-}#g" -e "s#@ETC@#$ETC#g" "$tmp/$top/possessio-support-bridge.service" \
    > /etc/systemd/system/possessio-support-bridge.service
  systemctl daemon-reload
  systemctl enable --now possessio-support-bridge.service
  say "serviço possessio-support-bridge ligado"
else
  say "serviço não ligado (--no-start ou sem systemd): rode $SBIN/possessio-support-bridge -install $ETC/install.json"
fi
