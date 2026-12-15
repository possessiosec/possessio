#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Comando de entrada da instalação (S-0040, BK-CD68). Pequeno de propósito, para ser lido antes de rodar: baixa o
# pacote da release, instala o cosign fixado (SHA-256 conferido), VERIFICA A ASSINATURA do pacote e só então extrai
# e chama o assistente (deploy/container/wizard.sh). Nada baixado é executado sem verificação.
#
#   curl -fsSLO https://<release>/possessio-install.sh -O https://<release>/possessio-install.sh.sigstore.json
#   cosign verify-blob --bundle possessio-install.sh.sigstore.json --certificate-identity-regexp '<identidade do CI>' \
#        --certificate-oidc-issuer https://token.actions.githubusercontent.com possessio-install.sh
#   sudo sh possessio-install.sh --version 0.4.0 --release-url https://<release> \
#        --identity '<regex da identidade do CI>' --issuer https://token.actions.githubusercontent.com
#   sudo sh possessio-install.sh --bundle possessio-stack-0.4.0.tar.gz --key lab-cosign.pub   # laboratório; rede isolada ainda não suportada
#   ... -- --answers respostas.env                                                              # argumentos do assistente
#
# Baixe e confira a assinatura deste script antes de rodar (cosign verify-blob): ele roda como root. Nunca o encadeie direto num
# interpretador a partir do download: aí nada confere o próprio script. As perguntas do assistente leem do terminal.
set -eu
# sudo no RHEL e derivados (secure_path) não inclui /usr/local/bin, onde ficam cosign e docker-compose.
if [ "$(id -u)" = 0 ] && [ -z "${POSSESSIO_HOST_ROOT:-}" ]; then PATH="/usr/local/sbin:/usr/local/bin:$PATH"; export PATH; fi
COSIGN_VERSION=v2.6.5
COSIGN_SHA256_AMD64=c3b4f5410e608af03a5eb0aaac84a4313d8da131248e08ff1759ac70c79d1644
COSIGN_SHA256_ARM64=426193b4c5da4d4d643e822f48fe0cc8a476ca1782a272704831f5a0cef716d7
DEST=${POSSESSIO_INSTALL_DIR:-/opt/possessio/install}

version="" url="${POSSESSIO_RELEASE_URL:-}" bundle="" sig="" key="" identity="${POSSESSIO_SIGNER_IDENTITY:-}"
issuer="${POSSESSIO_SIGNER_ISSUER:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --version) version=${2:-}; shift ;;
    --release-url) url=${2:-}; shift ;;
    --bundle) bundle=${2:-}; shift ;;
    --sig) sig=${2:-}; shift ;;
    --key) key=${2:-}; shift ;;
    --identity) identity=${2:-}; shift ;;
    --issuer) issuer=${2:-}; shift ;;
    --) shift; break ;;
    -h|--help) sed -n '5,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "possessio-install: argumento desconhecido: $1 (argumentos do assistente vão depois de --)" >&2; exit 2 ;;
  esac
  shift
done
say() { printf '%s\n' "possessio-install: $*"; }
die() { printf '%s\n' "possessio-install: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "rode como root (sudo)"
[ "$(uname -s)" = Linux ] || die "só Linux"
case "$(uname -m)" in x86_64|amd64) arch=amd64; sum=$COSIGN_SHA256_AMD64 ;; aarch64|arm64) arch=arm64; sum=$COSIGN_SHA256_ARM64 ;;
  *) die "CPU $(uname -m) sem imagens da pilha (só amd64 e arm64); para servidores legados use os pacotes do possessio-sensor" ;; esac
command -v sha256sum >/dev/null || die "falta sha256sum (coreutils)"
command -v tar >/dev/null || die "falta tar"
fetch() { # fetch <url> <arquivo>: só HTTPS
  case "$1" in https://*) ;; *) die "só baixo por HTTPS: $1" ;; esac
  if command -v curl >/dev/null 2>&1; then curl -fsSL --proto =https --tlsv1.2 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then wget -q --https-only -O "$2" "$1"
  else die "falta curl ou wget"; fi
}
tmp=$(mktemp -d "${TMPDIR:-/tmp}/possessio-install.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM

# 1. O pacote e a assinatura (do servidor de release, ou arquivos locais em rede isolada).
if [ -z "$bundle" ]; then
  [ -n "$url" ] && [ -n "$version" ] || die "informe --version e --release-url (ou --bundle ARQ)"
  case "$version" in *[!A-Za-z0-9._-]*) die "--version inválida" ;; esac
  bundle="$tmp/possessio-stack-$version.tar.gz"
  say "baixando o pacote $version"
  fetch "${url%/}/possessio-stack-$version.tar.gz" "$bundle"
  fetch "${url%/}/possessio-stack-$version.tar.gz.sigstore.json" "$bundle.sigstore.json"
  sig="$bundle.sigstore.json"
fi
[ -f "$bundle" ] || die "pacote $bundle não encontrado"
[ -n "$sig" ] || sig="$bundle.sigstore.json"
[ -f "$sig" ] || die "assinatura $sig não encontrada: sem assinatura nada é instalado"

# 2. cosign fixado: versão e SHA-256 por CPU; um cosign já instalado só vale se for a mesma versão.
cosign=""
if command -v cosign >/dev/null 2>&1 && [ "$(cosign version 2>/dev/null | sed -n 's/^GitVersion:[[:space:]]*//p' | head -1)" = "$COSIGN_VERSION" ]; then
  cosign=$(command -v cosign)
else
  say "baixando o cosign $COSIGN_VERSION ($arch)"
  fetch "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign-linux-$arch" "$tmp/cosign"
  [ "$(sha256sum "$tmp/cosign" | cut -d' ' -f1)" = "$sum" ] || die "SHA-256 do cosign não confere: download recusado"
  chmod 0755 "$tmp/cosign"; cosign="$tmp/cosign"
fi

# 3. A assinatura do pacote: keyless pela identidade do CI, ou chave fixada em rede isolada (sem log de transparência).
if [ -n "$key" ]; then
  [ -f "$key" ] || die "chave $key não encontrada"
  "$cosign" verify-blob --key "$key" --bundle "$sig" --insecure-ignore-tlog=true "$bundle" >/dev/null 2>"$tmp/verify.err" \
    || { cat "$tmp/verify.err" >&2; die "ASSINATURA DO PACOTE INVÁLIDA para a chave $key: nada foi instalado"; }
  say "assinatura do pacote conferida pela chave fixada $key (rede isolada, sem log de transparência)"
else
  [ -n "$identity" ] && [ -n "$issuer" ] || die "informe --identity e --issuer (identidade do CI que assina a release) ou --key"
  "$cosign" verify-blob --certificate-identity-regexp "$identity" --certificate-oidc-issuer "$issuer" --bundle "$sig" "$bundle" \
    >/dev/null 2>"$tmp/verify.err" || { cat "$tmp/verify.err" >&2; die "ASSINATURA DO PACOTE INVÁLIDA: nada foi instalado"; }
  say "assinatura do pacote conferida (keyless, $identity)"
fi

# 4. Extrai num diretório novo, confere SHA256SUMS por dentro e entrega ao assistente.
top=$(tar -tzf "$bundle" | head -1 | cut -d/ -f1)
case "$top" in possessio-stack-*) ;; *) die "pacote com estrutura inesperada" ;; esac
tar -tzf "$bundle" | grep -Eq '(^/|(^|/)\.\.(/|$))' && die "pacote com caminho absoluto ou ..: recusado"
install -d -m 0755 "$DEST"
rm -rf "${DEST:?}/$top.new"
mkdir -p "$DEST/$top.new"
tar -xzf "$bundle" -C "$DEST/$top.new" --strip-components=1 --no-same-owner
(cd "$DEST/$top.new" && sha256sum -c --quiet SHA256SUMS) || die "SHA256SUMS interno não confere"
rm -rf "${DEST:?}/$top"; mv "$DEST/$top.new" "$DEST/$top"
[ -n "$key" ] && install -m 0644 "$key" /etc/possessio-install-key.pub 2>/dev/null || true
say "pacote verificado em $DEST/$top; iniciando o assistente"
case " $* " in *" --answers "*|*" --plain "*) ;; *) [ -t 1 ] || set -- --plain "$@" ;; esac
POSSESSIO_RELEASE_DIGEST="sha256:$(sha256sum "$bundle" | cut -d' ' -f1)"; export POSSESSIO_RELEASE_DIGEST
[ -n "$identity" ] && export POSSESSIO_SIGNER_IDENTITY="$identity"
[ -n "$issuer" ] && export POSSESSIO_SIGNER_ISSUER="$issuer"
exec sh "$DEST/$top/deploy/container/wizard.sh" "$@"
