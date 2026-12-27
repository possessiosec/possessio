#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Pacote da ponte do suporte remoto para a release (S-0069, BK-RSUP14):
#   dist/possessio-remote-support-<versão>.tar.gz   ponte linux amd64 e arm64, unidade systemd, SHA256SUMS
#   dist/possessio-remote-support-install.sh        o instalador que confere a assinatura antes de instalar
# A release assina os dois com cosign (sign-blob --bundle), como o possessio-stack. A console os põe, junto com o
# install.json da instância, no pacote de uso único que o admin baixa.
#   deploy/remote-support/bundle.sh --version 0.4.0 --out dist
set -euo pipefail
version="" out=dist
while [ $# -gt 0 ]; do
  case "$1" in
    --version) version=${2:-}; shift ;;
    --out) out=${2:-}; shift ;;
    *) echo "bundle: argumento desconhecido: $1" >&2; exit 2 ;;
  esac
  shift
done
case "$version" in ""|*[!A-Za-z0-9._-]*) echo "bundle: --version inválida" >&2; exit 2 ;; esac
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
top="possessio-remote-support-$version"
mkdir -p "$work/$top" "$out"
for a in amd64 arm64; do
  (cd "$root/go" && CGO_ENABLED=0 GOOS=linux GOARCH=$a go build -trimpath -ldflags=-buildid= \
    -o "$work/$top/possessio-support-bridge-linux-$a" ./cmd/possessio-support-bridge)
done
cp "$root/deploy/remote-support/possessio-support-bridge.service" "$work/$top/"
(cd "$work/$top" && sha256sum possessio-support-bridge-linux-* possessio-support-bridge.service > SHA256SUMS)
# tar reprodutível: dono, data e ordem fixos.
if grep -q GNU <<<"$(tar --version 2>/dev/null)"; then
  tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 -C "$work" -czf "$out/$top.tar.gz" "$top"
else # bsdtar (estação de trabalho): mesmo conteúdo, sem a garantia de bytes idênticos
  # sem ._* (AppleDouble) nem xattrs do macOS: o instalador recusa entradas fora do diretório do pacote.
  COPYFILE_DISABLE=1 tar --uid 0 --gid 0 --no-xattrs --no-mac-metadata -C "$work" -czf "$out/$top.tar.gz" "$top"
fi
install -m 0755 "$root/deploy/remote-support/install.sh" "$out/possessio-remote-support-install.sh"
echo "$out/$top.tar.gz"
