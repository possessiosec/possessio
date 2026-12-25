#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Põe o shellcheck de tools/ci/versions.env à frente do PATH da CI. O do runner muda com a imagem (0.9 no Ubuntu
# 24.04, 0.11 no 26.04) e as versões discordam em avisos (SC2015): a lane passava aqui e reprovava lá, e a release
# da v0.1.29 parou nisso. Baixa o pacote linux.x86_64 da release oficial e confere o sha256 fixado antes de extrair.
# Fora da CI (ou em outro SO) só confere a versão e avisa.
# Uso: tools/ci/shellcheck-pin.sh [DESTINO] instala em DESTINO (padrão: $RUNNER_TEMP/shellcheck) e escreve no $GITHUB_PATH
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=/dev/null
. "$here/versions.env"
want=${SHELLCHECK_VERSION#v}
have_v() { "$1" --version 2>/dev/null | awk '$1=="version:"{print $2}'; }
if [ "${GITHUB_ACTIONS:-}" != true ] || [ "$(uname -sm)" != "Linux x86_64" ]; then
  got=$(command -v shellcheck >/dev/null 2>&1 && have_v shellcheck || true)
  [ "$got" = "$want" ] || echo "shellcheck-pin: aqui é ${got:-ausente}, a CI usa $want" >&2
  exit 0
fi
dest=${1:-${RUNNER_TEMP:?}/shellcheck}
mkdir -p "$dest"
pkg="shellcheck-v$want.linux.x86_64.tar.xz"
curl -fsSL --proto '=https' --tlsv1.2 -o "$dest/$pkg" "https://github.com/koalaman/shellcheck/releases/download/v$want/$pkg"
echo "$SHELLCHECK_SHA256_LINUX_X86_64  $dest/$pkg" | sha256sum -c --quiet -
tar -xJf "$dest/$pkg" -C "$dest" --strip-components=1 "shellcheck-v$want/shellcheck"
rm -f "$dest/$pkg"
got=$(have_v "$dest/shellcheck")
[ "$got" = "$want" ] || { echo "shellcheck-pin: o pacote diz $got, não $want" >&2; exit 1; }
[ -z "${GITHUB_PATH:-}" ] || echo "$dest" >> "$GITHUB_PATH"
echo "shellcheck-pin: $got em $dest"
