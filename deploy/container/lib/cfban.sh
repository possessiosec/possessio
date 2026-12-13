# shellcheck shell=sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Partes comuns de ban.sh e cloudflare.sh (S-0052): o auxiliar possessio-cfban e a gravação de um token da Cloudflare.
# Quem inclui define HELPER, BUNDLE e die().

# O auxiliar vem da imagem da console fixada por digest no release.env (assinada pela release): nada baixado à parte.
install_helper() {
  [ -x "$HELPER" ] && return 0
  [ -n "${POSSESSIO_CFBAN:-}" ] && die "POSSESSIO_CFBAN=$HELPER não é executável"
  img=$(sed -n 's/^POSSESSIO_CONSOLE_IMAGE=//p' "$BUNDLE/release.env" 2>/dev/null | head -1)
  case "$img" in *@sha256:[0-9a-f]*) ;; *) die "sem POSSESSIO_CONSOLE_IMAGE com digest em $BUNDLE/release.env" ;; esac
  command -v docker >/dev/null 2>&1 || die "docker ausente: não dá para tirar o possessio-cfban da imagem da console"
  cid=$(docker create "$img") || die "docker create $img falhou"
  mkdir -p "$(dirname "$HELPER")" && docker cp "$cid:/possessio-cfban" "$HELPER.tmp"; rc=$?
  docker rm "$cid" >/dev/null 2>&1
  [ "$rc" = 0 ] || die "a imagem da console não tem /possessio-cfban"
  if ! { chown 0:0 "$HELPER.tmp" && chmod 0755 "$HELPER.tmp" && mv -f "$HELPER.tmp" "$HELPER"; }; then die "não consegui instalar $HELPER"; fi
  echo "possessio-cfban instalado em $HELPER (da imagem $img)"
}

# write_token ARQ: lê um token da entrada sem eco e grava ARQ (0600, root). O token nunca aparece em tela,
# argumento ou log (BK-BAN02).
write_token() {
  if ! { mkdir -p "$(dirname "$1")" && chmod 0700 "$(dirname "$1")"; }; then die "mkdir $(dirname "$1")"; fi
  if [ -t 0 ]; then printf 'token da Cloudflare (não aparece): ' >&2; trap 'stty echo' INT TERM; stty -echo; fi
  IFS= read -r t; rc=$?
  if [ -t 0 ]; then stty echo; echo >&2; fi
  [ "$rc" = 0 ] && [ -n "$t" ] || die "nada lido"
  printf '%s' "$t" | grep -Eqx '[A-Za-z0-9_-]{20,200}' || die "o token tem um formato inesperado; nada gravado"
  old=$(umask); umask 077
  if ! { printf '%s\n' "$t" >"$1.tmp" && chown 0:0 "$1.tmp" && chmod 0600 "$1.tmp" && mv -f "$1.tmp" "$1"; }; then die "não consegui gravar $1"; fi
  umask "$old"; t=""
  echo "token gravado em $1 (0600, root)"
}
