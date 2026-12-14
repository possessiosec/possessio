#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Funções comuns dos scripts de deploy/hardening (bash 3.2: sem arrays associativos, sem mapfile).

HARDENING_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
REPO_ROOT=$(cd "$HARDENING_DIR/../.." && pwd)
DIGEST_RE='@sha256:[0-9a-f]{64}'
# shellcheck disable=SC2034 # usado por quem faz source
ZERO_DIGEST='sha256:0000000000000000000000000000000000000000000000000000000000000000'

h_err() { printf '%s\n' "$*" >&2; }

# h_tool <nome>: binário fixado da CI (${POSSESSIO_CI_TOOLS}) quando existir, senão o do PATH.
h_tool() {
  # Sem HOME (unidade systemd do sistema, no boot) não há cache da CI: vale o PATH. Com set -u, $HOME solto derrubava
  # o start.sh no boot ("cosign ausente") antes de desselar o Vault local.
  local dir=${POSSESSIO_CI_TOOLS:-${HOME:+$HOME/.cache/possessio-ci/bin}}
  if [ -n "$dir" ] && [ -x "$dir/$1" ]; then
    printf '%s\n' "$dir/$1"
  elif command -v "$1" >/dev/null 2>&1; then
    command -v "$1"
  else
    return 1
  fi
}

# h_tool_version <binário> <subcomando de versão>: x.y.z (sem o v), pelo próprio binário ou por `go version -m`.
h_tool_version() {
  local v
  v=$("$1" "$2" 2>/dev/null | grep -Eio '^[[:space:]]*(git)?version[: ]+v?[0-9]+\.[0-9]+\.[0-9]+' | head -1 | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+')
  if [ -z "$v" ] && command -v go >/dev/null 2>&1; then
    v=$(go version -m "$1" 2>/dev/null | awk '$1 == "mod" { print $3; exit }' | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
  fi
  printf '%s\n' "$v"
}

# h_check_version <binário> <VARIAVEL do versions.env> <subcomando>: recusa versão diferente da fixada.
h_check_version() {
  local file=${POSSESSIO_VERSIONS_ENV:-$REPO_ROOT/tools/ci/versions.env} want got
  if [ ! -f "$file" ]; then
    h_err "aviso: $file ausente; versão de $(basename "$1") não conferida"
    return 0
  fi
  want=$(sed -n "s/^$2=v\{0,1\}//p" "$file" | head -1)
  [ -n "$want" ] || { h_err "aviso: $2 não está em $file"; return 0; }
  got=$(h_tool_version "$1" "$3")
  if [ "$got" != "$want" ]; then
    h_err "recusado: $(basename "$1") $got, mas $2=$want em $file"
    return 1
  fi
}

# h_has_digest <ref>
h_has_digest() { printf '%s' "$1" | grep -Eq "$DIGEST_RE\$"; }

# h_normalize <ref>: nome canônico do registro (docker.io/library/x para x).
h_normalize() {
  local r=$1 first
  first=${r%%/*}
  if [ "$first" = "$r" ]; then
    r="docker.io/library/$r"
  else
    case "$first" in
      *.*|*:*|localhost) ;;
      *) r="docker.io/$r" ;;
    esac
  fi
  printf '%s\n' "$r"
}

# h_json_str <texto>: string JSON com aspas.
h_json_str() {
  printf '"%s"' "$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr -d '\000-\037')"
}
