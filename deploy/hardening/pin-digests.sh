#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# BK-H21, BK-H23: resolve tag → digest no lockfile deploy/hardening/images.lock e aplica o lock nos arquivos.
# Precisa de rede para resolver (crane digest; sem crane, docker buildx imagetools inspect). Bash 3.2.
#
#   deploy/hardening/pin-digests.sh                       # resolve todas as linhas e reescreve o lock
#   deploy/hardening/pin-digests.sh --check               # só confere: 1 se alguma tag andou (deriva)
#   deploy/hardening/pin-digests.sh --rewrite ARQ...      # troca imagem:tag[@sha256:x] por imagem:tag@<lock>
#   deploy/hardening/pin-digests.sh --verify-format       # sem rede: toda linha tem digest válido
#   --lock ARQ                                            # outro lockfile
#
# Formato do lock: "<nome> <imagem sem tag> <tag> <sha256:...|->", comentários com #. Falha não reescreve o lock.
set -u
. "$(dirname "$0")/lib/common.sh"

lock="$HARDENING_DIR/images.lock"
mode=resolve
files=()
while [ $# -gt 0 ]; do
  case "$1" in
    --lock) lock=${2:-}; shift ;;
    --check) mode=check ;;
    --rewrite) mode=rewrite ;;
    --verify-format) mode=format ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) files+=("$1") ;;
  esac
  shift
done
[ -f "$lock" ] || { h_err "recusado: lock $lock não encontrado"; exit 1; }

resolve() {
  local ref=$1 d tool
  if tool=$(h_tool crane); then
    d=$("$tool" digest "$ref" 2>/dev/null)
  elif command -v docker >/dev/null 2>&1; then
    d=$(docker buildx imagetools inspect "$ref" 2>/dev/null | awk '/^Digest:/ { print $2; exit }')
  else
    h_err "recusado: nem crane nem docker buildx para resolver $ref"
    return 1
  fi
  printf '%s' "$d" | grep -Eq '^sha256:[0-9a-f]{64}$' || { h_err "recusado: $ref não resolve para um digest"; return 1; }
  printf '%s\n' "$d"
}

valid_line() { # nome imagem tag digest
  [ $# -eq 4 ] || return 1
  case "$2" in *@*) return 1 ;; esac
  printf '%s' "$4" | grep -Eq '^sha256:[0-9a-f]{64}$'
}

case "$mode" in
  format)
    bad=0
    while IFS= read -r line || [ -n "$line" ]; do
      case "$line" in ''|'#'*) continue ;; esac
      # shellcheck disable=SC2086
      valid_line $line || { echo "recusado: linha sem digest válido: $line"; bad=1; }
    done <"$lock"
    [ "$bad" = 0 ] && echo "pin-digests: $lock ok"
    exit "$bad" ;;

  rewrite)
    [ ${#files[@]} -gt 0 ] || { h_err "uso: --rewrite ARQ..."; exit 1; }
    for f in "${files[@]}"; do
      [ -f "$f" ] || { h_err "recusado: $f não encontrado"; exit 1; }
      tmp="$f.pin.$$"
      cp "$f" "$tmp"
      while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in ''|'#'*) continue ;; esac
        # shellcheck disable=SC2086
        set -- $line
        valid_line "$@" || { h_err "recusado: linha do lock sem digest: $line"; rm -f "$tmp"; exit 1; }
        img=$(printf '%s' "$2" | sed 's/[.[\*^$/]/\\&/g')
        tag=$(printf '%s' "$3" | sed 's/[.[\*^$/]/\\&/g')
        sed -E "s#(^|[[:space:]\"'=-])$img:$tag(@sha256:[0-9a-f]{64})?([[:space:]\"'}]|\$)#\\1$2:$3@$4\\3#g" "$tmp" >"$tmp.n" && mv "$tmp.n" "$tmp"
      done <"$lock"
      if cmp -s "$f" "$tmp"; then rm -f "$tmp"; else mv "$tmp" "$f"; echo "pin-digests: $f atualizado"; fi
    done
    exit 0 ;;
esac

out="$lock.new.$$"
trap 'rm -f "$out"' EXIT
: >"$out"
drift=0
fail=0
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in ''|'#'*) printf '%s\n' "$line" >>"$out"; continue ;; esac
  # shellcheck disable=SC2086
  set -- $line
  [ $# -eq 4 ] || { h_err "recusado: linha malformada: $line"; fail=1; continue; }
  if ! d=$(resolve "$2:$3"); then
    echo "recusado: $2:$3 ($1) não resolve"
    fail=1
    continue
  fi
  if [ "$d" != "$4" ]; then
    drift=1
    echo "deriva: $1 $2:$3 ${4} -> $d"
  fi
  printf '%-14s %-44s %-22s %s\n' "$1" "$2" "$3" "$d" >>"$out"
done <"$lock"

[ "$fail" = 0 ] || { echo "pin-digests: falhou, $lock não foi alterado"; exit 1; }
if [ "$mode" = check ]; then
  [ "$drift" = 0 ] && { echo "pin-digests: sem deriva"; exit 0; }
  echo "pin-digests: tags andaram; rode pin-digests.sh e revise (BK-H23)"
  exit 1
fi
mv "$out" "$lock"
trap - EXIT
echo "pin-digests: $lock atualizado"
