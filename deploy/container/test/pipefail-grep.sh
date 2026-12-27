#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Em script com pipefail ligado no próprio arquivo, `algo | grep -q` (ou -m, -L) falha à toa: o grep sai no primeiro
# casamento, quem escreve leva SIGPIPE e o pipeline sai 141. Use grep ... <<<"$saida" ou guarde a saída antes.
#   pipefail-grep.sh RAIZ...   lista cada linha proibida e sai 1; sem nenhuma, sai 0.
# Conta o pipefail só no começo de linha (set -o pipefail, set -euo pipefail); dentro de $( ... ) ele vale só ali.
status=0
for root in "$@"; do
  if git -C "$root" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    files=$(git -C "$root" ls-files -- '*.sh' '*.bash' | sed "s#^#$root/#")
  else
    files=$(find "$root" -type f \( -name '*.sh' -o -name '*.bash' \))
  fi
  for f in $files; do
    [ -f "$f" ] || continue
    grep -Eq '^[[:space:]]*set[[:space:]]+-[A-Za-z]*o[[:space:]]+pipefail' "$f" || continue
    hits=$(grep -nE '(^|[^|])\|[[:space:]]*grep([[:space:]]+-[A-Za-z]+)*[[:space:]]+-[A-Za-z]*[qmL]' "$f" | grep -Ev '^[0-9]+:[[:space:]]*#') || continue
    printf '%s\n' "$hits" | sed "s#^#pipefail-grep: $f:#" >&2
    status=1
  done
done
exit "$status"
