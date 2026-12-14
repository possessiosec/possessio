#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Fails when a phrase of tools/ci/public-text.txt appears in the tracked tree: the public text describes the product as
# it is, with no decision history, decision dates, authors or internal cards.
# Usage: tools/ci/public-text.sh [tree-ish] [exclude-file]
#   tree-ish      what to scan (default: the working tree's tracked files)
#   exclude-file  git pathspecs, one per line, of paths that are not published (lines starting with # are skipped)
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
list=tools/ci/public-text.txt
pattern=$(grep -vE '^(#|$)' "$list" | paste -sd'|' -)
specs=(":(exclude)$list" ":(exclude)tools/ci/public-text.sh")
if [ -n "${2:-}" ]; then
  while IFS= read -r p; do
    case "$p" in ''|'#'*) continue ;; esac
    specs+=(":(exclude)$p")
  done < "$2"
fi
if [ -n "${1:-}" ]; then
  hits=$(git grep -nIiE "$pattern" "$1" -- . "${specs[@]}" || true)
else
  hits=$(git grep -nIiE "$pattern" -- . "${specs[@]}" || true)
fi
if [ -n "$hits" ]; then
  printf '%s\n' "$hits" | head -50
  echo "public-text: decision history, author or internal card in the public tree (tools/ci/public-text.txt)" >&2
  exit 1
fi
echo "public-text: ok"
