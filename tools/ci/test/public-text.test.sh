#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Testes do public-text.sh num repositório git descartável, sem rede.
#   bash tools/ci/test/public-text.test.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
fails=0; n=0
expect() { # $1 = código de saída esperado, $2 = nome, resto = args do public-text.sh
  local want=$1 name=$2; shift 2; n=$((n+1))
  (cd "$work/repo" && bash tools/ci/public-text.sh "$@" >"$work/out" 2>&1); local rc=$?
  if [ "$rc" != "$want" ]; then
    fails=$((fails+1)); echo "  FALHOU: $name (saída $rc, esperada $want)"; sed 's/^/    /' "$work/out"
  fi
}
r="$work/repo"
mkdir -p "$r/tools/ci" "$r/docs" "$r/lab"
cp "$here/../public-text.sh" "$r/tools/ci/public-text.sh"
printf '# frases\nfrase-vetada-xq\n' > "$r/tools/ci/public-text.txt"
printf 'texto do produto\n' > "$r/docs/a.md"
g() { git -C "$r" -c user.name=t -c user.email=t@t -c commit.gpgsign=false "$@" >/dev/null; }
g init -q; g add -A; g commit -q -m limpo
expect 0 "árvore de trabalho limpa"
expect 0 "tree-ish limpo" HEAD
printf 'por frase-vetada-xq\n' > "$r/lab/b.sh"
g add -A; g commit -q -m sujo
expect 1 "frase na árvore de trabalho"
expect 1 "frase no tree-ish" HEAD
expect 0 "tree-ish anterior, limpo" HEAD~1
printf 'lab/b.sh\n' > "$work/excl.txt"
expect 0 "caminho excluído" HEAD "$work/excl.txt"
# tree-ish que o git não resolve: antes o erro fatal do git grep era engolido e a saída era "ok"
expect 2 "tree-ish inválido" nao-existe
expect 2 "tree-ish inválido com exclusões" nao-existe "$work/excl.txt"
if [ "$fails" -gt 0 ]; then echo "public-text.test: $fails de $n falharam"; exit 1; fi
echo "public-text.test: $n ok"
