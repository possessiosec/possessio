#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# A lane go não roda quando só mudam caminhos de "go-except" em tools/ci/lanes.txt. Este teste confere que nenhum
# código Go aponta para esses diretórios (caminho relativo com .. ou filepath.Join("..", ..., "<dir>")): se
# apontar, o caminho sai da lista, e a lane volta a rodar com ele.
#   bash tools/ci/test/go-reads.test.sh [raiz]
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=${1:-$(cd "$here/../../.." && pwd)}
dirs=$(awk '$1 == "go-except" { for (i = 2; i <= NF; i++) print $i }' "$here/../lanes.txt" | sed -n 's#^\([A-Za-z0-9_.-]*\)/\*$#\1#p')
[ -n "$dirs" ] || { echo "go-reads: lanes.txt sem linha go-except com diretórios"; exit 1; }
alt=$(printf '%s\n' $dirs | paste -sd'|' -)
hits=$(grep -rnE --include='*.go' "(\.\./)+($alt)(/|\")|\"\.\.\",[[:space:]]*(\"\.\.\",[[:space:]]*)*\"($alt)\"" "$root/go" 2>/dev/null || true)
if [ -n "$hits" ]; then
  echo "go-reads: código Go lê um diretório que a lane go ignora (tire-o de go-except em lanes.txt):"
  echo "$hits" | sed 's/^/    /'
  exit 1
fi
# o próprio filtro: mudança fora da lista aciona go; só dentro dela, não
eval "$(sed -n '/^lanes_for() (/,/^)$/p' "$here/../ci.sh")"
CI_DIR="$here/.." ALL_LANES="" ALWAYS_LANES="policy"
export CI_DIR
check() { # $1 = arquivos, $2 = sim/não
  local got; got=$(printf '%s\n' $1 | CI_DIR="$here/.." ALWAYS_LANES=policy lanes_for | grep -cx go)
  if [ "$2" = sim ] && [ "$got" = 0 ]; then echo "go-reads: '$1' devia acionar go"; exit 1; fi
  if [ "$2" = nao ] && [ "$got" != 0 ]; then echo "go-reads: '$1' não devia acionar go"; exit 1; fi
}
check "spec/conformance/clauses.json" sim
check "deploy/envoy/envoy.yaml" sim
check "java/guard/src/test/resources/x.json" sim
check "docs/ci.md README.md web/src/a.ts" nao
echo "go-reads: ok ($(printf '%s\n' $dirs | wc -l | tr -d ' ') diretórios conferidos)"
