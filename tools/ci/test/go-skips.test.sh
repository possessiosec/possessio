#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Testes do go-skips.ts com evidências sintéticas, sem go nem rede.
#   bash tools/ci/test/go-skips.test.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
gs="$here/../go-skips.ts"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
fails=0; n=0
expect() { # $1 = 0|1, $2 = nome, resto = args
  local want=$1 name=$2; shift 2; n=$((n+1))
  (cd "$work/mod" && bun "$gs" check "$@" >"$work/out" 2>&1); local rc=$?
  if { [ "$want" = 0 ] && [ $rc != 0 ]; } || { [ "$want" = 1 ] && [ $rc = 0 ]; }; then
    fails=$((fails+1)); echo "  FALHOU: $name"; sed 's/^/    /' "$work/out"
  fi
}
mkdir -p "$work/mod/a" "$work/mod/b"
printf 'module ex.com/m\n' > "$work/mod/go.mod"
: > "$work/base.txt"; : > "$work/notes"
ev() { printf '{"Action":"%s","Package":"%s"%s}\n' "$1" "$2" "${3:+,\"Test\":\"$3\"}"; }
{ ev pass ex.com/m/a TestA; ev pass ex.com/m/a; } > "$work/ok.json"
expect 0 "teste que passou" "$work/base.txt" "$work/ok.json" "$work/notes"
{ ev pass ex.com/m/a TestA; ev pass ex.com/m/a; ev pass ex.com/m/b; } > "$work/nopass.json"
expect 1 "pacote que passou sem teste" "$work/base.txt" "$work/nopass.json" "$work/notes"
{ ev pass ex.com/m/a TestA; ev skip ex.com/m/a TestA/sub; ev pass ex.com/m/a; } > "$work/sub.json"
printf 'ex.com/m/a TestA # x\n' > "$work/base2.txt"
expect 1 "subteste pulado com só o pai aceito" "$work/base2.txt" "$work/sub.json" "$work/notes"
printf 'ex.com/m/a TestA/* # x\n' > "$work/base3.txt"
expect 0 "subteste pulado com TestA/* aceito" "$work/base3.txt" "$work/sub.json" "$work/notes"
{ ev pass ex.com/m/a TestA; ev pass ex.com/m/a FuzzX; ev pass ex.com/m/a; } > "$work/fz.json"
expect 1 "fuzz sem semente que passou" "$work/base.txt" "$work/fz.json" "$work/notes"
printf './a/a_test.go\n./a/tag_test.go\n' > "$work/tf.txt"
printf '{"Dir":"%s/a","TestGoFiles":["a_test.go"]}\n' "$work/mod" > "$work/gl.json"
cp "$work/gl.json" "$work/gd.json"
expect 1 "arquivo de teste fora do build" "$work/base.txt" "$work/ok.json" "$work/notes" "$work/tf.txt" "$work/gl.json" "$work/gd.json"
printf 'ex.com/m/a tag_test.go # x\n' > "$work/base4.txt"
expect 0 "arquivo fora do build aceito" "$work/base4.txt" "$work/ok.json" "$work/notes" "$work/tf.txt" "$work/gl.json" "$work/gd.json"
# módulo por link simbólico: o go list devolve o caminho lógico, o bun o físico (worktree da fila em /tmp no macOS)
ln -s "$work/mod" "$work/link"
printf './a/a_test.go\n' > "$work/tf2.txt"
printf '{"Dir":"%s/a","TestGoFiles":["a_test.go"]}\n' "$work/link" > "$work/gl2.json"
n=$((n+1))
(cd "$work/link" && bun "$gs" check "$work/base.txt" "$work/ok.json" "$work/notes" "$work/tf2.txt" "$work/gl2.json" "$work/gl2.json" >"$work/out" 2>&1) \
  || { fails=$((fails+1)); echo "  FALHOU: módulo por link simbólico"; sed 's/^/    /' "$work/out"; }
echo "go-skips.test.sh: $((n-fails)) de $n ok"
[ "$fails" -eq 0 ]
