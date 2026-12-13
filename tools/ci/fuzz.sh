#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Lane curta de fuzz (S-0020, BK-EX45, BK-EX46): cada alvo de tools/ci/fuzz-targets.txt roda por --time
# (padrão 30s). Qualquer crash bloqueia e a entrada que o provocou vai para --out. Um func Fuzz* que não esteja
# na lista, ou um alvo listado sem função, também bloqueia: nenhum parser sai do fuzz sem decisão. O corpus
# semente (testdata/fuzz) já roda como regressão em todo `go test` da lane go. Compatível com bash 3.2.
#
#   tools/ci/fuzz.sh [--time 30s] [--targets FILE] [--out DIR]
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=${FUZZ_ROOT:-$(git rev-parse --show-toplevel)}
time=30s; targets="$here/fuzz-targets.txt"; out="${TMPDIR:-/tmp}/possessio-fuzz"
while [ $# -gt 0 ]; do
  case $1 in
    --time) time=$2; shift ;;
    --targets) targets=$2; shift ;;
    --out) out=$2; shift ;;
    *) echo "opção desconhecida: $1" >&2; exit 2 ;;
  esac; shift
done
mkdir -p "$out"
status=0

# Alvos declarados × funções no código, nos dois sentidos.
listed=$(grep -v '^[[:space:]]*\(#\|$\)' "$targets" | awk '{print $1"/"$2" "$3}' | sort)
found=$(cd "$root" && grep -rEo --include='*_test.go' '^func Fuzz[A-Za-z0-9_]*' go 2>/dev/null \
  | sed -E 's#^(.*)/[^/]+_test\.go:func (Fuzz[A-Za-z0-9_]*)$#\1 \2#' | sort -u)
missing=$(comm -13 <(echo "$listed") <(echo "$found") | sed '/^$/d')
stale=$(comm -23 <(echo "$listed") <(echo "$found") | sed '/^$/d')
if [ -n "$missing" ]; then echo "✘ alvos Fuzz* fora de $(basename "$targets"):"; echo "$missing" | sed 's/^/    /'; status=1; fi
if [ -n "$stale" ]; then echo "✘ alvos listados sem função:"; echo "$stale" | sed 's/^/    /'; status=1; fi

ran=0
while read -r mod pkg target; do
  case $mod in ''|'#'*) continue ;; esac
  ran=$((ran + 1))
  printf '▶ %s %s (%s)\n' "$mod/$pkg" "$target" "$time"
  log="$out/$target.log"
  if (cd "$root/$mod" && go test -run '^$' -fuzz "^$target\$" -fuzztime "$time" -parallel "${FUZZ_PARALLEL:-4}" "./$pkg/") > "$log" 2>&1; then
    # Ausência não é sucesso: alvo atrás de build tag, pacote sem arquivo de teste ou nome que não casa saem com
    # código 0 sem fuzzar nada. Só vale quem mostrou o fuzzer rodando.
    if ! grep -q '^fuzz: elapsed:' "$log" || grep -qE 'no test files|no fuzz tests to fuzz|no tests to run' "$log"; then
      status=1
      echo "✘ $target não rodou (build tag, sem arquivo de teste ou nome errado):"
      tail -3 "$log" | sed 's/^/    /'
      continue
    fi
    tail -1 "$log"
  else
    status=1
    echo "✘ $target achou falha (achado bloqueante):"
    grep -E -- '--- FAIL|panic|Failing input|fuzz_test.go|\.go:[0-9]+' "$log" | head -20 | sed 's/^/    /'
    crash="$root/$mod/$pkg/testdata/fuzz/$target"
    if [ -d "$crash" ]; then
      mkdir -p "$out/$target"
      # Só o que o fuzzer acabou de gravar: o corpus versionado não é achado.
      for f in "$crash"/*; do
        [ -f "$f" ] || continue
        if ! (cd "$root" && git ls-files --error-unmatch "${f#"$root"/}" >/dev/null 2>&1); then cp "$f" "$out/$target/"; fi
      done
      echo "    entrada em $out/$target/ (rode go test -run '$target/<arquivo>' para reproduzir)"
    fi
  fi
done < "$targets"
if [ "$ran" -eq 0 ]; then echo "✘ nenhum alvo de fuzz na lista: lane sem evidência"; status=1; fi
exit $status
