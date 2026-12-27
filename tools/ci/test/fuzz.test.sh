#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Testes do tools/ci/fuzz.sh (BK-EX45, BK-EX46), offline: um `go` falso no PATH faz o papel do fuzzer.
#   bash tools/ci/test/fuzz.test.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
fuzz="$here/../fuzz.sh"
fails=0; passes=0
ok()  { passes=$((passes+1)); echo "  ok: $1"; }
bad() { fails=$((fails+1)); echo "  FALHOU: $1"; }

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
mkdir -p "$work/root/go/server" "$work/bin" "$work/out"
cat > "$work/root/go/server/x_test.go" <<'GO'
package server
func FuzzAlpha(f *testing.F) {}
func FuzzBeta(f *testing.F) {}
GO
printf 'go server FuzzAlpha\ngo server FuzzBeta\n' > "$work/targets.txt"

# go falso: FUZZ_CRASH=<alvo> faz o alvo "achar" um crash e gravar a entrada em testdata/fuzz/<alvo>/.
cat > "$work/bin/go" <<'SH'
#!/usr/bin/env bash
target=""; time=""; pkg=""
while [ $# -gt 0 ]; do
  case $1 in -fuzz) target=${2#^}; target=${target%$}; shift ;; -fuzztime) time=$2; shift ;; ./*) pkg=${1#./}; pkg=${pkg%/} ;; esac; shift
done
echo "fake go: $target $time $pkg" >> "$FAKE_LOG"
if [ "${FUZZ_CRASH:-}" = "$target" ]; then
  mkdir -p "$pkg/testdata/fuzz/$target"; printf 'go test fuzz v1\nstring("boom")\n' > "$pkg/testdata/fuzz/$target/deadbeef"
  echo "--- FAIL: $target"; echo "    panic: boom"; exit 1
fi
if [ "${FUZZ_NOTHING:-}" = "$target" ]; then echo "testing: warning: no fuzz tests to fuzz"; echo "ok"; exit 0; fi
echo "fuzz: elapsed: 0s, gathering baseline coverage: 0/3 completed"; echo "ok"; exit 0
SH
chmod +x "$work/bin/go"
export FAKE_LOG="$work/fake.log"
# run [VAR=valor...] ARGS...: roda o fuzz.sh com as variáveis só nesta chamada (VAR=x run deixaria VAR posta no sh).
run() { local e=(); while [ $# -gt 0 ] && [[ $1 == [A-Za-z_]*=* ]]; do e+=("$1"); shift; done; env ${e[@]+"${e[@]}"} PATH="$work/bin:$PATH" FUZZ_ROOT="$work/root" bash "$fuzz" --targets "$work/targets.txt" --out "$work/out" "$@" > "$work/run.log" 2>&1; }

: > "$FAKE_LOG"
if run --time 2s; then ok "todos os alvos limpos passam"; else bad "alvos limpos falharam: $(cat "$work/run.log")"; fi
if [ "$(grep -c 'fake go' "$FAKE_LOG")" = 2 ] && grep -q 'FuzzAlpha 2s server' "$FAKE_LOG" && grep -q 'FuzzBeta 2s server' "$FAKE_LOG"; then
  ok "cada alvo roda com o tempo pedido"; else bad "alvos/tempo errados: $(cat "$FAKE_LOG")"; fi

if run FUZZ_CRASH=FuzzBeta --time 1s; then bad "crash não bloqueou"; else ok "crash bloqueia a lane"; fi
if [ -f "$work/out/FuzzBeta/deadbeef" ]; then ok "entrada do crash guardada no relatório"; else bad "entrada do crash não foi copiada"; fi
if grep -q 'FuzzBeta' "$work/run.log" && grep -q 'boom' "$work/run.log"; then ok "log mostra o alvo e o pânico"; else bad "log sem o pânico"; fi
rm -rf "$work/root/go/server/testdata"

printf 'func FuzzGamma(f *testing.F) {}\n' >> "$work/root/go/server/x_test.go"
if run --time 1s; then bad "alvo fora da lista passou"; else ok "alvo Fuzz* fora de targets.txt bloqueia"; fi
grep -q 'FuzzGamma' "$work/run.log" && ok "alvo esquecido é nomeado" || bad "alvo esquecido não aparece no log"

printf 'go server FuzzAlpha\ngo server FuzzBeta\ngo server FuzzGamma\ngo server FuzzSumiu\n' > "$work/targets.txt"
if run --time 1s; then bad "alvo listado que não existe passou"; else ok "alvo listado sem função bloqueia"; fi

printf 'go server FuzzAlpha\ngo server FuzzBeta\ngo server FuzzGamma\n' > "$work/targets.txt"
if run FUZZ_NOTHING=FuzzBeta --time 1s; then bad "alvo que não fuzzou nada passou"; else ok "alvo sem execução (build tag, nome errado) bloqueia"; fi
grep -q 'FuzzBeta não rodou' "$work/run.log" && ok "alvo sem execução é nomeado" || bad "alvo sem execução não aparece no log"

rm -f "$work/root/go/server/x_test.go"; printf '# vazio\n' > "$work/targets.txt"
if run --time 1s; then bad "lista vazia de alvos passou"; else ok "lista vazia de alvos bloqueia"; fi

echo "fuzz.sh: $passes ok, $fails falhas"
[ "$fails" -eq 0 ]
