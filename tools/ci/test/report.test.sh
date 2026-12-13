#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Teste do relatório da fila (tools/ci/report.ts): lane esperada que não aparece no summary (rodada morta no meio)
# reprova o relatório, e status desconhecido também. Offline.
#   bash tools/ci/test/report.test.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
fails=0; passes=0
ok()  { passes=$((passes+1)); echo "  ok: $1"; }
bad() { fails=$((fails+1)); echo "  FALHOU: $1"; }
command -v bun >/dev/null 2>&1 || { echo "report.test.sh: sem bun, nada a testar"; exit 0; }

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
report() { # $1 = saída; o resto vai para o report.ts
  local out=$1; shift
  bun "$here/../report.ts" "$@" --branch b --branch-sha 0000000000 --base main --base-sha 1111111111 --tree 2222222222 \
    --started 2026-12-02T00:00:00Z --out "$out" >/dev/null 2>&1
  bun -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).result)' "$out"
}

printf 'policy\tpass\t1\t\ngo\tpass\t9\tgo: 9 testes passaram\n' > "$work/base.tsv"
printf 'policy\tpass\t1\t\ngo\tpass\t9\tgo: 9 testes passaram\nfuzz\tpass\t5\t\n' > "$work/full.tsv"

r=$(report "$work/r1.json" --summary "base=$work/full.tsv" --expect "base=policy,go,fuzz,")
[ "$r" = pass ] && ok "todas as lanes esperadas passaram: pass" || bad "esperado pass, veio $r"

r=$(report "$work/r2.json" --summary "base=$work/base.tsv" --expect "base=policy,go,fuzz,hardening")
[ "$r" = fail ] && ok "rodada morta antes de fuzz e hardening: fail" || bad "lane ausente passou: $r"
grep -q '"lane": "hardening"' "$work/r2.json" && grep -q 'não executada' "$work/r2.json" \
  && ok "lane ausente aparece no relatório como não executada" || bad "lane ausente não aparece no relatório"

r=$(report "$work/r3.json" --summary "base=$work/full.tsv" --summary "branch=$work/nao-existe.tsv")
[ "$r" = fail ] && ok "rodada sem summary: fail" || bad "rodada sem summary passou: $r"

printf 'policy\tpass\t1\t\ngo\t\t9\t\n' > "$work/trunc.tsv"
r=$(report "$work/r4.json" --summary "base=$work/trunc.tsv")
[ "$r" = fail ] && ok "status vazio (linha truncada): fail" || bad "status vazio passou: $r"

printf 'policy\tpass\t1\t\ngo\tskip\t0\tsem go\n' > "$work/skip.tsv"
r=$(report "$work/r5.json" --summary "base=$work/skip.tsv" --expect "base=policy,go")
[ "$r" = pass ] && ok "skip registrado continua aceito pelo relatório (o modo estrito decide antes)" || bad "skip reprovou: $r"

if grep -q '"host"' "$work/r1.json"; then bad "relatório grava o host da máquina"; else ok "relatório sem host nem IP da máquina"; fi

echo "report.test.sh: $passes/$((passes+fails))"
[ "$fails" = 0 ]
