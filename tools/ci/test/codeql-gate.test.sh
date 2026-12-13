#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Teste do portão de SARIF do CodeQL (tools/release/codeql-gate.ts) no modo do Actions: caminhos relativos à raiz
# (módulo ".") e corte em severidade média. SARIF vazio passa; achado médio fora dos aceites reprova; achado baixo
# fica abaixo do corte; achado médio aceito passa. Offline.
#   bash tools/ci/test/codeql-gate.test.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
# O merge-check roda a CI da main a partir de uma cópia só de tools/ci (sem tools/release): o portão é procurado na
# árvore em teste (diretório atual), e só depois ao lado deste script.
root=$(git rev-parse --show-toplevel 2>/dev/null || true)
gate="$root/tools/release/codeql-gate.ts"
[ -f "$gate" ] || gate="$here/../../release/codeql-gate.ts"
[ -f "$gate" ] || { echo "codeql-gate.test.sh: tools/release/codeql-gate.ts não encontrado"; exit 1; }
fails=0; passes=0
ok()  { passes=$((passes+1)); echo "  ok: $1"; }
bad() { fails=$((fails+1)); echo "  FALHOU: $1"; }
command -v bun >/dev/null 2>&1 || { echo "codeql-gate.test.sh: sem bun, nada a testar"; exit 0; }

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
mkdir -p "$work/repo/go/x"
printf 'package x\n\nfunc F() { danger() }\n' > "$work/repo/go/x/f.go"
echo '{"entries":[]}' > "$work/none.json"

sarif() { # $1 = saída, $2 = security-severity da regra ("" sem a propriedade), $3 = nível do resultado
  local props=""; [ -n "$2" ] && props=",\"properties\":{\"security-severity\":\"$2\"}"
  cat > "$1" <<JSON
{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"CodeQL","rules":[{"id":"go/teste"$props}]}},
 "results":[{"ruleId":"go/teste","level":"$3","message":{"text":"achado de teste"},
  "locations":[{"physicalLocation":{"artifactLocation":{"uri":"go/x/f.go"},"region":{"startLine":3}}}]}]}]}
JSON
}
run() { CODEQL_ACCEPTED="$2" bun "$gate" gate "$work/repo" . "$1" --min-severity medium >"$work/out" 2>&1; echo $?; }

echo '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"CodeQL","rules":[]}},"results":[]}]}' > "$work/vazio.sarif"
[ "$(run "$work/vazio.sarif" "$work/none.json")" = 0 ] && ok "SARIF vazio passa" || bad "SARIF vazio reprovou"

sarif "$work/medio.sarif" 5.0 warning
[ "$(run "$work/medio.sarif" "$work/none.json")" = 1 ] && ok "achado médio fora dos aceites reprova" || bad "achado médio passou"

sarif "$work/sem-sev.sarif" "" error
[ "$(run "$work/sem-sev.sarif" "$work/none.json")" = 1 ] && ok "achado sem security-severity e nível error reprova" || bad "error sem severidade passou"

sarif "$work/baixo.sarif" 2.0 note
[ "$(run "$work/baixo.sarif" "$work/none.json")" = 0 ] && ok "achado baixo fica abaixo do corte" || bad "achado baixo reprovou"

kid=$(bun -e 'const c=require("node:crypto");console.log(c.createHash("sha256").update(["codeql","go/teste","go/x/f.go","funcF(){danger()}"].join("\0")).digest("hex").slice(0,24))') # mesma fórmula de id() no portão
printf '{"entries":[{"id":"%s","tool":"codeql","rule":"go/teste","file":"go/x/f.go","reason":"teste","approved_by":"t","approved_at":"2026-12-01","expires":"2999-01-01"}]}\n' "$kid" > "$work/aceito.json"
[ "$(run "$work/medio.sarif" "$work/aceito.json")" = 0 ] && ok "achado médio aceito no baseline passa" || bad "achado aceito reprovou"

echo "codeql-gate.test.sh: $passes/$((passes+fails))"
[ "$fails" = 0 ]
