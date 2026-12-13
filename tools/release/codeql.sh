#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Análise manual com CodeQL (go-security-extended) dos módulos go/ e go/sensor, antes de uma release.
# FORA da CI (tools/ci/ci.sh): o CodeQL é gratuito para análise manual de código com licença OSI, como
# este (AGPL-3.0-only e Apache-2.0); rodar em CI só é gratuito com o repositório no GitHub.com, ou com GitHub Advanced
# Security pago.
#
#   tools/release/codeql.sh            dois modos: padrão (entrada remota) e local (arquivo, flag, ambiente)
#
# Variáveis: CODEQL_HOME (pasta do bundle; sem ela, usa o codeql do PATH),
# CODEQL_THREADS (2), CODEQL_RAM em MiB (3072). Os bancos ficam numa pasta temporária, apagada ao sair.
# O SARIF vai para .ci/codeql/. O modo padrão bloqueia: sai com 1 se houver achado fora de
# tools/release/codeql-accepted.json (ou aceite vencido). O modo local é só relatório, por regra e arquivo.
set -euo pipefail

ROOT=$(git rev-parse --show-toplevel)
if [ -n "${CODEQL_HOME:-}" ]; then CQ="$CODEQL_HOME/codeql"; else CQ=$(command -v codeql || true); fi
THREADS=${CODEQL_THREADS:-2}
RAM=${CODEQL_RAM:-3072}
OUT="$ROOT/.ci/codeql"
MODELS="$ROOT/tools/release/codeql-models"
export GOTOOLCHAIN="${CI_GOTOOLCHAIN:-go1.27.5+auto}"

[ -n "$CQ" ] && [ -x "$CQ" ] || { echo "codeql não encontrado: defina CODEQL_HOME com a pasta do bundle" >&2; exit 2; }
TMP=$(mktemp -d "${TMPDIR:-/tmp}/possessio-codeql.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$OUT"

failed=0
GATE="$ROOT/tools/release/codeql-gate.ts"
# Pacote de regras Go fixado na versão exata (sem faixa): o CLI instalado é o 2.27.2, e as go-queries 1.6.15 e 1.6.16
# (feitas para o CLI 2.27.5 e 2.27.6, go-all 9.x) não carregam nele: o analyze falha com "Invalid data extension file".
# A 1.6.14 (CLI 2.27.4, go-all 8.1.0) é a mais nova que carrega, e a suíte go-security-extended dela tem as mesmas 37
# queries da 1.6.16. Ao atualizar o CLI, suba esta versão junto.
GO_QUERIES="codeql/go-queries@1.6.14"
"$CQ" pack download "$GO_QUERIES" >"$TMP/pack.log" 2>&1 || { tail -5 "$TMP/pack.log" >&2; exit 2; }
for m in go go/sensor; do
  n=${m//\//_}
  echo "== banco de $m"
  nice -n 19 "$CQ" database create "$TMP/db-$n" --language=go --source-root "$ROOT/$m" \
    --threads="$THREADS" --ram="$RAM" --extractor-option go.extract_tests=true --overwrite >"$TMP/create-$n.log" 2>&1 \
    || { tail -20 "$TMP/create-$n.log" >&2; exit 2; }
  for mode in remote local; do
    sarif="$OUT/$n-$mode.sarif"
    args=()
    # --rerun: o banco guarda o resultado do modo anterior, e sem ele o threat model novo não é reavaliado.
    [ "$mode" = local ] && args=(--threat-model local --rerun)
    echo "== análise de $m (modo $mode)"
    nice -n 19 "$CQ" database analyze "$TMP/db-$n" "$GO_QUERIES:codeql-suites/go-security-extended.qls" \
      ${args[@]+"${args[@]}"} --additional-packs "$MODELS" --model-packs possessio/go-models \
      --threads="$THREADS" --ram="$RAM" --format=sarif-latest --output="$sarif" >"$TMP/analyze-$n-$mode.log" 2>&1 \
      || { tail -20 "$TMP/analyze-$n-$mode.log" >&2; exit 2; }
    if [ "$mode" = remote ]; then
      echo "   portão (aceites em tools/release/codeql-accepted.json) -> ${sarif#"$ROOT/"}"
      bun "$GATE" gate "$ROOT" "$m" "$sarif" || failed=1
    else
      echo "   só relatório -> ${sarif#"$ROOT/"}"
      bun "$GATE" report "$m" "$sarif"
    fi
  done
done
if [ "$failed" -ne 0 ]; then echo "CodeQL: modo padrão com achado fora dos aceites"; exit 1; fi
echo "CodeQL: modo padrão sem achado novo; modo local só relatório"
