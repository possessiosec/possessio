#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Validação positiva de evidência da CI do forge. Ausência não é sucesso.
set -euo pipefail

fail() { printf 'ci: %s\n' "$*" >&2; exit 1; }

case "${1:-}" in
  summary)
    [ "$#" -eq 3 ] || fail 'uso: verify-forge.sh summary LANE SUMMARY'
    [ -s "$3" ] || fail "resumo ausente ou vazio para $2"
    awk -F '\t' -v lane="$2" '
      NR != 1 || NF != 4 || $1 != lane || $2 != "pass" || $3 !~ /^[0-9]+$/ { bad=1 }
      # checagem que não rodou não é checagem que passou: lane pulada, scanner pulado, Envoy da CLI sem conferir
      $4 ~ /nada a verificar|skip:|pulado \(declarado\)|sem java/ { bad=1 }
      # lanes de teste precisam dizer quantos testes passaram (zero é ausência)
      lane ~ /^(go|web|rn|jvm|flutter|swift)$/ && $4 !~ /(^|[ :])[1-9][0-9]* testes passaram/ { bad=1 }
      END { exit (NR != 1 || bad) }
    ' "$3" || fail "resumo não comprova execução bem-sucedida de $2"
    ;;
  jobs)
    [ "$#" -eq 2 ] || fail 'uso: verify-forge.sh jobs EVENTO < needs.json'
    case "$2" in
      merge_group) codeql=skipped ;;
      pull_request|push|schedule|workflow_dispatch) codeql=success ;;
      *) fail "evento não previsto: $2" ;;
    esac
    jq -es --arg codeql "$codeql" '
      length == 1 and (.[0] |
        type == "object" and
        keys == ["codeql","lane","plan","swift"] and
        .plan.result == "success" and
        ((.plan.outputs.linux | fromjson) |
          type == "array" and length > 0 and all(.[]; type == "string" and length > 0)) and
        .lane.result == "success" and
        (.plan.outputs.macos as $macos |
          if $macos == "true" then .swift.result == "success"
          elif $macos == "false" then .swift.result == "skipped"
          else false end) and
        .codeql.result == $codeql
      )
    ' >/dev/null || fail 'plano ou jobs sem evidência esperada; confira os resultados acima'
    ;;
  *) fail 'uso: verify-forge.sh {summary|jobs} ...' ;;
esac
