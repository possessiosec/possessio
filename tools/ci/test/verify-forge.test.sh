#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Só exercita o agregador da CI com evidências sintéticas, sem rede.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
verify="$here/../verify-forge.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
count=0
accept() { bash "$verify" "$@" || { echo "Deveria aceitar: $*" >&2; exit 1; }; count=$((count+1)); }
reject() { if bash "$verify" "$@" 2>"$work/err"; then echo "Deveria recusar: $*" >&2; exit 1; fi; count=$((count+1)); }
receipt="$work/summary.tsv"
reject summary go "$receipt"
: > "$receipt"
reject summary go "$receipt"
printf 'go\tpass\t0\t\n' > "$receipt"
reject summary go "$receipt"   # lane go sem dizer quantos testes passaram
printf 'policy\tpass\t0\t\n' > "$receipt"
accept summary policy "$receipt"
reject summary swift "$receipt"
printf 'go\tpass\t0\t\ngo\tpass\t0\t\n' > "$receipt"
reject summary go "$receipt"
printf 'go\tskip\t0\tsem ferramenta\n' > "$receipt"
reject summary go "$receipt"
printf 'go\tfail\t1\t\n' > "$receipt"
reject summary go "$receipt"
printf 'go\tpass\t?\t\n' > "$receipt"
reject summary go "$receipt"
# lane verde que não verificou nada não é evidência
printf 'rust\tpass\t0\trust/ ausente (spike arquivado): nada a verificar; \n' > "$receipt"
reject summary rust "$receipt"
printf 'go\tpass\t3\tgo: 10 testes passaram, 0 pulados (aceitos em go-skips.txt); \n' > "$receipt"
accept summary go "$receipt"
printf 'go\tpass\t3\tgo: 0 testes passaram, 0 pulados (aceitos em go-skips.txt); \n' > "$receipt"
reject summary go "$receipt"
printf 'web\tpass\t3\t\n' > "$receipt"
reject summary web "$receipt"
printf 'web\tpass\t3\tweb: 61 testes passaram; \n' > "$receipt"
accept summary web "$receipt"
printf 'go\tpass\t3\tgo: 10 testes passaram, 0 pulados (aceitos em go-skips.txt); govulncheck pulado (declarado); \n' > "$receipt"
reject summary go "$receipt"
printf 'hardening\tpass\t3\tsem java: Envoy gerado pela CLI não conferido\n' > "$receipt"
reject summary hardening "$receipt"

jobs='{"plan":{"result":"success","outputs":{"linux":"[\"policy\",\"go\"]","macos":"false"}},"lane":{"result":"success"},"swift":{"result":"skipped"},"codeql":{"result":"success"}}'
printf '%s\n' "$jobs" | accept jobs pull_request
count=$((count+1))
printf '%s\n' "$jobs" | jq '.codeql.result = "skipped"' | accept jobs merge_group
count=$((count+1))
printf '%s\n' "$jobs" | jq '.plan.outputs.macos = "true" | .swift.result = "success"' | accept jobs push
count=$((count+1))
mut() { printf '%s\n' "$jobs" | jq "$1" | reject jobs "${2:-pull_request}"; count=$((count+1)); }
mut '.lane.result = "skipped"'
mut '.plan.result = "failure"'
mut '.plan.outputs.linux = "[]"'
mut '.plan.outputs.linux = "not-json"'
mut 'del(.plan.outputs.macos)'
mut '.plan.outputs.macos = "true"'
mut '.codeql.result = "skipped"'
mut 'del(.codeql)'
mut '.lane.result = "cancelled"'
mut '.' merge_group
printf '{}\n' | reject jobs push
count=$((count+1))
printf '' | reject jobs push
count=$((count+1))
echo "verify-forge.test.sh: $count casos aprovados"
