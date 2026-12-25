#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-EX72, ST-1221: a prova da troca recusa o que não conhece, reprova sem a imagem nova, e o job que abre as imagens
# novas não escreve nem tem segredo. A prova com imagens de verdade roda no workflow advisory-components.
. "$(dirname "$0")/lib.sh"
h_sandbox
S="$H_DIR/component-swap.sh"
D1=sha256:1111111111111111111111111111111111111111111111111111111111111111
D2=sha256:2222222222222222222222222222222222222222222222222222222222222222
printf 'vault hashicorp/vault 1.21.1 %s\n' "$D1" >"$H_TMP/old"
printf 'vault hashicorp/vault 1.21.2 %s\n' "$D2" >"$H_TMP/new"

h_run "$S"; h_expect "sem argumentos é erro de uso" 2 "uso:"
h_run "$S" nginx "$H_TMP/old" "$H_TMP/new"; h_expect "componente fora da tabela é recusado" 2 "desconhecido"
h_run "$S" vault "$H_TMP/nada" "$H_TMP/new"; h_expect "lock ausente é recusado" 2 "não encontrado"

# docker que não acha a imagem nova
mkdir -p "$H_TMP/bin"
printf '#!/bin/sh\n[ "$1" = pull ] && { echo "manifest unknown" >&2; exit 1; }\nexit 0\n' >"$H_TMP/bin/docker"
chmod +x "$H_TMP/bin/docker"
PATH="$H_TMP/bin:$PATH" h_run "$S" vault "$H_TMP/old" "$H_TMP/new"; h_expect "imagem nova que não existe reprova a troca" 1 "não propor"
h_run "$S" vault "$H_TMP/new" "$H_TMP/new"; h_expect "nada mudou: nada a provar" 0 "sem mudança"

# Todo componente da tabela do vigia tem prova.
for c in $(sed -n 's/^\t{Name: "\([a-z-]*\)".*/\1/p' "$H_ROOT/go/advisory/components.go"); do
  [ "$c" = cosign ] && continue
  if grep -Eq "^  ([a-z|-]*\|)?$c(\|[a-z|-]*)?\)" "$S"; then h_pass "$c tem prova"; else h_failed "$c tem prova"; fi
done

W="$H_ROOT/.github/workflows/advisory-components.yml"
job=$(awk '/^  swap:/{f=1;next} f&&/^  [a-z]+:/{f=0} f' "$W")
case "$job" in *permissions:*|*secrets.*|*github.token*|*GH_TOKEN*) h_failed "job que abre as imagens não tem permissão nem segredo" ;; *component-swap.sh*) h_pass "job que abre as imagens não tem permissão nem segredo" ;; *) h_failed "job da prova existe" ;; esac
case "$job" in *"cache: false"*) h_pass "job que abre as imagens não usa cache do Go" ;; *) h_failed "job que abre as imagens não usa cache do Go" ;; esac
grep -Eq '^permissions:$' "$W" && [ "$(grep -c 'contents: write' "$W")" = 0 ] && h_pass "workflow não escreve no repositório" || h_failed "workflow não escreve no repositório"
h_done
