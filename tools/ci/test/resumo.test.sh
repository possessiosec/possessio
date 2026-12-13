#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Teste do resumo de lane reprovada (show_failure em tools/ci/ci.sh): os bloqueios vêm primeiro e as linhas "ok ..."
# dos testes de shell, mesmo descrevendo recusas, não entram nos bloqueios. Só apresentação; offline.
#   bash tools/ci/test/resumo.test.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
fails=0; passes=0
ok()  { passes=$((passes+1)); echo "  ok: $1"; }
bad() { fails=$((fails+1)); echo "  FALHOU: $1"; }

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
fn="$work/show_failure.sh"
sed -n '/^show_failure()/,/^}/p' "$here/../ci.sh" > "$fn"
[ -s "$fn" ] || { echo "show_failure não encontrada em ci.sh"; exit 1; }

cat > "$work/log.txt" <<'LOG'
== k8s.test.sh
  ok    tag é recusada
  ok    egress envoy -> redis é recusado
  FALHA overlay com o Keycloak opcional renderiza
        código 1, esperado 0
  ok    Keycloak opcional endurecido
k8s.test.sh: 2/3
hardening: há falhas
LOG
out=$(bash -c "set -euo pipefail; . '$fn'; show_failure '$work/log.txt'" 2>&1)
block=$(printf '%s\n' "$out" | sed -n '/bloqueios:/,/fim do log:/p')

case $block in *"FALHA overlay com o Keycloak opcional renderiza"*) ok "FALHA aparece nos bloqueios" ;; *) bad "FALHA fora dos bloqueios" ;; esac
case $block in *"ok    tag é recusada"*|*"é recusado"*) bad "linha ok entrou nos bloqueios" ;; *) ok "linhas ok fora dos bloqueios" ;; esac
case $out in *"hardening: há falhas"*) ok "fim do log continua no resumo" ;; *) bad "fim do log sumiu" ;; esac

printf '  ok    tudo certo\nfeito\n' > "$work/limpo.txt"
out=$(bash -c "set -euo pipefail; . '$fn'; show_failure '$work/limpo.txt'" 2>&1)
case $out in *"bloqueios:"*) bad "bloco de bloqueios sem bloqueio" ;; *) ok "sem bloqueio, sem bloco" ;; esac

echo "resumo.test.sh: $passes/$((passes+fails))"
[ $fails -eq 0 ]
