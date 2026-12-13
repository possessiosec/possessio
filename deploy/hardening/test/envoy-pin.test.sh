#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-H24, ST-743: o Envoy fixado em todo lugar está no piso da linha 1.36 com a correção do libbrotlidec
# (CVE-2026-111497, Brotli2Shell, corrigido na 1.36.12), e nenhuma configuração liga filtro decompressor.
. "$(dirname "$0")/lib.sh"
h_sandbox
cd "$H_ROOT" || exit 2
PISO=1.36.12

# ver_ge <a> <b>: a >= b, com três componentes numéricos.
ver_ge() {
  awk -v a="$1" -v b="$2" 'BEGIN { split(a, x, "."); split(b, y, ".");
    for (i = 1; i <= 3; i++) { if (x[i] + 0 > y[i] + 0) exit 0; if (x[i] + 0 < y[i] + 0) exit 1 } exit 0 }'
}

arquivos="deploy/hardening/images.lock deploy/hardening/compose/compose.production.yaml deploy/hardening/k8s/base/envoy.yaml
deploy/lab/compose.yaml deploy/lab/bench/compose.yaml deploy/lab/legacy/compose.yaml deploy/lab/l7/lib.sh
deploy/lab/l7/validate.sh deploy/waf/smoke.sh tools/edge/validate.sh"
achou=0
for f in $arquivos; do
  [ -f "$f" ] || { h_failed "$f existe"; continue; }
  # Referência envoyproxy/envoy:<tag> e, no images.lock, a coluna de tag da linha do envoy.
  vers=$( { grep -oE 'envoyproxy/envoy:(distroless-)?v[0-9]+\.[0-9]+(\.[0-9]+|-latest)' "$f";
            awk '$2 == "envoyproxy/envoy" { print "envoyproxy/envoy:" $3 }' "$f"; } \
          | sed -E 's#.*:(distroless-)?v##' | sort -u)
  for v in $vers; do
    achou=$((achou + 1))
    case "$v" in *-latest) h_failed "$f: Envoy $v sem versão fixa (piso $PISO)"; continue ;; esac
    if ver_ge "$v" "$PISO"; then h_pass "$f: Envoy $v >= $PISO"; else h_failed "$f: Envoy $v abaixo de $PISO (CVE-2026-111497)"; fi
  done
done
[ "$achou" -gt 0 ] && h_pass "referências do Envoy encontradas ($achou)" || h_failed "nenhuma referência do Envoy encontrada"

# Nenhum filtro decompressor na borda: o corpo comprimido não é aberto pelo Envoy (o WAF e o gate recusam o que não
# inspecionam).
dec=$(grep -rlE 'envoy\.filters\.http\.decompressor|extensions\.compression\.(brotli|gzip|zstd)\.decompressor' deploy go tools 2>/dev/null \
      | grep -v '/test/' || true)
[ -z "$dec" ] && h_pass "nenhuma configuração com filtro decompressor" || h_failed "filtro decompressor configurado" "$dec"

h_cleanup
printf '%s: %d/%d\n' "$(basename "$0")" $((H_COUNT - H_FAILS)) "$H_COUNT"
[ "$H_FAILS" -eq 0 ]
