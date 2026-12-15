#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-H31, critério 4 do hardening §4: políticas do Tetragon geradas, nomeadas, filtradas por componente e em monitor.
. "$(dirname "$0")/lib.sh"
h_sandbox
T="$H_DIR/tetragon"

h_run "$T/generate.sh" "$H_TMP/gen"; h_expect "gerador roda" 0
if diff -r "$H_TMP/gen/monitor" "$T/monitor" >/dev/null && diff -r "$H_TMP/gen/enforce" "$T/enforce" >/dev/null \
   && diff -r "$H_TMP/gen/standalone" "$T/standalone" >/dev/null && diff -r "$H_TMP/gen/optional" "$T/optional" >/dev/null; then
  h_pass "YAML versionado igual ao gerado"
else
  h_failed "YAML versionado igual ao gerado" "$(diff -r "$H_TMP/gen" "$T" | head -20)"
fi
n=0
for f in "$T"/monitor/*.yaml "$T"/enforce/*.yaml "$T"/optional/*/monitor/*.yaml "$T"/optional/*/enforce/*.yaml; do
  n=$((n + 1))
  name=$(sed -n 's/^  name: //p' "$f")
  comp=$(sed -n 's/^    possessio.component: //p' "$f")
  base=$(basename "$f" .yaml)
  [ "$name" = "$base" ] && case "$name" in possessio-"$comp"-*) true ;; *) false ;; esac || { h_failed "$base: nome possessio-<componente>-<motivo>"; continue; }
  grep -q "^      possessio.component: $comp\$" "$f" || h_failed "$base: podSelector por possessio.component"
  case "$f" in */monitor/*) grep -q Sigkill "$f" && h_failed "$base: monitor sem Sigkill" ;; esac
  grep -q "\`$name\`" "$T/README.md" || h_failed "$base: na tabela do README"
  grep -q "\`$name\`" "$T/README.pt-BR.md" || h_failed "$base: na tabela do README.pt-BR"
done
[ "$n" -eq 64 ] && h_pass "8 componentes x 4 motivos x 2 modos" || h_failed "8 componentes x 4 motivos x 2 modos" "$n"
for c in gate guard deceive envoy enroll pki updater; do
  for r in exec write egress keyread; do
    [ -f "$T/monitor/possessio-$c-$r.yaml" ] || h_failed "possessio-$c-$r existe"
  done
done
# Keycloak é opcional (S-0018 1B): as políticas dele ficam fora do conjunto padrão aplicado com kubectl apply -f monitor/.
for r in exec write egress keyread; do
  [ -f "$T/optional/keycloak/monitor/possessio-keycloak-$r.yaml" ] && [ ! -e "$T/monitor/possessio-keycloak-$r.yaml" ] \
    || h_failed "possessio-keycloak-$r só em optional/keycloak"
done
h_pass "nomes, rótulos e tabelas conferidos"
# BK-CD27: fora do Kubernetes, filtro pelo binário do serviço, sem podSelector; monitor sem Sigkill.
ns=0
for f in "$T"/standalone/monitor/*.yaml "$T"/standalone/enforce/*.yaml; do
  ns=$((ns + 1)); b=$(basename "$f" .yaml)
  grep -q podSelector "$f" && h_failed "$b: standalone sem podSelector"
  grep -q "^        - matchBinaries:" "$f" || h_failed "$b: standalone filtra por binário"
  case "$f" in */monitor/*) grep -q Sigkill "$f" && h_failed "$b: monitor sem Sigkill" ;; *) grep -q Sigkill "$f" || h_failed "$b: enforce com Sigkill" ;; esac
done
[ "$ns" -eq 12 ] && h_pass "standalone: exec e saída de gate, waf e envoy em monitor e enforce" || h_failed "standalone: 12 políticas" "$ns"
# S-0053 BK-PB07: a saída standalone traz o marcador que install.sh troca pelos destinos do host, e mata em enforce.
grep -q '"POSSESSIO_EGRESS_ALLOW"' "$T/standalone/enforce/possessio-envoy-egress-enforce.yaml" \
  && grep -q 'call: tcp_connect' "$T/standalone/enforce/possessio-envoy-egress-enforce.yaml" \
  && h_pass "saída standalone do Envoy: tcp_connect fora dos destinos do host, Sigkill em enforce" || h_failed "saída standalone do Envoy"
grep -q 'action: Sigkill' "$T/enforce/possessio-gate-exec.yaml" && h_pass "enforce mata exec inesperado no gate" || h_failed "enforce mata exec inesperado no gate"
grep -q 'action: Sigkill' "$T/enforce/possessio-gate-egress.yaml" && h_failed "egress nunca mata (só evento)" || h_pass "egress nunca mata (só evento)"
# Critério 4: o seletor de exec do gate pega /bin/sh (qualquer binário diferente de /possessio-gate).
if awk '/security_bprm_creds_for_exec/{k=1} k && /operator: NotEqual/{o=1} o && /"\/possessio-gate"/{ok=1} END{exit !ok}' "$T/monitor/possessio-gate-exec.yaml"; then
  h_pass "shell no gate casa com possessio-gate-exec"
else
  h_failed "shell no gate casa com possessio-gate-exec"
fi
grep -q 'exportFilename: tetragon.log' "$T/tetragon-values.yaml" && grep -q 'PROCESS_KPROBE' "$T/tetragon-values.yaml" \
  && h_pass "export JSON padrão com process_exec e process_kprobe" || h_failed "export JSON padrão com process_exec e process_kprobe"
if command -v bun >/dev/null 2>&1; then
  h_run bun -e 'const fs=await import("node:fs");for(const m of ["monitor","enforce"])for(const f of fs.readdirSync(process.argv[1]+"/"+m)){const y=Bun.YAML.parse(fs.readFileSync(process.argv[1]+"/"+m+"/"+f,"utf8"));if(y.kind!=="TracingPolicy")throw f;for(const k of y.spec.kprobes)for(const s of k.selectors)for(const a of (s.matchArgs||[]))if(!a.values.length)throw f}' "$T"
  h_expect "YAML válido, sem lista de valores vazia" 0
fi
h_done
