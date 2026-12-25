#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# BK-EX37: reprova se a borda (Envoy, possessio-waf) tiver caminho de rede até CA (step-ca, pki), KMS/Vault, PostgreSQL
# ou Redis. Sem rede, sem kubectl: awk sobre o YAML achatado (lib/yamlflat.awk). Saída 0 = ok, 1 = recusa.
#
#   deploy/hardening/check-edge-isolation.sh            # compose/compose.{production,trap,devices}.yaml e k8s/base/networkpolicies*.yaml
#   deploy/hardening/check-edge-isolation.sh arquivo ... # Compose (services:) e NetworkPolicy (kind:), juntos ou não
#
# Compose (BK-EX34): serviço de borda não divide rede com serviço sensível (nem a default), não fica nas redes
# core/data/kms, não usa network_mode; core e as redes do Redis/PostgreSQL são internal: true.
# NetworkPolicy (BK-EX35): políticas que pegam pod de borda (componente envoy/waf ou podSelector {}) no namespace
# possessio não têm egress para componente sensível, para namespace inteiro, para todos os pods, sem destino (to
# ausente ou []), para portas de dados/KMS, nem ipBlock que cubra o KMS/HSM do gate e da CA ou uma faixa RFC 1918
# inteira sem exceção; e há default-deny de egress. BK-EX36: ingress de pod sensível nunca de pod de borda, de
# qualquer origem, do namespace possessio inteiro nem por ipBlock. Seletor que o script não entende = recusa.
set -u
. "$(dirname "$0")/lib/common.sh"

FLAT="$HARDENING_DIR/lib/yamlflat.awk"
targets=()
for a in "$@"; do
  case "$a" in
    -h|--help) sed -n '2,18p' "$0"; exit 0 ;;
    *) targets+=("$a") ;;
  esac
done
[ ${#targets[@]} -gt 0 ] || targets=("$HARDENING_DIR/compose/compose.production.yaml" "$HARDENING_DIR/compose/compose.trap.yaml" "$HARDENING_DIR/compose/compose.devices.yaml" \
  "$HARDENING_DIR/k8s/base/networkpolicies.yaml" "$HARDENING_DIR/k8s/base/networkpolicies-data.yaml")

TMP=$(mktemp -d "${TMPDIR:-/tmp}/check-edge-isolation.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
missing=0
: >"$TMP/flat"
for t in "${targets[@]}"; do
  if [ ! -f "$t" ]; then
    printf 'recusado: %s: não encontrado\n' "$t"
    missing=$((missing + 1))
    continue
  fi
  printf '@@FILE %s\n' "${t#"$REPO_ROOT"/}" >>"$TMP/flat"
  awk -f "$FLAT" "$t" >>"$TMP/flat"
done

# shellcheck disable=SC2016
out=$(awk '
function refuse(where, msg) { printf "recusado: %s: %s\n", where, msg; nbad++ }
function isedge(c) { return c == "envoy" || c == "waf" || c == "csp" || c == "egress" }
function issens(c) { return c ~ /^(redis|postgres|postgresql|step-ca|ca|pki|vault|kms|spire-server)$/ }
function ip2n(s,    a) { split(s, a, "."); return ((a[1] * 256 + a[2]) * 256 + a[3]) * 256 + a[4] }
function plen(c) { return index(c, "/") ? substr(c, index(c, "/") + 1) + 0 : 32 }
function pnet(c) { return index(c, "/") ? substr(c, 1, index(c, "/") - 1) : c }
# a cobre b?
function covers(a, b,    la, lb, d) {
  if (pnet(a) !~ /^[0-9.]+$/ || pnet(b) !~ /^[0-9.]+$/) return 0
  la = plen(a); lb = plen(b); if (la > lb) return 0
  d = 2 ^ (32 - la)
  return int(ip2n(pnet(a)) / d) == int(ip2n(pnet(b)) / d)
}
function overlap(a, b) { return covers(a, b) || covers(b, a) }
function ex(i, key) { return (i SUBSEP key) in V }
function vv(i, key) { return V[i, key] }
# Lista as chaves de um documento que começam com pre (em KD[i, n]).
function sub_keys(i, pre, out,    n, j, c) {
  c = 0
  for (j = 1; j <= KN[i]; j++) if (index(KD[i, j], pre) == 1) out[++c] = KD[i, j]
  return c
}
/^@@FILE / { file = substr($0, 8); nd++; DF[nd] = file; KN[nd] = 0; next }
$0 == "---" { nd++; DF[nd] = file; KN[nd] = 0; next }
{
  eq = index($0, "="); p = substr($0, 1, eq - 1); v = substr($0, eq + 1)
  if (p == "!parse") { refuse(file, "YAML não reconhecido: " v " (BK-EX37)"); next }
  if (!((nd SUBSEP p) in V)) { KN[nd]++; KD[nd, KN[nd]] = p }
  V[nd, p] = v
}
END {
  # ------------------------------------------------------------ Compose (BK-EX34)
  for (i = 1; i <= nd; i++) {
    compose = 0
    for (j = 1; j <= KN[i]; j++) if (KD[i, j] ~ /^services\|/) { compose = 1; break }
    if (!compose) continue
    ncomp++
    # Redes por arquivo: um overlay que redefine o PostgreSQL não herda as do arquivo anterior. As redes sensíveis
    # (SENSNET) seguem somadas: a borda de um overlay não entra numa rede de dados de outro arquivo.
    delete SV; delete SN; delete NETS; delete SNETS; nsv = 0
    for (j = 1; j <= KN[i]; j++) {
      k = KD[i, j]
      if (k !~ /^services\|/) continue
      split(k, P, "|"); s = P[2]
      if (!(s in SV)) { SV[s] = s; SN[++nsv] = s }
      if (P[3] == "labels" && P[4] == "possessio.component") SV[s] = V[i, k]
      if (P[3] == "labels" && P[4] ~ /^#/ && V[i, k] ~ /^possessio\.component=/) { SV[s] = V[i, k]; sub(/^[^=]*=/, "", SV[s]) }
      if (P[3] == "networks") {
        if (P[4] ~ /^#/) n = V[i, k]; else n = P[4]
        if (n != "" && n != "[]" && !((s SUBSEP n) in NETS)) { NETS[s, n] = 1; SNETS[s] = SNETS[s] " " n }
      }
      if (P[3] == "network_mode") NM[i, s] = V[i, k]
    }
    edges = 0
    for (a = 1; a <= nsv; a++) { s = SN[a]; if (SNETS[s] == "" && !((i SUBSEP s) in NM)) SNETS[s] = " default" }
    for (a = 1; a <= nsv; a++) {
      s = SN[a]; c = SV[s]
      if (!issens(c) && !issens(s)) continue
      m = split(SNETS[s], L, " ")
      for (b = 1; b <= m; b++) if (L[b] != "") { SENSNET[L[b]] = SENSNET[L[b]] " " s
        if ((c ~ /^(redis|postgres|postgresql)$/) && L[b] != "default" && vv(i, "networks|" L[b] "|internal") != "true")
          refuse(DF[i], "rede " L[b] " do " s " sem internal: true (saída direta) (BK-EX34)") }
    }
    if (ex(i, "networks|core|internal") || ex(i, "networks|core") || ex(i, "networks|core|{}")) {
      if (vv(i, "networks|core|internal") != "true") refuse(DF[i], "rede core sem internal: true (BK-EX34)")
    }
    for (a = 1; a <= nsv; a++) {
      s = SN[a]; c = SV[s]
      if (!isedge(c) && !isedge(s)) continue
      edges++
      if ((i SUBSEP s) in NM) refuse(DF[i], "serviço de borda " s " com network_mode: " NM[i, s] " (BK-EX34)")
      m = split(SNETS[s], L, " ")
      for (b = 1; b <= m; b++) {
        if (L[b] == "") continue
        if (L[b] ~ /^(core|data|kms)$/) refuse(DF[i], "serviço de borda " s " na rede " L[b] " (zona core/KMS) (BK-EX34)")
        if (L[b] in SENSNET) refuse(DF[i], "serviço de borda " s " na rede " L[b] ", compartilhada com" SENSNET[L[b]] " (BK-EX34)")
      }
    }
    if (edges == 0) refuse(DF[i], "nenhum serviço de borda (envoy/waf); renomeado não passa calado (BK-EX37)")
  }

  # ------------------------------------------------------------ NetworkPolicy
  for (i = 1; i <= nd; i++) {
    if (vv(i, "kind") != "NetworkPolicy") continue
    nnp++
    ns = ex(i, "metadata|namespace") ? vv(i, "metadata|namespace") : "possessio"
    NS[i] = ns
    sel = "?"
    if (vv(i, "spec|podSelector") == "{}") sel = "*"
    else if (ex(i, "spec|podSelector|matchLabels|possessio.component")) {
      sel = vv(i, "spec|podSelector|matchLabels|possessio.component")
      n = sub_keys(i, "spec|podSelector|", T); if (n != 1) sel = "?"
    }
    SEL[i] = sel
    if (sel == "?") { refuse(DF[i] " (" vv(i, "metadata|name") ")", "podSelector não reconhecido; use matchLabels possessio.component ou {} (BK-EX37)"); continue }
    # IPs de KMS/HSM: os destinos ipBlock do gate e da CA.
    if (sel == "gate" || sel == "pki") {
      n = sub_keys(i, "spec|egress|", T)
      for (j = 1; j <= n; j++) if (T[j] ~ /\|ipBlock\|cidr$/) SENSCIDR[V[i, T[j]]] = 1
    }
    # default-deny de egress no namespace da borda.
    if (sel == "*" && ns == "possessio" && !ex(i, "spec|egress") && sub_keys(i, "spec|egress|", T) == 0) {
      n = sub_keys(i, "spec|policyTypes|", T)
      for (j = 1; j <= n; j++) if (V[i, T[j]] == "Egress") denyeg = 1
    }
  }
  for (i = 1; i <= nd; i++) {
    if (vv(i, "kind") != "NetworkPolicy" || SEL[i] == "?") continue
    where = DF[i] " (" vv(i, "metadata|name") ")"
    sel = SEL[i]; ns = NS[i]
    if ((isedge(sel) || sel == "*") && ns == "possessio") edgeegress(i, where, sel)
    if (issens(sel) || sel == "*") sensingress(i, where, sel, ns)
  }
  if (nnp > 0 && !denyeg) refuse("NetworkPolicy", "sem default-deny de egress (podSelector {}, policyTypes Egress, sem regras) no namespace possessio (BK-EX35)")
  if (ncomp + nnp == 0) refuse("entrada", "nenhum Compose nem NetworkPolicy lido (BK-EX37)")
  printf "@ %d %d %d\n", ncomp, nnp, nbad
}
# Regras de egress de uma política que pega pod de borda (BK-EX35).
function edgeegress(i, where, sel,    r, n, j, k, T, P, rule, peers, pk, ps, nss, cidr, e, m, E, s, ok, q, prv, PRV) {
  delete RULES
  n = sub_keys(i, "spec|egress|", T)
  if (vv(i, "spec|egress") == "[]") n = 0
  for (j = 1; j <= n; j++) { split(T[j], P, "|"); RULES[P[3]] = 1 }
  for (rule in RULES) {
    pre = "spec|egress|" rule
    who = (sel == "*") ? "todos os pods (borda incluída)" : sel
    # Portas de dados/KMS (BK-EX35).
    n = sub_keys(i, pre "|ports|", T)
    for (j = 1; j <= n; j++) if (T[j] ~ /\|port$/ && V[i, T[j]] ~ /^(5432|6379|8200|8201|9000)$/)
      refuse(where, "egress de " who " na porta " V[i, T[j]] " (dados, CA ou KMS) (BK-EX35)")
    if (vv(i, pre "|to") == "[]" || sub_keys(i, pre "|to|", T) == 0) {
      refuse(where, "egress de " who " sem destino (to ausente ou []) = qualquer lugar (BK-EX35)"); continue
    }
    delete PEERS
    n = sub_keys(i, pre "|to|", T)
    for (j = 1; j <= n; j++) { split(T[j], P, "|"); PEERS[P[5]] = 1 }
    for (pk in PEERS) {
      pp = pre "|to|" pk
      cidr = vv(i, pp "|ipBlock|cidr")
      if (cidr != "") {
        m = 0; delete E
        n = sub_keys(i, pp "|ipBlock|except|", T)
        for (j = 1; j <= n; j++) E[++m] = V[i, T[j]]
        for (s in SENSCIDR) if (overlap(cidr, s)) {
          ok = 0; for (q = 1; q <= m; q++) if (covers(E[q], s)) ok = 1
          if (!ok) refuse(where, "egress de " who " para " cidr ", que cobre " s " (KMS/HSM) (BK-EX35)")
        }
        prv = "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16"; split(prv, PRV, " ")
        for (q = 1; q <= 3; q++) if (covers(cidr, PRV[q])) {
          ok = 0; for (e = 1; e <= m; e++) if (covers(E[e], PRV[q])) ok = 1
          if (!ok) refuse(where, "egress de " who " para " cidr " sem exceção de " PRV[q] " (pods e redes internas) (BK-EX35)")
        }
        continue
      }
      ps = "-"
      if (vv(i, pp "|podSelector") == "{}") ps = "*"
      else if (ex(i, pp "|podSelector|matchLabels|possessio.component")) ps = vv(i, pp "|podSelector|matchLabels|possessio.component")
      else if (ex(i, pp "|podSelector|matchLabels|k8s-app")) ps = "dns:" vv(i, pp "|podSelector|matchLabels|k8s-app")
      else if (sub_keys(i, pp "|podSelector|", T) > 0) ps = "?"
      nss = "-"
      if (vv(i, pp "|namespaceSelector") == "{}") nss = "*"
      else if (ex(i, pp "|namespaceSelector|matchLabels|kubernetes.io/metadata.name")) nss = vv(i, pp "|namespaceSelector|matchLabels|kubernetes.io/metadata.name")
      else if (sub_keys(i, pp "|namespaceSelector|", T) > 0) nss = "?"
      if (ps == "?" || nss == "?") { refuse(where, "egress de " who " com seletor não reconhecido (BK-EX37)"); continue }
      if (ps == "dns:kube-dns" && nss == "kube-system") continue
      if (ps == "-" || ps == "*") {
        refuse(where, "egress de " who " para todos os pods do namespace " (nss == "-" ? NS[i] : nss) " (BK-EX35)"); continue
      }
      if (issens(ps)) refuse(where, "egress de " who " para " ps (nss != "-" ? " em " nss : "") " (BK-EX35)")
      else if (ps ~ /^dns:/) refuse(where, "egress de " who " para " ps " fora de kube-system (BK-EX37)")
    }
  }
}
# Regras de ingress de uma política que pega pod sensível (BK-EX36).
function sensingress(i, where, sel, ns,    n, j, T, P, rule, pre, pk, pp, ps, nss, who) {
  delete RULES
  n = sub_keys(i, "spec|ingress|", T)
  for (j = 1; j <= n; j++) { split(T[j], P, "|"); RULES[P[3]] = 1 }
  who = (sel == "*") ? "todos os pods" : sel
  for (rule in RULES) {
    pre = "spec|ingress|" rule
    if (vv(i, pre "|from") == "[]" || sub_keys(i, pre "|from|", T) == 0) {
      if (sel != "*" || ns == "possessio-data") refuse(where, "ingress de " who " de qualquer origem (from ausente) (BK-EX36)")
      continue
    }
    delete PEERS
    n = sub_keys(i, pre "|from|", T)
    for (j = 1; j <= n; j++) { split(T[j], P, "|"); PEERS[P[5]] = 1 }
    for (pk in PEERS) {
      pp = pre "|from|" pk
      if (sub_keys(i, pp "|ipBlock|", T) > 0) { refuse(where, "ingress de " who " por ipBlock (pode incluir pod de borda) (BK-EX36)"); continue }
      ps = "-"
      if (vv(i, pp "|podSelector") == "{}") ps = "*"
      else if (ex(i, pp "|podSelector|matchLabels|possessio.component")) ps = vv(i, pp "|podSelector|matchLabels|possessio.component")
      else if (sub_keys(i, pp "|podSelector|", T) > 0) ps = "?"
      nss = ns
      if (vv(i, pp "|namespaceSelector") == "{}") nss = "*"
      else if (ex(i, pp "|namespaceSelector|matchLabels|kubernetes.io/metadata.name")) nss = vv(i, pp "|namespaceSelector|matchLabels|kubernetes.io/metadata.name")
      else if (sub_keys(i, pp "|namespaceSelector|", T) > 0) nss = "?"
      if (ps == "?" || nss == "?") { refuse(where, "ingress de " who " com seletor não reconhecido (BK-EX37)"); continue }
      if (isedge(ps)) refuse(where, "ingress de " who " a partir do " ps " (borda) (BK-EX36)")
      else if ((ps == "-" || ps == "*") && (nss == "possessio" || nss == "*") && sel != "*")
        refuse(where, "ingress de " who " de todos os pods de " nss ", borda incluída (BK-EX36)")
    }
  }
}' "$TMP/flat")

bad=$missing
done=0
while IFS= read -r line; do
  case "$line" in
    "@ "*) # shellcheck disable=SC2086  # line é "@ n m k": quebra de propósito
      set -- $line; ncomp=$2; nnp=$3; bad=$((bad + $4)); done=1 ;;
    *) [ -n "$line" ] && printf '%s\n' "$line" ;;
  esac
done <<EOF
$out
EOF
[ "$done" = 1 ] || { echo "recusado: checador não concluiu a leitura"; bad=$((bad + 1)); ncomp=0; nnp=0; }

if [ "$bad" -gt 0 ]; then
  echo "check-edge-isolation: $bad recusa(s) (BK-EX34..EX37)"
  exit 1
fi
echo "check-edge-isolation: ok, $ncomp Compose e $nnp NetworkPolicy sem caminho da borda até CA, KMS/Vault, PostgreSQL ou Redis (BK-EX34..EX37)"
