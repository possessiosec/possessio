#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# BK-EX20..EX22: confere o TLS de borda do Envoy (cada DownstreamTlsContext) e o HCM da mesma filter chain. Sem rede,
# sem Envoy: só awk sobre o YAML achatado (lib/yamlflat.awk). Rode da raiz do repositório. Saída 0 = ok, 1 = recusa.
#
#   deploy/hardening/check-edge-tls.sh                 # deploy/envoy/envoy.yaml, mtls/envoy-production.yaml e k8s/
#   deploy/hardening/check-edge-tls.sh arquivo ... | -  # outro arquivo, ou a configuração gerada pela entrada padrão
#
# Por contexto, BK-EX20: validação do cliente só pela CA de aparelhos (nunca bundle do sistema nem ACCEPT_UNTRUSTED) e
# max_verify_depth <= 2 num default_validation_context ou validation_context, não só por SDS. BK-EX21: TLSv1_2..TLSv1_3,
# cipher_suites só ECDHE com AES-GCM ou CHACHA20-POLY1305, ecdh_curves e signature_algorithms em lista fechada, sem
# SHA-1. BK-EX22, no HCM da mesma chain: max_request_headers_kb <= 64, max_headers_count <= 100, XFCC sem chain, HTTP/2
# com max_concurrent_streams <= 128. BK-EX23: este script, com o `envoy --mode validate`, é a conferência da config.
# O tamanho do certificado recebido não tem limite configurável no Envoy: o teto antes do BoringSSL é o max_cert_list
# padrão dele (100 KiB); o limite fino (folha <= 4 KiB DER) é do gate (BK-EX10).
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
if [ ${#targets[@]} -eq 0 ]; then
  targets=("$REPO_ROOT/deploy/envoy/envoy.yaml" "$HARDENING_DIR/mtls/envoy-production.yaml")
  while IFS= read -r f; do
    [ -n "$f" ] && targets+=("$f")
  done <<EOF
$(find "$HARDENING_DIR/k8s" -type f \( -name '*.yaml' -o -name '*.yml' \) -exec grep -l DownstreamTlsContext {} + 2>/dev/null | sort)
EOF
fi

TMP=$(mktemp -d "${TMPDIR:-/tmp}/check-edge-tls.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
bad=0
ctxs=0

# Consome as linhas achatadas de um arquivo; imprime as recusas e, por último, "@ <contextos> <recusas>".
CHECK='
function refuse(where, msg) { printf "recusado: %s: %s: %s\n", file, where, msg; nbad++ }
function has(k) { return (k in V) }
function num(v) { return v ~ /^[0-9]+$/ }
# Itens diretos de uma lista: prefixo|#N, sem nada abaixo.
function items(pre, out,    i, k, rest, c) {
  c = 0
  for (i = 1; i <= nk; i++) {
    k = K[i]
    if (index(k, pre "|#") != 1) continue
    rest = substr(k, length(pre) + 3)
    if (rest ~ /^[0-9]+$/) out[++c] = V[k]
  }
  return c
}
function inlist(v, list,    n, a, i) {
  n = split(list, a, " ")
  for (i = 1; i <= n; i++) if (a[i] == v) return 1
  return 0
}
function underany(pre, re,    i) {
  for (i = 1; i <= nk; i++) if (index(K[i], pre "|") == 1 && V[K[i]] ~ re) return V[K[i]]
  return ""
}
function prefixed(pre,    i) {
  for (i = 1; i <= nk; i++) if (index(K[i], pre "|") == 1) return 1
  return 0
}
function check(ctx,    where, ln, fc, ctl, tp, v, n, i, L, vc, sds, fn, d, hp, k, hc, found, x) {
  ln = ""; fc = ""
  if (match(ctx, /^.*\|listeners\|#[0-9]+/)) ln = V[substr(ctx, 1, RLENGTH) "|name"]
  if (match(ctx, /^.*\|filter_chains\|#[0-9]+/)) fc = substr(ctx, 1, RLENGTH)
  where = "listener " (ln == "" ? "?" : ln)
  ctl = ctx "|common_tls_context"
  tp = ctl "|tls_params"

  # BK-EX20: só a CA de aparelhos, com profundidade limitada fora do SDS.
  if (has(ctl "|validation_context_sds_secret_config|name"))
    refuse(where, "validação só por SDS (validation_context_sds_secret_config), sem max_verify_depth; use combined_validation_context com default_validation_context (BK-EX20)")
  vc = ""; sds = ""
  if (prefixed(ctl "|combined_validation_context")) {
    vc = ctl "|combined_validation_context|default_validation_context"
    sds = V[ctl "|combined_validation_context|validation_context_sds_secret_config|name"]
  } else if (prefixed(ctl "|validation_context")) {
    vc = ctl "|validation_context"
  }
  if (vc == "" && !has(ctl "|validation_context_sds_secret_config|name")) {
    refuse(where, "sem validação do certificado do cliente pela CA de aparelhos (BK-EX20)")
  } else if (vc != "") {
    fn = V[vc "|trusted_ca|filename"]
    if (fn ~ /^\/etc\/ssl\/|ca-certificates|ca-bundle|\/etc\/pki\/|cert\.pem$/)
      refuse(where, "trusted_ca " fn " é bundle do sistema; o cliente só pode ser validado pela CA de aparelhos (BK-EX20)")
    else if (fn == "/etc/possessio/tls/cloudflare-origin-ca.crt") {
      # S-0052, BK-BAN19: a CA da prova de origem só vale numa chain que aceita apenas as faixas do proxy, e o
      # certificado dessa conexão (o da Cloudflare) nunca vai ao gate como se fosse de aparelho.
      if (fc == "" || !prefixed(fc "|filter_chain_match|direct_source_prefix_ranges"))
        refuse(where, "CA da prova de origem numa chain aberta a qualquer origem (S-0052, BK-BAN19)")
      for (i = 1; i <= nk; i++)
        if (fc != "" && index(K[i], fc "|") == 1 && K[i] ~ /\|include_peer_certificate$/ && V[K[i]] == "true")
          refuse(where, "CA da prova de origem com include_peer_certificate: true; o gate trataria o certificado da Cloudflare como de aparelho (S-0052, BK-BAN19)")
    } else if (fn != "" && fn !~ /device/)
      refuse(where, "trusted_ca " fn " não é a CA de aparelhos (arquivo device-*) (BK-EX20)")
    if (sds != "" && sds !~ /device/)
      refuse(where, "SDS " sds " não é o da CA de aparelhos (device_ca) (BK-EX20)")
    if (fn == "" && sds == "")
      refuse(where, "sem trusted_ca da CA de aparelhos, em arquivo ou por SDS (BK-EX20)")
    if (V[vc "|trust_chain_verification"] == "ACCEPT_UNTRUSTED")
      refuse(where, "trust_chain_verification: ACCEPT_UNTRUSTED aceita qualquer cadeia (BK-EX20)")
    d = V[vc "|max_verify_depth"]
    if (!has(vc "|max_verify_depth")) refuse(where, "sem max_verify_depth (padrão do Envoy: 100) (BK-EX20)")
    else if (!num(d) || d + 0 > 2) refuse(where, "max_verify_depth " d " > 2 (raiz, intermediária e folha) (BK-EX20)")
  }

  # BK-EX21: TLS 1.2 a 1.3.
  v = V[tp "|tls_minimum_protocol_version"]
  if (v != "TLSv1_2" && v != "TLSv1_3") refuse(where, "tls_minimum_protocol_version " (v == "" ? "ausente (padrão TLSv1_2 muda entre versões)" : v) ", exija TLSv1_2 (BK-EX21)")
  v = V[tp "|tls_maximum_protocol_version"]
  if (v != "TLSv1_3") refuse(where, "tls_maximum_protocol_version " (v == "" ? "ausente" : v) ", exija TLSv1_3 (BK-EX21)")

  # BK-EX21: ECDHE + AEAD, só para TLS 1.2 (1.3 usa as suítes fixas do BoringSSL).
  n = items(tp "|cipher_suites", L)
  if (n == 0) refuse(where, "sem cipher_suites (padrão do BoringSSL inclui CBC e troca de chave RSA) (BK-EX21)")
  for (i = 1; i <= n; i++)
    if (L[i] !~ /^ECDHE-(ECDSA|RSA)-(AES(128|256)-GCM-SHA(256|384)|CHACHA20-POLY1305)$/)
      refuse(where, "cipher_suites tem " L[i] " (só ECDHE com AES-GCM ou CHACHA20-POLY1305) (BK-EX21)")

  # BK-EX21: curvas.
  n = items(tp "|ecdh_curves", L)
  if (n == 0) refuse(where, "sem ecdh_curves (BK-EX21)")
  for (i = 1; i <= n; i++)
    if (!inlist(L[i], "X25519MLKEM768 X25519 P-256 P-384")) refuse(where, "ecdh_curves tem " L[i] " fora de X25519MLKEM768, X25519, P-256, P-384 (BK-EX21)")

  # BK-EX21: assinaturas, sem SHA-1.
  n = items(tp "|signature_algorithms", L)
  if (n == 0) refuse(where, "sem signature_algorithms (o padrão aceita SHA-1) (BK-EX21)")
  for (i = 1; i <= n; i++)
    if (!inlist(L[i], "ecdsa_secp256r1_sha256 ecdsa_secp384r1_sha384 rsa_pss_rsae_sha256 rsa_pss_rsae_sha384 rsa_pkcs1_sha256 rsa_pkcs1_sha384 ed25519"))
      refuse(where, "signature_algorithms tem " L[i] " fora da lista fechada (BK-EX21)")
  x = underany(tp, "(^|[^A-Za-z0-9])(SHA1|sha1)($|[^0-9])|CBC|3DES|DES-|RC4|NULL|EXPORT|TLSv1_0|TLSv1_1")
  if (x != "") refuse(where, "tls_params tem " x " (SHA-1, CBC, 3DES, RC4 ou TLS < 1.2) (BK-EX21)")

  # BK-EX22: HCM da mesma filter chain.
  if (fc == "") { refuse(where, "DownstreamTlsContext fora de filter_chains; não sei achar o HCM (BK-EX22)"); return }
  found = 0
  for (i = 1; i <= nk; i++) {
    k = K[i]
    if (index(k, fc "|filters|#") != 1 || k !~ /\|typed_config\|@type$/ || V[k] !~ /HttpConnectionManager$/) continue
    found = 1
    hp = substr(k, 1, length(k) - length("|@type"))
    v = V[hp "|max_request_headers_kb"]
    if (!num(v)) refuse(where, "HCM sem max_request_headers_kb (padrão 60, máximo 8192) (BK-EX22)")
    else if (v + 0 > 64) refuse(where, "max_request_headers_kb " v " > 64 (BK-EX22)")
    hc = V[hp "|common_http_protocol_options|max_headers_count"]
    if (!num(hc)) refuse(where, "HCM sem common_http_protocol_options.max_headers_count (BK-EX22)")
    else if (hc + 0 > 100) refuse(where, "max_headers_count " hc " > 100 (BK-EX22)")
    if (V[hp "|set_current_client_cert_details|chain"] == "true")
      refuse(where, "XFCC com chain: true; leve só cert e uri, a folha é limitada a 4 KiB pelo gate (BK-EX22; BK-EX10)")
    v = V[hp "|http2_protocol_options|max_concurrent_streams"]
    if (!num(v)) refuse(where, "HCM sem http2_protocol_options.max_concurrent_streams (padrão 2^31-1) (BK-EX22)")
    else if (v + 0 > 128) refuse(where, "max_concurrent_streams " v " > 128 (BK-EX22)")
  }
  if (!found) refuse(where, "filter chain TLS sem HttpConnectionManager (BK-EX22)")
}
$0 == "---" { doc++; next }
{
  eq = index($0, "="); p = substr($0, 1, eq - 1); v = substr($0, eq + 1)
  if (p == "!parse") { refuse("leitura", "YAML não reconhecido: " v); next }
  k = doc ":" p
  if (!(k in V)) K[++nk] = k
  V[k] = v
}
END {
  for (i = 1; i <= nk; i++) {
    if (K[i] ~ /\|@type$/ && V[K[i]] ~ /DownstreamTlsContext$/) { nctx++; check(substr(K[i], 1, length(K[i]) - 6)) }
  }
  if (nctx == 0) refuse("arquivo", "nenhum DownstreamTlsContext; borda sem TLS (BK-EX20)")
  printf "@ %d %d\n", nctx, nbad
}'

check_file() { # rótulo caminho
  local out line label=$1 path=$2
  out=$(awk -f "$FLAT" "$2" | awk -v file="$1" "$CHECK")
  while IFS= read -r line; do
    case "$line" in
      "@ "*) set -- $line; ctxs=$((ctxs + $2)); bad=$((bad + $3)) ;;
      *) [ -n "$line" ] && printf '%s\n' "$line" ;;
    esac
  done <<EOF
$out
EOF
  check_re2 "$label" "$path"
}

# check_re2 (BK-TRAP26): o Envoy compila todo safe_regex com RE2, que não tem lookaround nem referência para trás e
# recusa a configuração inteira se achar um; a borda não sobe. A rota dos arquivos sensíveis (apps.sh SECRET_RE) passa
# do limite de programa padrão (100): com ela, a camada de runtime tem de trazer re2.max_program_size.error_level.
check_re2() { # rótulo caminho
  local res
  res=$(grep -o "safe_regex: { regex: [\"'][^\"']*[\"']" "$2" | sed "s/^safe_regex: { regex: [\"']//; s/[\"']\$//")
  if printf '%s\n' "$res" | grep -Eq '\(\?(=|!|<=|<!|P=)|\\[1-9]'; then
    printf 'recusado: %s: safe_regex com lookaround ou referência para trás; o RE2 do Envoy recusa (BK-TRAP26)\n' "$1"
    bad=$((bad + 1))
  fi
  if grep -q 'Arquivo sensível (S-0066, BK-TRAP13)' "$2" && ! grep -Eq 're2\.max_program_size\.error_level: [0-9]{3,}' "$2"; then
    printf 'recusado: %s: rota dos arquivos sensíveis sem re2.max_program_size.error_level; o Envoy recusa a expressão (BK-TRAP26)\n' "$1"
    bad=$((bad + 1))
  fi
}

for t in "${targets[@]}"; do
  if [ "$t" = - ]; then
    cat >"$TMP/stdin.yaml"
    check_file "(entrada padrão)" "$TMP/stdin.yaml"
  elif [ -f "$t" ]; then
    check_file "${t#"$REPO_ROOT"/}" "$t"
  else
    printf 'recusado: %s: não encontrado\n' "$t"
    bad=$((bad + 1))
  fi
done

if [ "$bad" -gt 0 ]; then
  echo "check-edge-tls: $bad recusa(s) em $ctxs contexto(s) TLS de borda (BK-EX20..EX22)"
  exit 1
fi
echo "check-edge-tls: ok, $ctxs contexto(s) TLS de borda restrito(s) (BK-EX20..EX22)"
