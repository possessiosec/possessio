#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-EX20..EX22: TLS de borda restrito no Envoy (CA de aparelhos, profundidade, versões, suítes, curvas, assinaturas,
# limites de cabeçalho, XFCC sem cadeia, streams HTTP/2). Cada fixture ruim tem um defeito só.
. "$(dirname "$0")/lib.sh"
h_sandbox
S="$H_DIR/check-edge-tls.sh"
F="$H_TEST/fixtures/edge-tls"

h_run "$S" "$F/good.yaml"; h_expect "listener de borda restrito (listas em bloco) passa" 0 "1 contexto"
h_run "$S" "$F/none.yaml"; h_expect "borda sem DownstreamTlsContext é recusada" 1 "BK-EX20"
h_run "$S" "$F/systemca.yaml"; h_expect "bundle do sistema na validação do cliente é recusado" 1 "CA de aparelhos"
h_run "$S" "$F/novalidation.yaml"; h_expect "sem validação do certificado do cliente é recusado" 1 "BK-EX20"
h_run "$S" "$F/untrusted.yaml"; h_expect "ACCEPT_UNTRUSTED é recusado" 1 "ACCEPT_UNTRUSTED"
h_run "$S" "$F/depth.yaml"; h_expect "max_verify_depth 5 é recusado" 1 "max_verify_depth"
h_run "$S" "$F/nodepth.yaml"; h_expect "sem max_verify_depth é recusado" 1 "max_verify_depth"
h_run "$S" "$F/tls10.yaml"; h_expect "TLS 1.0 como mínimo é recusado" 1 "TLSv1_0"
h_run "$S" "$F/nomax.yaml"; h_expect "sem versão máxima TLSv1_3 é recusado" 1 "tls_maximum_protocol_version"
h_run "$S" "$F/cbc.yaml"; h_expect "suíte CBC/SHA-1 é recusada" 1 "ECDHE-RSA-AES128-SHA"
h_run "$S" "$F/rsakex.yaml"; h_expect "troca de chave RSA é recusada" 1 "AES128-GCM-SHA256"
h_run "$S" "$F/3des.yaml"; h_expect "3DES é recusado" 1 "DES-CBC3-SHA"
h_run "$S" "$F/nociphers.yaml"; h_expect "sem cipher_suites é recusado" 1 "cipher_suites"
h_run "$S" "$F/nocurves.yaml"; h_expect "sem ecdh_curves é recusado" 1 "ecdh_curves"
h_run "$S" "$F/curve.yaml"; h_expect "curva fora da lista é recusada" 1 "P-521"
h_run "$S" "$F/sha1sig.yaml"; h_expect "assinatura com SHA-1 é recusada" 1 "rsa_pkcs1_sha1"
h_run "$S" "$F/nosigs.yaml"; h_expect "sem signature_algorithms é recusado" 1 "signature_algorithms"
h_run "$S" "$F/headers.yaml"; h_expect "max_request_headers_kb acima de 64 é recusado" 1 "max_request_headers_kb"
h_run "$S" "$F/noheaders.yaml"; h_expect "sem max_request_headers_kb é recusado" 1 "max_request_headers_kb"
h_run "$S" "$F/headercount.yaml"; h_expect "max_headers_count acima de 100 é recusado" 1 "max_headers_count"
h_run "$S" "$F/chain.yaml"; h_expect "XFCC com a cadeia é recusado" 1 "chain"
h_run "$S" "$F/streams.yaml"; h_expect "HTTP/2 sem max_concurrent_streams é recusado" 1 "max_concurrent_streams"
h_run "$S" "$F/origin-good.yaml"; h_expect "prova de origem da Cloudflare: só faixas do proxy, sem certificado ao gate (S-0052)" 0 "1 contexto"
h_run "$S" "$F/origin-open.yaml"; h_expect "CA da prova de origem em chain aberta é recusada" 1 "chain aberta"
h_run "$S" "$F/origin-peer.yaml"; h_expect "CA da prova de origem com o certificado indo ao gate é recusada" 1 "include_peer_certificate"
h_run "$S" "$F/good.yaml" "$F/depth.yaml"; h_expect "um arquivo ruim entre bons recusa o conjunto" 1 "depth.yaml"
h_run "$S" - <"$F/good.yaml"; h_expect "lê da entrada padrão (configuração gerada)" 0
h_run "$S" "$F/nao-existe.yaml"; h_expect "arquivo ausente é recusado" 1 "não encontrado"
h_run "$S" "$H_ROOT/deploy/envoy/envoy.yaml"; h_expect "Envoy de referência (SDS da CA de aparelhos) passa" 0
h_run "$S" "$H_DIR/mtls/envoy-production.yaml"; h_expect "Envoy de produção em Compose passa" 0
h_run "$S"; h_expect "o que o repositório entrega passa (padrão)" 0

# Saída real da CLI (`possessio init`, a mesma que vira o ConfigMap possessio-envoy-config). Usa a instalação do
# build (`./gradlew --no-daemon :possessio-cli:installDist`) ou POSSESSIO_CLI; sem ela ou sem java, o caso é pulado.
CLI="${POSSESSIO_CLI:-$H_ROOT/java/cli/build/install/possessio/bin/possessio}"
if [ -x "$CLI" ] && command -v java >/dev/null 2>&1; then
  D="$H_TMP/cli-l1"
  mkdir -p "$D"
  h_run "$CLI" init --profile lab --layout l1 --dir "$D"; h_expect "possessio init (lab, l1) gera a config" 0
  h_run "$S" - <"$D/envoy/envoy.yaml"; h_expect "Envoy gerado pela CLI (lab, l1) passa" 0 "1 contexto"
else
  printf '  pulado Envoy gerado pela CLI (sem %s executável ou sem java)\n' "$CLI"
fi
h_done
