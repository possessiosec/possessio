#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Valida os golden de `possessio edge render` com os próprios proxies: `envoy --mode validate` e `nginx -t`.
# Usa o binário local se houver, senão a imagem Docker já baixada (não baixa nada: sem imagem, marca pendente).
# PKI de teste descartável gerada com openssl numa pasta temporária. Kong e F5 XC não têm validador local.
set -euo pipefail
ROOT=$(git rev-parse --show-toplevel)
G="$ROOT/java/cli/src/test/resources/edge/golden"
ENVOY_IMAGE=${ENVOY_IMAGE:-envoyproxy/envoy:v1.36.13@sha256:93e25ef06d87a908a1114e8dff9a2b3a3046fbbfda7e644d448d752332633de6}
NGINX_IMAGE=${NGINX_IMAGE:-nginx:1.27-alpine}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/pki" "$T/secrets" "$T/ca"
( cd "$T"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout ca/ca.key -out pki/device-ca-bundle.crt -subj "/CN=LAB edge validate" -days 1 2>/dev/null
  for f in infra-root hop-ca; do cp pki/device-ca-bundle.crt pki/$f.crt; done
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout secrets/edge-server-key -out ca/s.csr -subj "/CN=LAB edge" 2>/dev/null
  openssl x509 -req -in ca/s.csr -CA pki/device-ca-bundle.crt -CAkey ca/ca.key -CAcreateserial -out pki/edge-server.crt -days 1 2>/dev/null
  cp pki/edge-server.crt pki/edge-hop.crt; cp secrets/edge-server-key secrets/edge-hop-key
  printf '[ca]\ndefault_ca=d\n[d]\ndatabase=ca/index.txt\ncrlnumber=ca/crlnumber\ndefault_md=sha256\ndefault_crl_days=1\n' > ca/ca.cnf
  touch ca/index.txt; echo 01 > ca/crlnumber
  openssl ca -config ca/ca.cnf -gencrl -keyfile ca/ca.key -cert pki/device-ca-bundle.crt -out pki/device.crl 2>/dev/null
  chmod -R a+rX . )
status=0
have_image() { command -v docker >/dev/null 2>&1 && docker image inspect "$1" >/dev/null 2>&1; }
mounts=(-v "$T/pki:/etc/possessio/pki:ro" -v "$T/secrets:/run/secrets:ro")

for f in envoy/envoy.yaml envoy-http/envoy.yaml envoy-l2/envoy.yaml f5xc/envoy-behind-xc.yaml; do
  if command -v envoy >/dev/null 2>&1; then
    echo "envoy local: $f (os caminhos /etc/possessio e /run/secrets precisam existir)"; envoy --mode validate -c "$G/$f" || status=1
  elif have_image "$ENVOY_IMAGE"; then
    if out=$(docker run --rm "${mounts[@]}" -v "$G/$f:/etc/envoy/envoy.yaml:ro" "$ENVOY_IMAGE" envoy --mode validate -c /etc/envoy/envoy.yaml 2>&1) && grep -q "OK$" <<<"$out"; then
      echo "ok   envoy $f"; else echo "FALHA envoy $f"; status=1; fi
  else echo "pendente: sem envoy local nem imagem $ENVOY_IMAGE ($f)"; fi
done

if have_image "$NGINX_IMAGE"; then
  printf 'events {}\nhttp { include /etc/nginx/possessio.conf; }\n' > "$T/nginx.conf"
  hosts=()
  for h in $(grep -ho '[a-z0-9.-]*\.internal\.example\.com' "$G/nginx/possessio.conf" | sort -u); do hosts+=(--add-host "$h:127.0.0.1"); done
  if out=$(docker run --rm "${hosts[@]}" "${mounts[@]}" -v "$T/nginx.conf:/etc/nginx/nginx.conf:ro" -v "$G/nginx/possessio.conf:/etc/nginx/possessio.conf:ro" \
      "$NGINX_IMAGE" nginx -t 2>&1) && grep -q "test is successful" <<<"$out"; then echo "ok   nginx nginx/possessio.conf"; else echo "FALHA nginx"; status=1; fi
else echo "pendente: sem imagem $NGINX_IMAGE (nginx -t)"; fi
echo "pendente: kong (sem kong local; plugin testado com luajit em deploy/adapters/kong/spec) e f5xc (validar no tenant)"
exit $status
