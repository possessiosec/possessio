#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# CA de infraestrutura do LABORATÓRIO para o mTLS interno (BK-H50, BK-A26), quando não houver SPIRE: uma raiz e um
# certificado por serviço, com SAN DNS do serviço e URI SPIFFE (spiffe://example.org/possessio/<serviço>), os
# mesmos IDs que o SPIRE emitiria (deploy/hardening/spire). Chaves P-384 com SHA-384 (S-0064), validade curta (30 dias).
# Em produção use SPIRE ou a CA da infraestrutura com chave em HSM/KMS (BK-H40); nunca esta raiz.
#
#   deploy/hardening/mtls/lab-ca.sh DIR --ca-only        # só a CA (certs.sh rotate-ca)
#   deploy/hardening/mtls/lab-ca.sh DIR [serviço...]     # padrão: envoy gate waf redis postgres keycloak enroll pki
set -eu
out=${1:?uso: lab-ca.sh DIR [serviço...]}
shift || true
services=${*:-envoy gate waf redis postgres keycloak enroll pki}
[ "$services" = --ca-only ] && services=""
domain=${POSSESSIO_TRUST_DOMAIN:-example.org}
days=${POSSESSIO_CERT_DAYS:-30}
ca_days=${POSSESSIO_CA_DAYS:-$days}
command -v openssl >/dev/null || { echo "lab-ca: openssl ausente" >&2; exit 1; }
umask 077
mkdir -p "$out"

if [ ! -f "$out/ca.crt" ]; then
  openssl ecparam -name secp384r1 -genkey -noout -out "$out/ca.key"
  openssl req -x509 -new -key "$out/ca.key" -sha384 -days "$ca_days" -subj "/CN=possessio lab infrastructure CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$out/ca.crt"
fi

for s in $services; do
  mkdir -p "$out/$s"
  openssl ecparam -name secp384r1 -genkey -noout -out "$out/$s/$s.ec"
  openssl pkcs8 -topk8 -nocrypt -in "$out/$s/$s.ec" -out "$out/$s/$s.key"
  # pgjdbc lê a chave do cliente em PKCS#8 DER.
  openssl pkcs8 -topk8 -nocrypt -in "$out/$s/$s.ec" -outform DER -out "$out/$s/$s.pk8"
  rm -f "$out/$s/$s.ec"
  printf 'subjectAltName=DNS:%s,DNS:%s.possessio.svc,IP:127.0.0.1,URI:spiffe://%s/possessio/%s\nextendedKeyUsage=serverAuth,clientAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n' \
    "$s" "$s" "$domain" "$s" >"$out/$s/ext.cnf"
  openssl req -new -key "$out/$s/$s.key" -subj "/CN=$s" -out "$out/$s/$s.csr"
  openssl x509 -req -in "$out/$s/$s.csr" -CA "$out/ca.crt" -CAkey "$out/ca.key" -CAcreateserial -days "$days" -sha384 \
    -extfile "$out/$s/ext.cnf" -out "$out/$s/$s.crt" 2>/dev/null
  cp "$out/ca.crt" "$out/$s/ca.crt"
  rm -f "$out/$s/$s.csr" "$out/$s/ext.cnf"
  chmod 0444 "$out/$s/$s.crt" "$out/$s/ca.crt"
  chmod 0400 "$out/$s/$s.key" "$out/$s/$s.pk8"
done
echo "lab-ca: CA e certificados em $out (spiffe://$domain/possessio/<serviço>)"
