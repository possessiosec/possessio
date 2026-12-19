#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# S-0064 (BK-CA06): com --borda-publica, cadeia TLS com CA P-256 é aviso antes do corte do script e recusa a partir
# dele; sem a opção (CA privada ou interna), é sempre aviso. Cadeia P-384 passa. As cadeias são geradas aqui, com
# openssl, num diretório temporário. Ameaça: ST-906 (o Chrome deixa de confiar em CA P-256 da cadeia pública).
. "$(dirname "$0")/lib.sh"
h_sandbox
S="$H_DIR/check-cert-curves.sh"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT

chain() { # $1 = nome, $2 = curva da CA, $3 = curva da folha, $4 = hash
  openssl req -x509 -newkey ec -pkeyopt "ec_paramgen_curve:$2" -nodes -keyout "$T/$1-ca.key" -out "$T/$1-ca.crt" \
    -subj "/CN=$1 CA" -days 1 "-$4" -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null
  openssl req -new -newkey ec -pkeyopt "ec_paramgen_curve:$3" -nodes -keyout "$T/$1.key" -out "$T/$1.csr" -subj "/CN=$1" 2>/dev/null
  openssl x509 -req -in "$T/$1.csr" -CA "$T/$1-ca.crt" -CAkey "$T/$1-ca.key" -CAcreateserial -days 1 "-$4" -out "$T/$1.crt" 2>/dev/null
  cat "$T/$1.crt" "$T/$1-ca.crt" >"$T/$1.pem"
}
chain good P-384 P-384 sha384
chain oldca P-256 P-384 sha256
chain oldleaf P-384 P-256 sha384
printf 'nada\n' >"$T/empty.pem"
other() { # $1 = nome, $2.. = parâmetros do openssl req para a chave da CA; folha P-384
  openssl req -x509 -nodes -keyout "$T/$1-ca.key" -out "$T/$1-ca.crt" -subj "/CN=$1 CA" -days 1 \
    -addext "basicConstraints=critical,CA:TRUE" "${@:2}" 2>/dev/null
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout "$T/$1.key" -out "$T/$1.csr" -subj "/CN=$1" 2>/dev/null
  openssl x509 -req -in "$T/$1.csr" -CA "$T/$1-ca.crt" -CAkey "$T/$1-ca.key" -CAcreateserial -days 1 -sha384 -out "$T/$1.crt" 2>/dev/null
  cat "$T/$1.crt" "$T/$1-ca.crt" >"$T/$1.pem"
}
other rsa2048 -newkey rsa:2048 -sha256
other rsa3072 -newkey rsa:3072 -sha256
other p521 -newkey ec -pkeyopt ec_paramgen_curve:P-521 -sha512
other ed25519 -newkey ed25519

h_run env POSSESSIO_CERT_CURVE_TODAY=2026-12-10 "$S" --borda-publica "$T/good.pem"; h_expect "cadeia P-384 passa" 0
h_run env POSSESSIO_CERT_CURVE_TODAY=2027-03-15 "$S" --borda-publica "$T/good.pem"; h_expect "cadeia P-384 passa depois do corte" 0
h_run env POSSESSIO_CERT_CURVE_TODAY=2026-12-10 "$S" --borda-publica "$T/oldca.pem"; h_expect "CA P-256 antes do corte é aviso" 0 "antes de 2027-03-15"
h_run env POSSESSIO_CERT_CURVE_TODAY=2027-03-14 "$S" --borda-publica "$T/oldca.pem"; h_expect "CA P-256 na véspera ainda é aviso" 0 "aviso"
h_run env POSSESSIO_CERT_CURVE_TODAY=2027-03-15 "$S" --borda-publica "$T/oldca.pem"; h_expect "CA P-256 no dia do corte é recusada" 1 "BK-CA06"
h_run env POSSESSIO_CERT_CURVE_TODAY=2027-03-15 "$S" --borda-publica "$T/good.pem" "$T/oldca.pem"; h_expect "uma cadeia ruim entre várias recusa" 1 "oldca"
h_run env POSSESSIO_CERT_CURVE_TODAY=2027-03-15 "$S" --borda-publica "$T/oldleaf.pem"; h_expect "folha P-256 sob CA P-384 é só aviso" 0 "folha"
h_run env POSSESSIO_CERT_CURVE_TODAY=2027-03-15 "$S" "$T/oldca.pem"; h_expect "CA P-256 privada (sem --borda-publica) depois do corte é aviso" 0 "padrão da suíte"
h_run env POSSESSIO_CERT_CURVE_TODAY=2027-03-15 "$S" "$T/good.pem" "$T/oldca.pem"; h_expect "CA privada não recusa nem entre várias" 0 "aviso"
h_run env POSSESSIO_CERT_CURVE_TODAY=2027-03-15 "$S" --borda-publica "$T/rsa2048.pem"; h_expect "CA RSA abaixo de 3072 bits é aviso" 0 "RSA de 2048 bits"
h_run env POSSESSIO_CERT_CURVE_TODAY=2027-03-15 "$S" --borda-publica "$T/rsa3072.pem"
if [ "$H_RC" = 0 ] && [ -z "$H_OUT" ]; then h_pass "CA RSA de 3072 bits passa calada"; else h_failed "CA RSA de 3072 bits passa calada" "código $H_RC: $H_OUT"; fi
h_run env POSSESSIO_CERT_CURVE_TODAY=2027-03-15 "$S" --borda-publica "$T/p521.pem"
if [ "$H_RC" = 0 ] && [ -z "$H_OUT" ]; then h_pass "CA P-521 passa calada"; else h_failed "CA P-521 passa calada" "código $H_RC: $H_OUT"; fi
h_run env POSSESSIO_CERT_CURVE_TODAY=2026-12-10 "$S" "$T/ed25519.pem"; h_expect "CA com chave desconhecida (Ed25519) é recusada" 1 "chave desconhecida"
h_run "$S" "$T/empty.pem"; h_expect "arquivo sem certificado é erro de uso" 2 "sem certificado"
h_run "$S" "$T/nao-existe.pem"; h_expect "arquivo ausente é erro de uso" 2 "ilegível"
h_run env POSSESSIO_CERT_CURVE_TODAY=amanha "$S" --borda-publica "$T/good.pem"; h_expect "data inválida é erro de uso" 2 "data"
h_done
