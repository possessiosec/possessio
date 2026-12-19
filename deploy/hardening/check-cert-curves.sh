#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# S-0064 (BK-CA06): confere a curva das chaves de uma cadeia TLS de servidor (PEM, folha primeiro). Uma CA (qualquer
# certificado da cadeia depois da folha) com chave EC de 256 bits é aviso. Com --borda-publica (cadeia apresentada a
# navegadores), a mesma CA é recusada a partir de cutoff, a data em que o Chrome deixa de confiar em chaves de CA
# ECDSA P-256 (Chrome Security Team, "Keeping HTTPS Connections Safe in Chrome",
# https://blog.google/security/keeping-https-connections-safe-in-chrome/). A regra do Chrome é sobre CAs em que o
# navegador confia; CA privada ou interna (mTLS do app, laboratório) fica em aviso. RSA abaixo de 3072 bits na CA
# também é aviso. A folha P-256 é só aviso: o padrão da suíte é P-384, mas a folha não é o que o Chrome deixa de
# aceitar.
#
#   deploy/hardening/check-cert-curves.sh [--borda-publica] CADEIA.pem [CADEIA.pem...]
#   POSSESSIO_CERT_CURVE_TODAY=AAAA-MM-DD ...   # só para teste: a data do dia
#
# Saída 0 = sem recusa; 1 = recusa; 2 = uso ou arquivo ilegível.
set -eu
public=0
if [ "${1:-}" = --borda-publica ]; then public=1; shift; fi
[ "$#" -ge 1 ] || { echo "uso: check-cert-curves.sh [--borda-publica] CADEIA.pem [...]" >&2; exit 2; }
command -v openssl >/dev/null || { echo "check-cert-curves: openssl ausente" >&2; exit 2; }
cutoff=20270315 # o Chrome deixa de confiar em CA ECDSA P-256 (fonte no cabeçalho)
cutoff_iso="${cutoff:0:4}-${cutoff:4:2}-${cutoff:6:2}"
today=${POSSESSIO_CERT_CURVE_TODAY:-$(date -u +%Y-%m-%d)}
today=${today//-/}
case "$today" in *[!0-9]*|"") echo "check-cert-curves: data inválida" >&2; exit 2 ;; esac
refused=0
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

describe() { # $1 = certificado PEM; escreve "tipo bits"
  local t
  t=$(openssl x509 -in "$1" -noout -text 2>/dev/null) || { echo "ilegível 0"; return; }
  case "$t" in
    *"ASN1 OID: prime256v1"*|*"NIST CURVE: P-256"*) echo "ec 256" ;;
    *"ASN1 OID: secp384r1"*|*"NIST CURVE: P-384"*) echo "ec 384" ;;
    *"ASN1 OID: secp521r1"*|*"NIST CURVE: P-521"*) echo "ec 521" ;;
    *"Public-Key: ("*" bit)"*"rsaEncryption"*|*"rsaEncryption"*"Public-Key: ("*)
      echo "rsa $(printf '%s\n' "$t" | sed -n 's/.*Public-Key: (\([0-9]*\) bit).*/\1/p' | head -n 1)" ;;
    *) echo "outro 0" ;;
  esac
}

for file in "$@"; do
  [ -r "$file" ] || { echo "check-cert-curves: $file ilegível" >&2; exit 2; }
  rm -f "$tmp"/c-*.pem
  awk -v d="$tmp" '/-----BEGIN CERTIFICATE-----/{n++; f=sprintf("%s/c-%03d.pem", d, n); on=1} on{print > f} /-----END CERTIFICATE-----/{on=0; close(f)}' "$file"
  [ -e "$tmp/c-001.pem" ] || { echo "check-cert-curves: $file sem certificado" >&2; exit 2; }
  i=0
  for c in "$tmp"/c-*.pem; do
    i=$((i + 1))
    read -r kind bits <<EOF
$(describe "$c")
EOF
    subj=$(openssl x509 -in "$c" -noout -subject 2>/dev/null | sed 's/^subject= *//')
    if [ "$i" -eq 1 ]; then
      if [ "$kind" = ec ] && [ "$bits" = 256 ]; then
        echo "aviso: $file: folha \"$subj\" é P-256; o padrão é P-384 (S-0064)"
      fi
      continue
    fi
    if [ "$kind" = ec ] && [ "$bits" = 256 ]; then
      if [ "$public" = 1 ] && [ "$today" -ge "$cutoff" ]; then
        echo "recusa: $file: CA \"$subj\" tem chave P-256; o Chrome não confia em CA P-256 desde $cutoff_iso (BK-CA06)"
        refused=1
      elif [ "$public" = 1 ]; then
        echo "aviso: $file: CA \"$subj\" tem chave P-256; troque por uma cadeia P-384 antes de $cutoff_iso, quando o Chrome deixa de confiar nela (BK-CA06)"
      else
        echo "aviso: $file: CA \"$subj\" tem chave P-256; o padrão da suíte é P-384 (BK-CA06)"
      fi
    elif [ "$kind" = rsa ] && [ "${bits:-0}" -lt 3072 ]; then
      echo "aviso: $file: CA \"$subj\" é RSA de $bits bits; prefira P-384 (S-0064)"
    elif [ "$kind" = ilegível ] || [ "$kind" = outro ]; then
      echo "recusa: $file: certificado $i ilegível ou com chave desconhecida"
      refused=1
    fi
  done
done
exit "$refused"
