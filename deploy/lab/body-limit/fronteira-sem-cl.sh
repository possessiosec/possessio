#!/bin/bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Corpo sem content-length (HTTP/1.1 chunked e HTTP/2 em fluxo), sem content-type: o corte da
# borda decide acima do limite. Saída: app N status de cada forma e o que o destino viu.
set -u
t=$(mktemp -d)
# O que o destino e o ext_authz viram vem nos cabeçalhos da resposta (ulsrv): x-len, x-authz-seen, x-authz-partial.
seen() { grep -i '^x-len\|^x-authz' "$1" | tr -d '\r' | tr '\n' ' '; }
for app_n in "web 65536" "web 65537" "web 262144" "api 65537" "api 262144" "api 262145"; do
  set -- $app_n; app=$1 n=$2
  head -c "$n" /dev/urandom >"$t/b"
  r1=$(curl -s -o /dev/null -D "$t/o1" -w '%{http_code}' -X POST -H "Host: $app.example.com" -H 'content-type:' -H 'Transfer-Encoding: chunked' -T - http://127.0.0.1:10000/up <"$t/b")
  r2=$(curl -s -o /dev/null -D "$t/o2" -w '%{http_code}' --http2-prior-knowledge -X POST -H "Host: $app.example.com" -H 'content-type:' -T - http://127.0.0.1:10000/up <"$t/b")
  echo "$app $n h1-chunked=$r1 h2-fluxo=$r2 | $(seen "$t/o1") | $(seen "$t/o2")"
done
rm -rf "$t"
