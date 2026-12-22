#!/bin/bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Fronteira por aplicação na borda real: corpo multipart de tamanho exato N (arquivo binário aleatório), em HTTP/1.1
# com content-length, HTTP/1.1 chunked e HTTP/2 sem TLS. Saída: app N status de cada forma e o que o destino viu.
set -u
mk() { # mk N arquivo: multipart com total exato N
  python3 - "$1" "$2" <<'PY'
import os, sys
n, out = int(sys.argv[1]), sys.argv[2]
b = b"----limite"
head = b"--" + b + b"\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n"
tail = b"\r\n--" + b + b"--\r\n"
open(out, "wb").write(head + os.urandom(n - len(head) - len(tail)) + tail)
PY
}
t=$(mktemp -d)
# O que o destino e o ext_authz viram vem nos cabeçalhos da resposta (ulsrv): x-len, x-authz-seen, x-authz-partial.
seen() { grep -i '^x-len\|^x-authz' "$1" | tr -d '\r' | tr '\n' ' '; }
for app_n in "web 65535" "web 65536" "web 65537" "api 65537" "api 262143" "api 262144" "api 262145" "api 300000"; do
  set -- $app_n; app=$1 n=$2
  mk "$n" "$t/b"
  ct='content-type: multipart/form-data; boundary=----limite'
  r1=$(curl -s -o /dev/null -D "$t/o1" -w '%{http_code}' -H "Host: $app.example.com" -H "$ct" --data-binary @"$t/b" http://127.0.0.1:10000/up)
  r2=$(curl -s -o /dev/null -D "$t/o2" -w '%{http_code}' -H "Host: $app.example.com" -H "$ct" -H 'Transfer-Encoding: chunked' --data-binary @"$t/b" http://127.0.0.1:10000/up)
  r3=$(curl -s -o /dev/null -D "$t/o3" -w '%{http_code}' --http2-prior-knowledge -H "Host: $app.example.com" -H "$ct" --data-binary @"$t/b" http://127.0.0.1:10000/up)
  echo "$app $n h1-cl=$r1 h1-chunked=$r2 h2=$r3 | $(seen "$t/o1") | $(seen "$t/o2") | $(seen "$t/o3")"
done
rm -rf "$t"
