#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# The one-command installer (install.sh, INSTALL.md) in clean containers: deb, rpm, apk, tar and the el6 rpm under
# a 2.6.32 kernel stub, plus a tampered package refused before anything is installed. Needs Docker; offline once the
# images are pulled (packages come from --from, hashes from the rendered installer).
#   go/sensor/test/one-command.sh
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
w=$(mktemp -d "${TMPDIR:-/tmp}/possessio-onecmd.XXXXXX")
trap 'rm -rf "$w"' EXIT
(cd "$here" && VERSION=0.9.9 OUT="$w/dist" sh build.sh >"$w/build.log" 2>&1) || { tail "$w/build.log"; exit 1; }
# Test key (never the release key): signs the package list like the release job does.
openssl ecparam -name prime256v1 -genkey -noout -out "$w/k.pem" 2>/dev/null && openssl ec -in "$w/k.pem" -pubout -out "$w/pub.pem" 2>/dev/null
cp "$w/dist/SHA256SUMS" "$w/dist/packages/possessio-sensor-SHA256SUMS"
openssl dgst -sha256 -sign "$w/k.pem" -out "$w/dist/packages/possessio-sensor-SHA256SUMS.sig" "$w/dist/packages/possessio-sensor-SHA256SUMS"
sh "$here/render-installer.sh" 0.9.9 possessiosec/possessio "$w/dist/SHA256SUMS" "$w/pub.pem" >"$w/dist/i.sh"
# shellcheck disable=SC2016 # o stub expande na hora de rodar, não aqui
printf '#!/bin/sh\ncase "$1" in -r) echo 2.6.32-754.el6.x86_64;; -m) echo x86_64;; -s) echo Linux;; *) /bin/uname "$@";; esac\n' >"$w/uname"
chmod +x "$w/uname"
pass=0 fail=0
check() { # check <image> <expected format> [legacy]; hosts without openssl run with --hash-only
  stub=""; [ "${3:-}" = legacy ] && stub='sed -i "s#^PATH=/usr/local#PATH=/s:/usr/local#" /tmp/i.sh;'
  if out=$(docker run --rm -v "$w/dist:/p:ro" -v "$w:/s:ro" "$1" sh -c "cp /p/i.sh /tmp/i.sh; $stub h=--hash-only; command -v openssl >/dev/null && h=; sh /tmp/i.sh --from /p/packages --with-fence \$h && test -x /usr/bin/possessio-sensor && test -x /usr/sbin/possessio-fence && id possessio-sensor" 2>&1) \
     && printf '%s' "$out" | grep -q "format $2"; then echo "  ok   $1 ($2)"; pass=$((pass + 1))
  else echo "  FAIL $1: $(printf '%s' "$out" | tail -3)"; fail=$((fail + 1)); fi
}
check mirror.gcr.io/library/ubuntu:24.04 deb
check mirror.gcr.io/library/ubuntu:14.04 deb
check mirror.gcr.io/library/debian:12 deb
check mirror.gcr.io/library/rockylinux:9 rpm
check mirror.gcr.io/library/centos:7 rpm
check mirror.gcr.io/library/alpine:3.20 apk
check mirror.gcr.io/library/busybox:latest tar
check mirror.gcr.io/library/centos:6 rpm legacy
mkdir -p "$w/bad" && cp "$w/dist/packages/possessio-sensor_0.9.9-1_amd64.deb" "$w/bad/" && printf x >>"$w/bad/possessio-sensor_0.9.9-1_amd64.deb"
cp "$w/dist/packages/possessio-sensor-SHA256SUMS" "$w/dist/packages/possessio-sensor-SHA256SUMS.sig" "$w/bad/"
if docker run --rm -v "$w/dist:/p:ro" -v "$w/bad:/b:ro" mirror.gcr.io/library/debian:12 sh -c 'sh /p/i.sh --from /b --hash-only; test ! -e /usr/bin/possessio-sensor' 2>&1 | grep -q 'SHA-256 MISMATCH'; then
  echo "  ok   tampered package refused, nothing installed"; pass=$((pass + 1))
else echo "  FAIL tampered package"; fail=$((fail + 1)); fi
expect() { # expect <description> <image> <dir> <text>
  if docker run --rm -v "$w/dist:/p:ro" -v "$3:/b:ro" "$2" sh -c 'sh /p/i.sh --from /b; test ! -e /usr/bin/possessio-sensor' 2>&1 | grep -q "$4"; then
    echo "  ok   $1"; pass=$((pass + 1))
  else echo "  FAIL $1"; fail=$((fail + 1)); fi
}
mkdir -p "$w/other" && cp "$w/dist/packages/"* "$w/other/" && openssl ecparam -name prime256v1 -genkey -noout -out "$w/o.pem" 2>/dev/null
openssl dgst -sha256 -sign "$w/o.pem" -out "$w/other/possessio-sensor-SHA256SUMS.sig" "$w/other/possessio-sensor-SHA256SUMS"
expect "list signed by another key refused" mirror.gcr.io/library/rockylinux:9 "$w/other" 'SIGNATURE CHECK FAILED'
expect "host without openssl stops unless --hash-only" mirror.gcr.io/library/debian:12 "$w/dist/packages" 'openssl is needed'

# BK-AE10, ST-1082: install and enroll in one command (the console's line): the real collector with enrollment and a minimal CA on the
# host; the "console" approval is the decision file the console writes; then one sensor cycle is accepted with the
# issued certificate.
(cd "$here" && CGO_ENABLED=0 go build -o "$w/bin/" ./cmd/possessio-collector) || { echo "  FAIL collector build"; fail=$((fail + 1)); }
e="$w/enr"; mkdir -p "$e/enroll"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=t-ca -keyout "$e/ca.key" -out "$e/ca.crt" 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=t-enroll-ca \
  -addext basicConstraints=critical,CA:TRUE,pathlen:0 -addext keyUsage=critical,keyCertSign -keyout "$e/eca.key" -out "$e/eca.crt" 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in "$e/eca.key" -out "$e/eca.p8" && chmod 600 "$e/eca.p8"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=collector -keyout "$e/srv.key" -out "$e/srv.crt" 2>/dev/null
printf '{}' >"$e/keys.json"
pin=$(openssl x509 -in "$e/srv.crt" -pubkey -noout | openssl pkey -pubin -outform der | sha256sum | cut -d' ' -f1)
port=${ENROLL_PORT:-19443}
"$w/bin/possessio-collector" -listen "127.0.0.1:$port" -cert "$e/srv.crt" -key "$e/srv.key" -client-ca "$e/ca.crt" -keys "$e/keys.json" \
  -out "$e/collector.jsonl" -enroll-dir "$e/enroll" -enroll-ca-cert "$e/eca.crt" -enroll-ca-key "$e/eca.p8" 2>"$e/collector.err" &
cpid=$!
trap 'kill $cpid 2>/dev/null; rm -rf "$w"' EXIT
enrolls() { # enrolls <image> <id>: approve as the console would, once the request shows up
  code=$(cd "$here" && go run ./test/enrollcode "$e/enroll")
  ( i=0; while [ $i -lt 120 ] && [ ! -f "$e/enroll/pending/$2.json" ]; do sleep 1; i=$((i + 1)); done
    fp=$(sed -n 's/.*"fingerprint":"\([0-9a-f]*\)".*/\1/p' "$e/enroll/pending/$2.json")
    printf '{"by":"test","at":%s,"fingerprint":"%s"}' "$(date +%s)" "$fp" >"$e/enroll/approved/$2.json" ) &
  if out=$(docker run --rm --network host -v "$w/dist:/p:ro" "$1" sh -c "mkdir -p /var/www/html /var/log/nginx && touch /var/log/nginx/access.log && chmod 644 /var/log/nginx/access.log;
      h=--hash-only; command -v openssl >/dev/null && h=; sh /p/i.sh --from /p/packages \$h --collector https://127.0.0.1:$port --pin $pin --code $code --id $2 --wait 2m &&
      su -s /bin/sh possessio-sensor -c 'possessio-sensor run --config /etc/possessio-sensor/sensor.json --once' && grep -q '\"renew\": true' /etc/possessio-sensor/sensor.json" 2>&1) \
     && grep -q "\"sensor\":\"$2\".*\"result\":\"accepted\"\|\"result\":\"accepted\".*\"sensor\":\"$2\"" "$e/collector.jsonl"; then
    echo "  ok   install + enroll + first envelopes accepted ($1)"; pass=$((pass + 1))
  else echo "  FAIL install + enroll ($1): $(printf '%s' "$out" | tail -4)"; fail=$((fail + 1)); fi
}
enrolls mirror.gcr.io/library/debian:12 web-deb
enrolls mirror.gcr.io/library/rockylinux:9 web-rpm
if docker run --rm -v "$w/dist:/p:ro" mirror.gcr.io/library/debian:12 sh -c "sh /p/i.sh --from /p/packages --hash-only --collector https://x:1 --pin 00 --code A --id b" 2>&1 | grep -q 'pin must be'; then
  echo "  ok   bad enrollment data refused before anything is installed"; pass=$((pass + 1))
else echo "  FAIL bad enrollment data"; fail=$((fail + 1)); fi
echo "one-command: $pass ok, $fail failed"
[ "$fail" -eq 0 ]
