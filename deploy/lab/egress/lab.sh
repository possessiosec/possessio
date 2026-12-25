#!/bin/bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Output guard laboratory (S-0038, ST-1269..ST-1278): the real possessio-egress over mTLS, the filter that apps.sh
# writes on the edge, the pinned Envoy (Docker) and a legacy application with a broken authorization check. Checks that
# observation records the leak and changes nothing the client sees, that promotion blocks, and that demotion and the
# loss of the service behave as documented. Processes and container are taken down at the end; each run writes to a new
# folder under $LAB and removes nothing.
#   LAB=/work/folder [ENVOY_IMAGE=...] deploy/lab/egress/lab.sh
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd -P); root=$(cd "$here/../../.." && pwd -P)
mkdir -p "${LAB:?set LAB to a work folder}"; run=$(mktemp -d "$LAB/run.XXXXXX") || exit 1
IMG=${ENVOY_IMAGE:-envoyproxy/envoy:v1.36.13@sha256:93e25ef06d87a908a1114e8dff9a2b3a3046fbbfda7e644d448d752332633de6}
EDGE=http://127.0.0.1:18381 pids=() ok=0 bad=0 gpid=""
cleanup() { for p in ${pids[@]+"${pids[@]}"} $gpid; do kill "$p" 2>/dev/null; done; docker rm -f egresslab-envoy >/dev/null 2>&1; }
trap cleanup EXIT
t() { if [ "$2" = "$3" ]; then ok=$((ok + 1)); echo "  ok   $1"; else bad=$((bad + 1)); echo "  FAIL $1: [$2], expected [$3]"; fi; }
req() { h=$1; shift; curl -s --noproxy '*' -m 20 -H "host: $h.example.com" "$@"; }
code() { req "$@" -o /dev/null -w '%{http_code}'; }

mkdir -p "$run/etc/shop" "$run/log" "$run/state"; openssl rand -hex 32 >"$run/state.key"
(cd "$root/go" && go build -o "$run/possessio-egress" ./cmd/possessio-egress) || exit 1
bash "$root/deploy/hardening/mtls/lab-ca.sh" "$run/ca" envoy egress >/dev/null 2>&1 || exit 1
"$run/possessio-egress" prepare -app shop -origin https://shop.example.com >"$run/etc/shop/egress.json" <<'JSON' || exit 1
{"routes":[{"id":"conta","prefix":"/conta/","relations":["cross_account","credential_necessity"]}],
 "session":{"login_path":"/login.php","user_field":"username","cookie":"SID","success_location":"index.php"}}
JSON
echo '{"canaries":[{"value":"pcAAAAAAAAAAAAAAAAAAAAAAAAAA","owners":["ana"]},{"value":"pcBBBBBBBBBBBBBBBBBBBBBBBBBB","owners":["bia"]}]}' >"$run/etc/shop/owners.json"
guard() {
  "$run/possessio-egress" serve -dir "$run/etc" -log-dir "$run/log" -state-dir "$run/state" -state-key "$run/state.key" -listen 127.0.0.1:19193 -health 127.0.0.1:19005 \
    -tls-cert "$run/ca/egress/egress.crt" -tls-key "$run/ca/egress/egress.key" -tls-client-ca "$run/ca/ca.crt" \
    -tls-callers spiffe://example.org/possessio/envoy >>"$run/egress.log" 2>&1 & gpid=$!
  for _ in $(seq 50); do curl -s --noproxy '*' -o /dev/null http://127.0.0.1:19005/readyz && return; sleep 0.1; done
}
eval "$(sed -n '/^egress_edge() {/,/^}/p' "$root/deploy/container/apps.sh")"
edge() { # edge open|closed
  egress_edge "$here/envoy-egress-lab.yaml" "shop=$1" | sed 's/address: egress, port_value: 9193/address: host.docker.internal, port_value: 19193/' >"$run/envoy.yaml" || exit 1
  docker rm -f egresslab-envoy >/dev/null 2>&1
  docker create --name egresslab-envoy --add-host=host.docker.internal:host-gateway -p 127.0.0.1:18381:8080 "$IMG" -c /etc/possessio/envoy.yaml --log-level warn >/dev/null || exit 1
  st="$run/stage-$1"; mkdir -p "$st/tls"; cp "$run/envoy.yaml" "$st/"; cp "$run/ca/ca.crt" "$run/ca/envoy/envoy.crt" "$run/ca/envoy/envoy.key" "$st/tls/"; chmod -R a+rX "$st"
  docker cp "$st" egresslab-envoy:/etc/possessio >/dev/null && docker start egresslab-envoy >/dev/null || exit 1
  for _ in $(seq 60); do curl -s --noproxy '*' -o /dev/null "$EDGE/" && return; sleep 0.25; done
  docker logs egresslab-envoy 2>&1 | tail -5; exit 1
}
count() { sleep 0.3; python3 -I -c 'import json,sys
n=0
for l in open(sys.argv[1]):
    e=json.loads(l); n+=e["outcome"]==sys.argv[2] and e["relation"]==sys.argv[3]
print(n)' "$run/log/egress.jsonl" "$1" "$2"; }

EGRESSLAB_PORT=18301 bun "$here/backend.ts" >"$run/backend.log" 2>&1 & pids+=($!)
guard; edge open

echo "== observation"
t "login" "$(code shop "$EDGE/login.php" -d 'username=ana&password=x')" 302
A=(-H 'cookie: SID=s-ana')
t "own record" "$(code shop "$EDGE/conta/?id=1" "${A[@]}")" 200
t "own record gives no finding" "$(count would_block cross_account)" 0
t "record of another customer still goes out" "$(req shop "$EDGE/conta/?id=2" "${A[@]}")" "<td>pcBBBBBBBBBBBBBBBBBBBBBBBBBB</td>"
t "and is recorded" "$(count would_block cross_account)" 1
t "accept-encoding reaches the application as sent" "$(req shop "$EDGE/conta/" "${A[@]}" -H 'accept-encoding: gzip' -D - -o /dev/null | tr -d '\r' | sed -n 's/^x-seen-ae: //p')" gzip
t "300 KB page arrives whole" "$(req shop "$EDGE/conta/grande?id=2" "${A[@]}" | wc -c | tr -d ' ')" "$(curl -s --noproxy '*' "http://127.0.0.1:18301/conta/grande?id=2" | wc -c | tr -d ' ')"
t "and its last line is read" "$(count would_block cross_account)" 2
t "encoded answer passes" "$(code shop "$EDGE/conta/gz?id=2" "${A[@]}")" 200
first=$(req shop -N "$EDGE/conta/eventos" "${A[@]}" -o /dev/null -w '%{time_starttransfer}'); echo "       first event after ${first}s of about 1.6s"
t "server-sent events are not held" "$(python3 -c "print($first < 0.5)")" True
t "other application untouched" "$(req other "$EDGE/conta/" -H 'accept-encoding: gzip' -D - -o /dev/null | tr -d '\r' | sed -n 's/^x-seen-ae: //p')" gzip
kill "$gpid"; wait "$gpid" 2>/dev/null
t "service down: the page still goes out" "$(code shop "$EDGE/conta/?id=1" "${A[@]}")" 200

echo "== enforce"
echo '{"canary":"enforce"}' >"$run/etc/shop/mode.json"; guard; edge closed
req shop "$EDGE/login.php" -d "username=bia&password=x" -o /dev/null # ana logged in before the service stopped
B=(-H 'cookie: SID=s-bia')
t "own record, with the login from before the restart" "$(code shop "$EDGE/conta/?id=1" "${A[@]}")" 200
t "same record with a cookie nobody logged in with" "$(code shop "$EDGE/conta/?id=1" -H "cookie: SID=s-outro")" 403
t "uncompressed copy asked to the application" "$(req shop "$EDGE/conta/" "${A[@]}" -H 'accept-encoding: gzip' -D - -o /dev/null | tr -d '\r' | sed -n 's/^x-seen-ae: //p')" none
t "page outside the covered route, larger than the buffer" "$(code shop "$EDGE/grande" "${A[@]}")" 200
t "covered page larger than the edge can hold" "$(code shop "$EDGE/conta/grande?id=1" "${A[@]}")" 403
t "record of another customer refused" "$(code shop "$EDGE/conta/?id=2" "${A[@]}")" 403
t "without a byte of it" "$(req shop "$EDGE/conta/?id=1" "${B[@]}")" "forbidden"
t "the session is held on every route" "$(code shop "$EDGE/" "${A[@]}")" 403
t "other application untouched" "$(code other "$EDGE/conta/?id=2")" 200
echo '{"canary":"monitor"}' >"$run/etc/shop/mode.json"; sleep 11
t "back to observation: the session is released" "$(code shop "$EDGE/conta/?id=2" "${A[@]}")" 200
kill "$gpid"; wait "$gpid" 2>/dev/null; gpid=""
t "service down with the edge in enforce: refused" "$(code shop "$EDGE/conta/?id=1" "${A[@]}")" 503
t "and the other application answers" "$(code other "$EDGE/")" 200
t "the kept logins show neither user nor cookie" "$(cat "$run"/state/* | grep -ac 'ana\|bia\|s-ana')" 0
t "no value in the logs" "$(cat "$run"/log/* "$run/egress.log" | grep -c 'pcAAAA\|pcBBBB\|"ana"\|"bia"')" 0
docker logs egresslab-envoy 2>&1 | grep -i 'error\|critical' | head -5
echo "lab egress: $ok/$((ok + bad)) ($run)"; [ "$bad" = 0 ]
