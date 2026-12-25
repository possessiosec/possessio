#!/bin/bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Cost of the output guard at the edge (S-0038): the service runs beside the Envoy, over mTLS, as in the installation,
# and the application is a fixed 16 KiB answer from the same Envoy. Uses the folder of a finished lab.sh run.
#   deploy/lab/egress/cost.sh /work/folder/run.XXXXXX [requests]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd -P); root=$(cd "$here/../../.." && pwd -P)
run=$(cd "${1:?folder of a lab.sh run}" && pwd -P)
IMG=${ENVOY_IMAGE:-envoyproxy/envoy:v1.36.13@sha256:93e25ef06d87a908a1114e8dff9a2b3a3046fbbfda7e644d448d752332633de6}
st=$(mktemp -d "$run/cost.XXXXXX"); mkdir -p "$st/tls" "$st/log" "$st/etc/shop"
trap 'docker rm -f egresslab-cost >/dev/null 2>&1' EXIT
arch=$(docker version --format '{{.Server.Arch}}')
(cd "$root/go" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -o "$st/possessio-egress" ./cmd/possessio-egress)
cp "$run/etc/shop/egress.json" "$run/etc/shop/owners.json" "$st/etc/shop/"
cp "$run/ca/ca.crt" "$run/ca/envoy/envoy.crt" "$run/ca/envoy/envoy.key" "$run/ca/egress/egress.crt" "$run/ca/egress/egress.key" "$st/tls/"
eval "$(sed -n '/^egress_edge() {/,/^}/p' "$root/deploy/container/apps.sh")"
egress_edge "$here/envoy-egress-lab.yaml" shop=open | python3 -I -c '
import sys
s = sys.stdin.read().replace("address: egress, port_value: 9193", "address: 127.0.0.1, port_value: 9193").replace("address: host.docker.internal, port_value: 18301", "address: 127.0.0.1, port_value: 8081")
body = ("<p>row of the page</p> " * 713)[:16384].ljust(16384)
s = s.replace("  listeners:\n", """  listeners:
  - name: app
    address: { socket_address: { address: 127.0.0.1, port_value: 8081 } }
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: app
          route_config:
            max_direct_response_body_size_bytes: 32768
            virtual_hosts: [ { name: app, domains: ["*"], routes: [ { match: { prefix: "/" }, direct_response: { status: 200, body: { inline_string: "%s" } }, response_headers_to_add: [ { header: { key: content-type, value: text/html }, append_action: OVERWRITE_IF_EXISTS_OR_ADD } ] } ] } ]
          http_filters: [ { name: envoy.filters.http.router, typed_config: { "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router } } ]
""" % body, 1)
sys.stdout.write(s)' >"$st/envoy.yaml"
chmod -R a+rX "$st"; chmod 0777 "$st/log"; chmod a+rx "$st/possessio-egress"
docker create --name egresslab-cost --user 0 -e ENVOY_UID=0 -p 127.0.0.1:18382:8080 "$IMG" -c /etc/possessio/envoy.yaml --log-level warn >/dev/null
docker cp "$st" egresslab-cost:/etc/possessio >/dev/null; docker start egresslab-cost >/dev/null
docker exec -d egresslab-cost /etc/possessio/possessio-egress serve -dir /etc/possessio/etc -log-dir /etc/possessio/log -listen 127.0.0.1:9193 \
  -tls-cert /etc/possessio/tls/egress.crt -tls-key /etc/possessio/tls/egress.key -tls-client-ca /etc/possessio/tls/ca.crt -tls-callers spiffe://example.org/possessio/envoy
sleep 3
bun "$here/cost.ts" http://127.0.0.1:18382 "${2:-1500}"
sleep 11; docker exec egresslab-cost cat /etc/possessio/log/status.json | python3 -I -c 'import json,sys; a=json.load(sys.stdin)["apps"][0]["counts"]; print("read by the service:", a["responses"], "skipped:", a.get("skipped", 0))'
docker stats --no-stream --format 'memory of Envoy and the service: {{.MemUsage}}' egresslab-cost
