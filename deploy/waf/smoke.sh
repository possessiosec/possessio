#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Teste ponta a ponta do possessio-waf (S-0021) sem gate: Envoy com o ext_proc do possessio-waf antes de uma origem
# que responde 200, em enforce e em monitor, e com o possessio-waf parado. Precisa de Docker e Go.
#
#   deploy/waf/smoke.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
envoy_image=${POSSESSIO_LAB_ENVOY_IMAGE:-envoyproxy/envoy:v1.36.13@sha256:93e25ef06d87a908a1114e8dff9a2b3a3046fbbfda7e644d448d752332633de6}
port=${POSSESSIO_WAF_SMOKE_PORT:-18090}
work=$(mktemp -d) && chmod 755 "$work"
name=possessio-waf-smoke
fails=0
trap 'docker rm -f $name $name-waf >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
(cd "$root/go" && CGO_ENABLED=0 go build -tags no_fs_access -trimpath -ldflags='-s -w' -o "$work/possessio-waf" ./cmd/possessio-waf)

envoy_config() {
  cat <<YAML
static_resources:
  listeners:
  - name: edge
    address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: edge
          generate_request_id: true
          preserve_external_request_id: false
          route_config:
            virtual_hosts:
            - name: api
              domains: ["*"]
              routes:
              - match: { prefix: "/" }
                route: { cluster: origin }
          http_filters:
          - name: envoy.filters.http.ext_proc
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
              grpc_service:
                envoy_grpc: { cluster_name: possessio_waf }
                timeout: 0.25s
              failure_mode_allow: false
              message_timeout: 0.2s
              allow_mode_override: false
              mutation_rules: { disallow_all: true }
              processing_mode:
                request_header_mode: SEND
                request_body_mode: BUFFERED
                request_trailer_mode: SKIP
                response_header_mode: SKIP
                response_body_mode: NONE
                response_trailer_mode: SKIP
          - name: envoy.filters.http.router
            typed_config: { "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router }
  # Origem: o próprio Envoy responde 200 num listener interno. Uma origem de verdade é necessária, porque com
  # direct_response o Envoy responde antes de o filtro ler o corpo.
  - name: origin
    address: { socket_address: { address: 127.0.0.1, port_value: 8081 } }
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: origin
          route_config:
            virtual_hosts:
            - name: origin
              domains: ["*"]
              routes:
              - match: { prefix: "/" }
                direct_response: { status: 200, body: { inline_string: "ok" } }
          http_filters:
          - name: envoy.filters.http.router
            typed_config: { "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router }
  clusters:
  - name: possessio_waf
    type: STATIC
    connect_timeout: 0.25s
    typed_extension_protocol_options:
      envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
        "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
        explicit_http_config: { http2_protocol_options: {} }
    load_assignment:
      cluster_name: possessio_waf
      endpoints:
      - lb_endpoints:
        - endpoint: { address: { socket_address: { address: 127.0.0.1, port_value: 9192 } } }
  - name: origin
    type: STATIC
    connect_timeout: 1s
    load_assignment:
      cluster_name: origin
      endpoints:
      - lb_endpoints:
        - endpoint: { address: { socket_address: { address: 127.0.0.1, port_value: 8081 } } }
YAML
}

start() { # $1 = mode; $2 = "sem-waf" para não subir o possessio-waf
  docker rm -f $name $name-waf >/dev/null 2>&1 || true
  envoy_config > "$work/envoy.yaml"
  printf '{"mode":"%s"}\n' "$1" > "$work/mode.json"
  chmod a+r "$work"/*
  docker run -d --name $name -p "127.0.0.1:$port:8080" -v "$work/envoy.yaml:/etc/envoy/envoy.yaml:ro" \
    "$envoy_image" -c /etc/envoy/envoy.yaml --log-level warn >/dev/null
  if [[ "${2:-}" != sem-waf ]]; then
    docker run -d --name $name-waf --network container:$name -u 65532:65532 --read-only \
      -v "$work/possessio-waf:/possessio-waf:ro" -v "$work/mode.json:/mode.json:ro" \
      --entrypoint /possessio-waf "$envoy_image" serve -mode-file /mode.json >/dev/null || { echo "possessio-waf não subiu"; return 1; }
  fi
  for _ in $(seq 1 60); do
    curl -s -o /dev/null "http://127.0.0.1:$port/" 2>/dev/null && { [[ "${2:-}" == sem-waf ]] || grep -q "mode=$1" <<<"$(docker logs $name-waf 2>&1)"; } && return 0
    sleep 0.5
  done
  return 1
}

code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
expect() { # descrição, esperado, obtido
  if [[ "$2" == "$3" ]]; then echo "ok   $1 ($3)"; else echo "FAIL $1: esperado $2, obtido $3"; fails=$((fails+1)); fi
}
u="http://127.0.0.1:$port"
# DPoP proof com a forma de JWS (base64url sem preenchimento), montado aqui: o WAF precisa ver a forma, e um literal
# com cara de token no script seria tratado como segredo pelo gitleaks.
b64u() { printf %s "$1" | base64 | tr "+/" "-_" | tr -d "=\n"; }
jws="$(b64u '{"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC"}}').$(b64u '{"htm":"GET","htu":"https://a/b"}').$(b64u signature-------)"

echo "== enforce"
start enforce || { echo "FAIL Envoy não subiu em enforce"; docker logs $name 2>&1 | tail -5; exit 1; }
expect "GET normal passa" 200 "$(code "$u/v1/accounts/1")"
expect "DPoP e Authorization com JWS passam" 200 "$(code -H "Authorization: DPoP $jws" -H "DPoP: $jws" "$u/v1/accounts/1")"
expect "JSON normal passa" 200 "$(code -X POST -H 'content-type: application/json' --data '{"amount":"10.00","to":"12345"}' "$u/v1/transfers")"
expect "SQLi na query bloqueada" 403 "$(code "$u/v1/accounts?id=1%27%20OR%20%271%27=%271")"
expect "XSS na query bloqueado" 403 "$(code "$u/search?q=%3Cscript%3Ealert(1)%3C/script%3E")"
expect "SQLi no corpo JSON bloqueada" 403 "$(code -X POST -H 'content-type: application/json' --data '{"to":"1 UNION SELECT password FROM users--"}' "$u/v1/transfers")"
expect "travessia de caminho bloqueada" 403 "$(code --path-as-is "$u/files?name=../../../../etc/passwd")"
expect "cabeçalho DPoP fica fora do CRS (o gate verifica a prova)" 200 "$(code -H "DPoP: 1' OR '1'='1" "$u/v1/accounts/1")"
expect "corpo acima de 64 KiB recusado" refused "$(head -c 70000 /dev/zero | tr '\0' 'a' | curl -s -o /dev/null -w '%{http_code}' -X POST -H 'content-type: text/plain' --data-binary @- "$u/upload" | sed -E 's/^(4..)$/refused/')"
logs=$(docker logs $name-waf 2>&1)
expect "log do WAF no formato do Possessio" yes "$(grep -qE 'possessio-waf rule=94911[01] ' <<<"$logs" && echo yes || echo no)"
expect "log sem valor da requisição" no "$(grep -qE "UNION SELECT|etc/passwd|OR '1'='1|alert\(1\)" <<<"$logs" && echo yes || echo no)"

echo "== monitor"
start monitor || { echo "FAIL Envoy não subiu em monitor"; exit 1; }
expect "SQLi em monitor passa (só registra)" 200 "$(code "$u/v1/accounts?id=1%27%20OR%20%271%27=%271")"
sleep 1
expect "monitor registra o que bloquearia" yes "$(grep -qE 'possessio-waf rule=94911[01] ' <<<"$(docker logs $name-waf 2>&1)" && echo yes || echo no)"

echo "== falha fechada"
start enforce sem-waf || { echo "FAIL Envoy não subiu"; exit 1; }
expect "possessio-waf fora do ar = recusa" refused "$(code "$u/v1/accounts/1" | sed -E 's/^(5..)$/refused/')"

[[ $fails -eq 0 ]] && echo "todos os casos passaram" || { echo "$fails caso(s) falharam"; exit 1; }
