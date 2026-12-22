#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Monta a config de teste do Envoy a partir do envoy.yaml que o apps.sh gerou: os hosts virtuais e o buffer do ouvinte
# saem dele sem mudança; filtros (ext_proc no possessio-waf, ext_authz HTTP no servidor de teste) e destinos apontam
# para o loopback do contêiner. Uso: gera-envoy.sh RENDERIZADO SAIDA
set -eu
in=$1 out=$2
conn=$(awk '/per_connection_buffer_limit_bytes:/ { print $2; exit }' "$in")
win=$(awk '/initial_stream_window_size:/ { print $2; exit }' "$in")
streams=$(awk '/max_concurrent_streams:/ { print $2; exit }' "$in")
{
cat <<YAML
static_resources:
  listeners:
  - name: edge
    address: { socket_address: { address: 0.0.0.0, port_value: 10000 } }
    per_connection_buffer_limit_bytes: $conn
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: edge
          codec_type: AUTO
          http2_protocol_options: { max_concurrent_streams: $streams, initial_stream_window_size: $win, initial_connection_window_size: 1048576 }
          http_filters:
          - name: envoy.filters.http.ext_proc
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
              grpc_service: { envoy_grpc: { cluster_name: possessio_waf }, timeout: 0.25s }
              failure_mode_allow: false
              message_timeout: 0.2s
              allow_mode_override: false
              mutation_rules: { disallow_all: true }
              processing_mode: { request_header_mode: SEND, request_body_mode: BUFFERED, request_trailer_mode: SKIP, response_header_mode: SKIP, response_body_mode: NONE, response_trailer_mode: SKIP }
          - name: envoy.filters.http.ext_authz
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
              transport_api_version: V3
              failure_mode_allow: false
              with_request_body: { max_request_bytes: 65536, allow_partial_message: true, pack_as_bytes: true }
              http_service:
                server_uri: { uri: "http://127.0.0.1:19000", cluster: authz, timeout: 1s }
                path_prefix: /authz
                authorization_response:
                  allowed_upstream_headers: { patterns: [ { exact: x-authz-len }, { exact: x-authz-partial } ] }
          - name: envoy.filters.http.router
            typed_config: { "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router }
          route_config:
YAML
awk '/# possessio:routes-begin/ { f = 1; next } /# possessio:routes-end/ { f = 0 } f' "$in" | sed 's/^  //'
cat <<YAML
  clusters:
  - name: possessio_waf
    type: STATIC
    connect_timeout: 1s
    typed_extension_protocol_options:
      envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
        "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
        explicit_http_config: { http2_protocol_options: {} }
    load_assignment: { cluster_name: possessio_waf, endpoints: [ { lb_endpoints: [ { endpoint: { address: { socket_address: { address: 127.0.0.1, port_value: 19192 } } } } ] } ] }
YAML
for c in authz:19000 $(grep -o 'cluster: app_[a-z0-9-]*' "$in" | sort -u | sed 's/cluster: //; s/$/:19001/'); do
  n=${c%%:*} p=${c##*:}
  cat <<YAML
  - name: $n
    type: STATIC
    connect_timeout: 1s
    load_assignment: { cluster_name: $n, endpoints: [ { lb_endpoints: [ { endpoint: { address: { socket_address: { address: 127.0.0.1, port_value: $p } } } } ] } ] }
YAML
done
} >"$out"
