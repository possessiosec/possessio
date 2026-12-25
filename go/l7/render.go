// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package l7

import (
	"fmt"
	"strings"
)

// Filter names, header and descriptor keys in the rendered Envoy configuration.
const (
	FilterIdentity            = "possessio.l7.identity"
	FilterLimit               = "possessio.l7.limit"
	FilterLimitParanoia       = "possessio.l7.limit_paranoia"
	FilterDeviceLimit         = "possessio.l7.device_limit"
	FilterDeviceLimitParanoia = "possessio.l7.device_limit_paranoia"

	// CertHeader carries the SHA-256 of the certificate Envoy validated in the handshake. The identity filter removes
	// any client copy first, so a client cannot spend another device's bucket (ST-292).
	CertHeader = "possessio-l7-cert"
	// DeviceMetadata is the dynamic metadata key the gate returns on allow: the validated device key (ST-293).
	DeviceMetadata = "possessio-device"

	// BodyLimit is the largest declared body Envoy lets through to the WAF: possessio-waf's reference limit (64 KiB).
	BodyLimit = 64 << 10
	// MaxTrackedKeys bounds each wildcard descriptor's LRU in Envoy (max_dynamic_descriptors).
	MaxTrackedKeys = 20000
	// RetryAfterLimited and RetryAfterOverload are the Retry-After seconds of 429 and of 503 for overload.
	RetryAfterLimited  = 1
	RetryAfterOverload = 5
	// MaxHeapBytes and MaxDownstreamConnections are the overload manager's reference ceilings per Envoy.
	MaxHeapBytes             = 1 << 30
	MaxDownstreamConnections = 50000
	// ListenerConnections caps the edge listener (runtime key envoy.resource_limits.listener.edge.connection_limit).
	ListenerConnections = 20000
)

// AllowedMethods are the methods the reference lets through; anything else is 405 before any filter that costs.
var AllowedMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

// ControlBytePathRegex matches a :path that carries a control byte the edge refuses with 400 before any filter, in
// every WAF mode and with the WAF filter removed (BK-L7-65, BK-WAF67, ST-769): in the path, every C0 control and DEL,
// raw or percent-encoded, behind any chain of %25 and in IIS's %u00XX form; in the query, the same without TAB, LF
// and CR, which a GET form sends from a textarea. Envoy's codecs already refuse raw controls and normalize_path
// refuses %00 in the path; %00 in the query, %2500, %u0000 and the other encoded controls pass them (nginx
// CVE-2026-141133). Full match, RE2. The WAF refuses the same bytes in headers and in a form or JSON body
// (go/waf control.go).
const ControlBytePathRegex = `(?s)^(?:[^?]*(?:[\x00-\x1f\x7f]|%(?:25)*(?:[01][0-9A-Fa-f]|7[Ff]|[Uu]00(?:[01][0-9A-Fa-f]|7[Ff])))` +
	`|[^?]*\?.*(?:[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|%(?:25)*(?:0[0-8BbCcEeFf]|1[0-9A-Fa-f]|7[Ff]|[Uu]00(?:0[0-8BbCcEeFf]|1[0-9A-Fa-f]|7[Ff])))).*$`

// Maintenance (BK-OP63). MaintenanceKey is the runtime key, 0 or 100, that turns the page on.
const (
	FilterMaintenance     = "possessio.maintenance"
	MaintenanceKey        = "possessio.maintenance.percent"
	RetryAfterMaintenance = 10
)

// maintenancePage says so in three languages and tries again by itself. It loads nothing and names nothing.
// Single quotes only: the edge checker (check-edge-tls.sh) reads no escape inside a flow scalar.
const maintenancePage = `<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><meta http-equiv='refresh' content='10'><meta name='robots' content='noindex'><title>Under maintenance</title><style>body{font:18px/1.6 system-ui,sans-serif;max-width:34rem;margin:15vh auto;padding:0 1.5rem;color:#222;background:#fff}h1{font-size:1.5rem}</style></head><body><main><h1>Under maintenance</h1><p>We are updating this service. It will be back in a moment, and this page will reload by itself.</p><p lang='pt-BR'>Em manutenção. Estamos atualizando este serviço. Ele volta em instantes, e esta página recarrega sozinha.</p><p lang='es'>En mantenimiento. Estamos actualizando este servicio. Volverá en unos instantes y esta página se recargará sola.</p></main></body></html>`

// RouteClasses are the classes a route may declare with RouteClassLine; routes without a class only get the
// address, certificate and device buckets.
var RouteClasses = []string{"sensitive", "unknown"}

// BlockNames are the regions of an Envoy YAML that Render owns, between `# possessio-l7:begin NAME` and
// `# possessio-l7:end NAME`.
var BlockNames = []string{"listener", "hcm", "route-config", "vhost", "early-routes", "pre-auth", "post-auth",
	"backend-breakers", "waf-breakers", "overload", "runtime"}

// RouteClassLine is the line a route carries to take the per-address bucket of its class.
func RouteClassLine(class string) string {
	return "rate_limits: [ { actions: [ { generic_key: { descriptor_key: possessio_class, descriptor_value: " + class +
		" } }, { remote_address: {} } ] } ]"
}

func bucket(b Bucket) string {
	return fmt.Sprintf("{ max_tokens: %d, tokens_per_fill: %d, fill_interval: 1s }", b.Burst, b.PerSecond)
}

func indent(n int, s string) string {
	pad := strings.Repeat(" ", n)
	var out strings.Builder
	for _, l := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
		if l == "" {
			out.WriteString("\n")
			continue
		}
		out.WriteString(pad + l + "\n")
	}
	return out.String()
}

func limitFilter(name, statPrefix, key string, enabled int, stage int, p Profile) string {
	runtime := fmt.Sprintf("{ runtime_key: %s, default_value: { numerator: %d, denominator: HUNDRED } }", key, enabled)
	var d strings.Builder
	consume := "true"
	if stage == 0 {
		fmt.Fprintf(&d, "- entries: [ { key: remote_address } ]\n  token_bucket: %s\n", bucket(p.PerIP))
		fmt.Fprintf(&d, "- entries: [ { key: possessio_cert } ]\n  token_bucket: %s\n", bucket(p.PerCert))
		fmt.Fprintf(&d, "- entries: [ { key: possessio_class, value: sensitive }, { key: remote_address } ]\n  token_bucket: %s\n", bucket(p.Sensitive))
		fmt.Fprintf(&d, "- entries: [ { key: possessio_class, value: unknown }, { key: remote_address } ]\n  token_bucket: %s\n", bucket(p.Unknown))
	} else {
		// After the gate the listener floor was already spent before the WAF; the default bucket only applies when the
		// gate returned no device key.
		consume = "false"
		fmt.Fprintf(&d, "- entries: [ { key: %s } ]\n  token_bucket: %s\n", DeviceMetadata, bucket(p.PerDevice))
	}
	return fmt.Sprintf(`- name: %s
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
    stat_prefix: %s
    stage: %d
    vh_rate_limits: INCLUDE
    filter_enabled: %s
    filter_enforced: %s
    always_consume_default_token_bucket: %s
    max_dynamic_descriptors: %d
    token_bucket: %s
    descriptors:
%s`, name, statPrefix, stage, runtime, runtime, consume, MaxTrackedKeys, bucket(p.Listener), indent(4, d.String()))
}

// yamlQuoted escapes s for the inside of a YAML double-quoted scalar.
func yamlQuoted(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
}

func disabledFilters() string {
	return `typed_per_filter_config:
  envoy.filters.http.ext_proc:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExtProcPerRoute
    disabled: true
  envoy.filters.http.ext_authz:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
    disabled: true
`
}

// Render returns the Envoy YAML of every block, already indented for the reference layout (S-0029).
func Render(normal, paranoia Profile) (map[string]string, error) {
	if err := CheckTightens(normal, paranoia); err != nil {
		return nil, err
	}
	b := map[string]string{}

	b["listener"] = indent(4, fmt.Sprintf(`# S-0029: read buffer per connection the size of the body the WAF and the gate hold whole (BodyLimit): Envoy caps
# a buffered HTTP/1.1 body at this buffer, not at per_request_buffer_limit_bytes. Backend connections stay at 32 KiB.
per_connection_buffer_limit_bytes: %d`, BodyLimit))

	b["hcm"] = indent(10, fmt.Sprintf(`# S-0029: cheap refusals before any filter: header size and count, slow clients, HTTP/2 abuse.
# Header size, header count and HTTP/2 streams also satisfy BK-EX22 (S-0028, deploy/hardening/check-edge-tls.sh).
max_request_headers_kb: 32
request_headers_timeout: 5s
request_timeout: 30s
stream_idle_timeout: 15s
delayed_close_timeout: 1s
drain_timeout: 5s
common_http_protocol_options:
  idle_timeout: 60s
  max_headers_count: 100
  max_requests_per_connection: 1000
  # a_b and a-b reach some backends as the same name; drop the underscore form instead of passing an alias
  headers_with_underscores_action: DROP_HEADER
http2_protocol_options:
  max_concurrent_streams: 100
  initial_stream_window_size: 65536
  initial_connection_window_size: 1048576
  max_outbound_frames: 10000
  max_outbound_control_frames: 1000
  max_consecutive_inbound_frames_with_empty_payload: 1
  max_inbound_priority_frames_per_stream: 100
  max_inbound_window_update_frames_per_data_frame_sent: 10
# 429 from a token bucket and 503 from the breakers, the overload manager or a failing WAF/gate call always carry
# Retry-After. ADD_IF_ABSENT keeps the gate's own Retry-After and body on its 503 (BK-X21). Only the token bucket's
# 429 (flag RL) becomes the JSON body: the gate's challenge is also a 429 (ext_authz denied, flag UAEX) and keeps its
# own page and headers, or a browser could never solve it.
# BK-OP63: the maintenance answer (flag FI, only the filter %s gives it) is a page for a browser and JSON for an app.
local_reply_config:
  mappers:
  - filter: { and_filter: { filters: [ { response_flag_filter: { flags: [ FI ] } }, { header_filter: { header: { name: accept, string_match: { contains: text/html, ignore_case: true } } } } ] } }
    status_code: 503
    headers_to_add:
    - header: { key: retry-after, value: "%d" }
      append_action: ADD_IF_ABSENT
    - header: { key: cache-control, value: no-store }
    - header:
        key: content-security-policy
        value: "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    body: { inline_string: "%s" }
    body_format_override: { text_format: "%%LOCAL_REPLY_BODY%%", content_type: "text/html; charset=utf-8" }
  - filter: { response_flag_filter: { flags: [ FI ] } }
    status_code: 503
    headers_to_add:
    - header: { key: retry-after, value: "%d" }
      append_action: ADD_IF_ABSENT
    - header: { key: cache-control, value: no-store }
    body: { inline_string: '{"error":"temporarily_unavailable","reason":"unavailable.MAINTENANCE"}' }
    body_format_override: { text_format: "%%LOCAL_REPLY_BODY%%", content_type: application/json }
  - filter: { and_filter: { filters: [ { status_code_filter: { comparison: { op: EQ, value: { default_value: 429, runtime_key: possessio.l7.status_429 } } } }, { response_flag_filter: { flags: [ RL ] } } ] } }
    headers_to_add:
    - header: { key: retry-after, value: "%d" }
      append_action: ADD_IF_ABSENT
    body: { inline_string: '{"error":"rate_limited"}' }
    body_format_override: { text_format: "%%LOCAL_REPLY_BODY%%", content_type: application/json }
  - filter: { response_flag_filter: { flags: [ UO, OM ] } }
    status_code: 503
    headers_to_add:
    - header: { key: retry-after, value: "%d" }
      append_action: ADD_IF_ABSENT
    body: { inline_string: '{"error":"temporarily_unavailable","reason":"unavailable.OVERLOAD"}' }
    body_format_override: { text_format: "%%LOCAL_REPLY_BODY%%", content_type: application/json }
  - filter: { status_code_filter: { comparison: { op: EQ, value: { default_value: 503, runtime_key: possessio.l7.status_503 } } } }
    headers_to_add:
    - header: { key: retry-after, value: "%d" }
      append_action: ADD_IF_ABSENT
  # a WAF or gate call that timed out (ext_proc message_timeout) is 504: same advice to come back later
  - filter: { status_code_filter: { comparison: { op: EQ, value: { default_value: 504, runtime_key: possessio.l7.status_504 } } } }
    headers_to_add:
    - header: { key: retry-after, value: "%d" }
      append_action: ADD_IF_ABSENT`,
		FilterMaintenance, RetryAfterMaintenance, yamlQuoted(maintenancePage), RetryAfterMaintenance,
		RetryAfterLimited, RetryAfterOverload, RetryAfterOverload, RetryAfterOverload))

	b["route-config"] = indent(12, fmt.Sprintf(`# S-0029: the certificate key never reaches the backend.
request_headers_to_remove: [ %s ]`, CertHeader))

	b["vhost"] = indent(14, fmt.Sprintf(`# S-0029: keys of the token buckets. Stage 0 before the WAF and the gate, stage 1 after the gate.
per_request_buffer_limit_bytes: %d
rate_limits:
- actions: [ { remote_address: {} } ]
- actions: [ { request_headers: { header_name: %s, descriptor_key: possessio_cert, skip_if_absent: true } } ]
- stage: 1
  actions: [ { metadata: { descriptor_key: %s, metadata_key: { key: envoy.filters.http.ext_authz, path: [ { key: %s } ] }, source: DYNAMIC, skip_if_absent: true } } ]`,
		BodyLimit, CertHeader, DeviceMetadata, DeviceMetadata))

	b["early-routes"] = indent(14, fmt.Sprintf(`# S-0029: refused before the deceive lookup, the WAF and the gate; nothing reaches the backend.
# BK-L7-65: a control byte in :path (raw, %%XX, %%25 chains, %%u00XX) is 400 in every WAF mode, the filter removed too.
- match: { prefix: "/", headers: [ { name: ":path", string_match: { safe_regex: { regex: "%s" } } } ] }
  direct_response: { status: 400 }
%s- match: { prefix: "/", headers: [ { name: ":method", string_match: { safe_regex: { regex: "^(%s)$" } }, invert_match: true } ] }
  direct_response: { status: 405 }
%s- match: { prefix: "/", headers: [ { name: content-length, range_match: { start: %d, end: 9223372036854775807 } } ] }
  direct_response: { status: 413 }
%s`, yamlQuoted(ControlBytePathRegex), indent(2, disabledFilters()), strings.Join(AllowedMethods, "|"), indent(2, disabledFilters()),
		BodyLimit+1, indent(2, disabledFilters())))

	b["pre-auth"] = indent(10, fmt.Sprintf(`# S-0029: per-key token buckets before the deceive lookup, the WAF and the gate (cheapest first). The normal
# limits always apply; the paranoia set adds to them when the posture layer switches %s on.
# BK-OP63: first of all, the maintenance switch. Off (0) unless the maintenance layer says 100; then every request is
# answered here and none reaches the WAF, the gate or the application.
- name: %s
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault
    abort: { http_status: 503, percentage: { numerator: 0, denominator: HUNDRED } }
    abort_percent_runtime: %s
- name: %s
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation
    mutations:
      request_mutations:
      - remove: %s
      - append:
          header: { key: %s, value: "%%DOWNSTREAM_PEER_FINGERPRINT_256%%" }
          append_action: ADD_IF_ABSENT
%s%s`, ParanoiaKey, FilterMaintenance, MaintenanceKey, FilterIdentity, CertHeader, CertHeader,
		limitFilter(FilterLimit, "possessio_l7_normal", NormalKey, 100, 0, normal),
		limitFilter(FilterLimitParanoia, "possessio_l7_paranoia", ParanoiaKey, 0, 0, paranoia)))

	b["post-auth"] = indent(10, "# S-0029: per validated device, after the gate (its key cannot be spent by another device).\n"+
		limitFilter(FilterDeviceLimit, "possessio_l7_device_normal", NormalKey, 100, 1, normal)+
		limitFilter(FilterDeviceLimitParanoia, "possessio_l7_device_paranoia", ParanoiaKey, 0, 1, paranoia))

	n := normal.Backend
	b["backend-breakers"] = indent(4, fmt.Sprintf(`# S-0029: concurrency ceiling of the legacy backend; overflow is 503 with Retry-After. Paranoia lowers it through
# the runtime keys circuit_breakers.%s.default.*.
circuit_breakers:
  thresholds:
  - priority: DEFAULT
    max_connections: %d
    max_pending_requests: %d
    max_requests: %d
    max_retries: %d
    track_remaining: true
per_connection_buffer_limit_bytes: 32768`, BackendCluster, n.MaxConnections, n.MaxPendingRequests, n.MaxRequests, n.MaxRetries))

	// Every request waiting for the backend keeps its ext_proc stream to the WAF open (measured in deploy/lab/l7), so
	// the WAF cluster's breaker must sit above the backend's ceiling, or the WAF trips first and the backend ceiling
	// never answers.
	waf := 2 * (n.MaxRequests + n.MaxPendingRequests)
	b["waf-breakers"] = indent(4, fmt.Sprintf(`# S-0029: above the backend ceiling (2 x (max_requests + max_pending_requests) of the backend).
circuit_breakers:
  thresholds:
  - priority: DEFAULT
    max_connections: 64
    max_pending_requests: %d
    max_requests: %d
    track_remaining: true`, n.MaxPendingRequests, waf))

	b["overload"] = fmt.Sprintf(`# S-0029: overload manager. Past 90 %% of the heap Envoy returns memory, scales idle timers down and resets the
# streams holding the most memory; past 95 %% it stops new requests (503 with Retry-After); past 98 %% it stops
# accepting connections. The connection ceiling holds whatever the heap says.
overload_manager:
  refresh_interval: 0.25s
  buffer_factory_config: { minimum_account_to_track_power_of_two: 20 }
  resource_monitors:
  - name: envoy.resource_monitors.fixed_heap
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.resource_monitors.fixed_heap.v3.FixedHeapConfig
      max_heap_size_bytes: %d
  - name: envoy.resource_monitors.global_downstream_max_connections
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.resource_monitors.downstream_connections.v3.DownstreamConnectionsConfig
      max_active_downstream_connections: %d
  actions:
  - name: envoy.overload_actions.shrink_heap
    triggers: [ { name: envoy.resource_monitors.fixed_heap, threshold: { value: 0.90 } } ]
  - name: envoy.overload_actions.reduce_timeouts
    triggers: [ { name: envoy.resource_monitors.fixed_heap, scaled: { scaling_threshold: 0.80, saturation_threshold: 0.95 } } ]
    typed_config:
      "@type": type.googleapis.com/envoy.config.overload.v3.ScaleTimersOverloadActionConfig
      timer_scale_factors:
      - { timer: HTTP_DOWNSTREAM_CONNECTION_IDLE, min_scale: { value: 25 } }
      - { timer: HTTP_DOWNSTREAM_STREAM_IDLE, min_scale: { value: 25 } }
  - name: envoy.overload_actions.reset_high_memory_stream
    triggers: [ { name: envoy.resource_monitors.fixed_heap, scaled: { scaling_threshold: 0.90, saturation_threshold: 0.98 } } ]
  - name: envoy.overload_actions.disable_http_keepalive
    triggers: [ { name: envoy.resource_monitors.fixed_heap, threshold: { value: 0.92 } } ]
  - name: envoy.overload_actions.stop_accepting_requests
    triggers: [ { name: envoy.resource_monitors.fixed_heap, threshold: { value: 0.95 } } ]
  loadshed_points:
  - name: envoy.load_shed_points.tcp_listener_accept
    triggers: [ { name: envoy.resource_monitors.fixed_heap, threshold: { value: 0.98 } } ]
`, MaxHeapBytes, MaxDownstreamConnections)

	b["runtime"] = fmt.Sprintf(`# S-0029: the static layer holds the HTTP/2 premature-reset limits (rapid reset) and the listener ceiling; the
# posture layer is the only place the paranoia switch and the lowered breakers come from, written by the bundle
# applier (possessio-l7 runtime). There is no admin layer: a local admin call cannot loosen a limit.
# /etc/envoy/runtime is created by the installer before Envoy starts: owner the writer (gate sync or possessio-l7),
# group shared with Envoy (default gid 1729, possessio-l7), mode 2750; the layer inside is 0750/0640 (BK-L7-22).
layered_runtime:
  layers:
  - name: static
    static_layer:
      overload.premature_reset_total_stream_count: 100
      overload.premature_reset_min_stream_lifetime_seconds: 1
      envoy.resource_limits.listener.edge.connection_limit: %d
  - name: posture
    disk_layer: { symlink_root: /etc/envoy/runtime/current, subdirectory: envoy }
  # BK-OP63: written only by the host (deploy/hardening/compose/rollover.sh) while a component is being replaced.
  - name: maintenance
    disk_layer: { symlink_root: /etc/envoy/runtime/maintenance, subdirectory: envoy }
`, ListenerConnections)
	return b, nil
}

// ReplaceBlocks replaces the content of every marked block with the rendered one. Unknown or unterminated blocks are
// errors.
func ReplaceBlocks(text string, blocks map[string]string) (string, error) {
	lines := strings.SplitAfter(text, "\n")
	var out strings.Builder
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		out.WriteString(l)
		name, ok := strings.CutPrefix(strings.TrimSpace(l), "# possessio-l7:begin ")
		if !ok {
			continue
		}
		content, known := blocks[name]
		if !known {
			return "", fmt.Errorf("unknown possessio-l7 block %q", name)
		}
		end := -1
		for j := i + 1; j < len(lines); j++ {
			if strings.TrimSpace(lines[j]) == "# possessio-l7:end "+name {
				end = j
				break
			}
		}
		if end < 0 {
			return "", fmt.Errorf("%w: %s", errMissing, name)
		}
		out.WriteString(reindent(content, len(l)-len(strings.TrimLeft(l, " "))))
		i = end - 1
	}
	return out.String(), nil
}

// reindent moves a rendered block to the depth of its marker: Render writes each block at the depth of the reference
// configuration (deploy/envoy/envoy.yaml), and a configuration that nests the same section deeper (the installed
// edge, deploy/hardening/mtls/envoy-production.yaml) carries it at its own depth. Empty lines stay empty.
func reindent(content string, depth int) string {
	lines := strings.SplitAfter(content, "\n")
	min := -1
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		if n := len(l) - len(strings.TrimLeft(l, " ")); min < 0 || n < min {
			min = n
		}
	}
	if min < 0 || min == depth {
		return content
	}
	var b strings.Builder
	for _, l := range lines {
		switch {
		case strings.TrimSpace(l) == "":
			b.WriteString(l)
		case depth > min:
			b.WriteString(strings.Repeat(" ", depth-min) + l)
		default:
			b.WriteString(l[min-depth:])
		}
	}
	return b.String()
}

// RenderedBlocks lists the block names present in text, in order.
func RenderedBlocks(text string) []string {
	var names []string
	for _, l := range strings.Split(text, "\n") {
		if name, ok := strings.CutPrefix(strings.TrimSpace(l), "# possessio-l7:begin "); ok {
			names = append(names, name)
		}
	}
	return names
}
