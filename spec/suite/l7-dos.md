# Layer 7 denial of service: limits in front of the legacy backend

**English** · [Português (Brasil)](l7-dos.pt-BR.md)

> Draft 0.1.0 · 2026-11-29 · decision [S-0029](adr/S-0029-l7-dos.md) (**accepted** 2026-11-29). Code in `go/l7` and `go/cmd/possessio-l7`; gate key in `go/gate`; reference in `deploy/envoy/envoy.yaml`; load lab in `deploy/lab/l7`.

## 1. Why

Every request that reaches the legacy backend paid for the WAF, the gate and often the guard, and the backend has few workers. Without limits, one client keeps the WAF busy, a few hundred slow requests hold every backend worker, and Envoy itself can run out of memory. This spec puts cheap refusals, token buckets and ceilings in Envoy, in front of everything that costs, with no cache and no shared counter store, and a `paranoia` profile that only tightens.

## 2. Who does what (`BK-L7-0x`)

| Layer | Handles | Possessio's part |
|---|---|---|
| CDN, F5 Distributed Cloud, cloud anti-DDoS | L3/L4 floods, reflection, HTTP floods beyond one site, bot management, per-source connection limits, geography | none: it expects the items of BK-L7-02 |
| Envoy (this spec) | Per-address, per-device and per-route buckets, cheap refusals, ceilings, overload | everything below |
| Gate, WAF, guard | Identity, possession, signatures, contracts | the validated device key for the bucket after the gate |
| Legacy backend | Business rules | nothing new |

| ID | Rule |
|---|---|
| BK-L7-01 | Volumetric DDoS (L3/L4, HTTP floods of a size no single site absorbs) is handled by the edge in front: CDN, F5 Distributed Cloud, the cloud's anti-DDoS or an equivalent. Possessio does not scrub traffic and does not claim to. |
| BK-L7-02 | What Possessio expects from that edge: (a) the client address written by the edge alone: Envoy trusts exactly the number of hops the edge adds (`xff_num_trusted_hops`) and its listener accepts connections only from the edge's ranges or over mTLS from the edge; with Envoy as the TLS edge itself, the TCP peer is the address (`use_remote_address`, the reference); (b) the device certificate only from a TLS session that ends at Envoy (TCP passthrough at the edge), or from an edge header turned into XFCC only on an authenticated hop (edge→Envoy mTLS); never from an unauthenticated hop (BK-E11); (c) per-source connection limits and slow-client protection at scale; (d) 429 and 503 with `Retry-After` passed to the client unchanged; (e) its own rate limits and bot management in front, sized above Possessio's. |
| BK-L7-03 | Envoy has no per-source connection limit; that limit is the edge's (BK-L7-02 c). Envoy caps connections per listener and globally (BK-L7-33). |
| BK-L7-04 | Nothing here is a cache: every counter is a token bucket inside one Envoy, gone when it restarts. A global rate limit service is optional and out of the reference (§6). |

## 3. Order and cheap refusals (`BK-L7-1x`)

```mermaid
flowchart LR
    c["Client"] --> h["HCM limits<br/>headers, timeouts, HTTP/2,<br/>overload manager"]
    h --> r["405 method<br/>413 declared body"]
    r --> l["Buckets: address, certificate,<br/>route class, listener floor<br/>(normal + paranoia)"]
    l --> d["deceive lookup<br/>(S-0027)"]
    d --> w["possessio-waf"]
    w --> g["possessio-gate"]
    g --> v["Bucket per validated device<br/>(normal + paranoia)"]
    v --> b[("Legacy<br/>breakers")]
```

| ID | Rule |
|---|---|
| BK-L7-10 | HTTP filter order on every listener with the limits: `possessio.l7.identity`, `possessio.l7.limit`, `possessio.l7.limit_paranoia`, [the deceive lookup], `ext_proc` (WAF), `ext_authz` (gate), `possessio.l7.device_limit`, `possessio.l7.device_limit_paranoia`, router. The deceive lookup, when present, comes immediately before the WAF (S-0027, amended: the cheap filters come before the lookup). Checked by `go/l7` on every reference configuration. |
| BK-L7-11 | The connection manager refuses before any filter: request headers above 32 KiB or 100 headers; headers not complete in 5 s (`request_headers_timeout`, slowloris); a stream idle for 15 s; a request not complete in 30 s; a connection idle for 60 s; more than 1000 requests per connection. Headers with an underscore are dropped, because some backends read `a_b` and `a-b` as the same name. |
| BK-L7-12 | HTTP/2: at most 100 concurrent streams per connection, 64 KiB stream window, 1 MiB connection window, flood limits on outbound, control, empty, priority and window-update frames; premature resets (rapid reset) close the connection after 100 streams reset within 1 s of life (runtime `overload.premature_reset_*`). |
| BK-L7-13 | Methods outside `GET HEAD POST PUT PATCH DELETE OPTIONS` get 405, and a declared body above 64 KiB (the WAF's body limit, BK-WAF15) gets 413, as direct responses before the deceive lookup, the WAF and the gate; nothing reaches the backend. A body without `content-length` (chunked) or over HTTP/2 meets the same limit in the buffer: the edge listener's `per_connection_buffer_limit_bytes` is 65536, because Envoy caps a body that a filter holds whole (the WAF, the gate) at that buffer, not at `per_request_buffer_limit_bytes`; above it the answer is 413 too. Measured on Envoy 1.36.13: 65 536 bytes pass and 65 537 get 413, over HTTP/1.1 with and without `content-length` and over HTTP/2. With the WAF on, larger bodies cost the WAF more (ST-1097). |
| BK-L7-14 | Unknown paths still go through the gate, because the deceive classifier counts them (S-0013); they get the tight per-address bucket of class `unknown`. Refusing them with 404 at Envoy needs the declared route list, which the gateway adapter renders (§7). |
| BK-L7-15 | The gate's search for tokens outside `Authorization` runs before any credential is verified, so its cost is bounded per request twice: bytes read and decoded (768 KiB) and loop steps (3 million, about 2 to 3 ns each). Over either, the request is refused (`request.TOO_LARGE_TO_INSPECT`). |
| BK-L7-16 | A search past 131,072 steps needs a slot; there is one slot for every two processors, at least one. Without a slot in 100 ms the request gets 503 `unavailable.BUSY`, in every mode: what was not read does not pass. Common requests (headers, a 4 KB cookie, an 8 KB body) never queue. |

## 4. Buckets and the `paranoia` profile (`BK-L7-2x`)

| ID | Rule |
|---|---|
| BK-L7-20 | The posture is `normal` or `paranoia`, from the signed bundle only (S-0018, BK-O10), parsed as one of the two exact words. No request, header or client field selects it. |
| BK-L7-21 | `paranoia` only tightens: in every bucket and every breaker, its value is at most the normal one. `go/l7` refuses to render, or to write the runtime layer for, a profile that breaks this, naming the field. |
| BK-L7-22 | Envoy always applies the normal filters (runtime key `possessio.l7.normal`, default 100 %, never written by Possessio). The posture layer (`possessio-l7 runtime`, an Envoy disk layer swapped atomically under `<root>/current`) writes only `possessio.l7.paranoia` (0 or 100) and, in `paranoia`, the lowered backend breakers (`circuit_breakers.backend.default.*`); a layer with any other key is refused. There is no admin runtime layer, so a local admin call cannot loosen a limit. The runtime folder must exist before Envoy starts: the installer creates it owned by the writer (the gate sync or `possessio-l7 runtime`), with a group shared with Envoy (default gid 1729, name `possessio-l7`) and mode 2750 (setgid), and writes the `normal` layer. Folders of the layer are 0750 and files 0640 whatever the umask, every entry takes the group of the root (or `-group`), files are written to a temporary name and renamed; Envoy, as another user, reads through the group. |
| BK-L7-23 | Keys: client address (`remote_address`, trusted per BK-L7-02 a); certificate: SHA-256 of the certificate Envoy validated in the handshake, in the internal header `possessio-l7-cert`, which the identity filter removes from the request first and the route configuration removes before the backend; route class `sensitive` or `unknown`, per address; validated device after the gate (BK-L7-24). The unverified DPoP key is never a key (ST-293). |
| BK-L7-24 | After the gate, the key is what the gate validated: the registered device (`device:<id>`), else the key of a verified DPoP proof (`jkt:<thumbprint>`), else a checked certificate (`x5t:<hash>`). The gate returns it as dynamic metadata `possessio-device`, only on allow and only when no check failed; dynamic metadata never reaches the backend. |
| BK-L7-25 | Reference values per Envoy instance (fill per second / burst): see the table below. They are a starting point measured in the lab (§8); a deployment sizes them from its own traffic, keeps paranoia at or below normal, and remembers that N instances admit N times each value. |
| BK-L7-26 | Each wildcard descriptor keeps at most 20 000 keys (LRU). An evicted key starts a fresh bucket; the listener floor still holds (ST-298). |
| BK-L7-27 | A 429 carries `Retry-After: 1` and `{"error":"rate_limited"}`; 503 from the breakers or the overload manager carries `Retry-After: 5` and `{"error":"temporarily_unavailable","reason":"unavailable.OVERLOAD"}`; every other 503 and every 504 gets `Retry-After: 5` only if it has none (the gate's own 503 keeps its header and body, BK-X21). In the reference edge and in the production one, the WAF filter and the gate filter answer 503, not Envoy's default 500 and 403, when the call fails (`status_on_error`): with the gate down, an app would read a 403 as an invalid credential. |
| BK-L7-28 | The limits are rendered by `go/l7` into the marked blocks `# possessio-l7:begin NAME` … `end NAME` of each Envoy YAML (`possessio-l7 render -write`); a test refuses a hand edit, a missing block, a wrong order, an unknown route class and an admin runtime layer. |
| BK-L7-29 | Routes declare their class with the generated line `rate_limits: [ … descriptor_value: sensitive|unknown … ]` inside `route:`. A route without a class gets the address, certificate and device buckets only. |

| Bucket (per second / burst) | `normal` | `paranoia` |
|---|---|---|
| Listener floor (every request) | 4000 / 8000 | 2000 / 4000 |
| Per client address | 100 / 200 | 30 / 60 |
| Per device certificate (before the gate) | 20 / 40 | 10 / 20 |
| Per address, class `sensitive` (`/auth/`) | 5 / 10 | 1 / 3 |
| Per address, class `unknown` (catch-all) | 2 / 20 | 1 / 10 |
| Per validated device (after the gate) | 20 / 40 | 10 / 20 |
| Legacy breakers: connections, pending, requests, retries | 1024, 256, 1024, 3 | 512, 64, 512, 0 |

## 5. Ceilings and overload (`BK-L7-3x`)

| ID | Rule |
|---|---|
| BK-L7-30 | The legacy cluster has circuit breakers (table above). Overflow is 503 with `Retry-After` at once; a request waits in the queue at most `stream_idle_timeout` (15 s), then gets 504 with `Retry-After`. |
| BK-L7-31 | Every request waiting on the backend keeps its `ext_proc` stream to the WAF open (measured: WAF streams = backend active + pending). The WAF cluster's breaker is therefore 2 × (backend requests + pending) = 2560 requests, 256 pending, so the WAF never trips before the backend ceiling. |
| BK-L7-32 | Overload manager per Envoy: fixed heap of 1 GiB; shrink at 90 %; idle timers scaled down to 25 % between 80 % and 95 %; reset of the streams holding most memory between 90 % and 98 %; no keep-alive at 92 %; new requests refused (503 with `Retry-After`) at 95 %; no new TCP connections at 98 %. |
| BK-L7-33 | At most 50 000 downstream connections per Envoy (`global_downstream_max_connections`) and 20 000 on the edge listener (runtime `envoy.resource_limits.listener.edge.connection_limit`); the health listener ignores the global limit. Read buffers of 64 KiB per client connection (the default body limit, BK-L7-13; the largest application limit when one is set, BK-UL01) and 32 KiB per backend connection. |
| BK-L7-34 | Envoy's adaptive concurrency filter is not enabled (S-0029 variant B); it is measured in the lab before any use. |

## 6. Global rate limit (`BK-L7-4x`)

| ID | Rule |
|---|---|
| BK-L7-40 | The reference has no global rate limit service. A deployment that needs exact limits across Envoys may add one (envoyproxy/ratelimit with its counter store) in a separate ADR: it fails open by design, so the local buckets of this spec stay as the floor. |
| BK-L7-41 | The listener floor is sized at or below what the WAF and the gate behind one Envoy can process (in the lab, one WAF CPU served about 450 small GET requests per second). Above that the WAF answers 503/504 and the floor no longer protects it. |

## 7. Gateway adapters (`BK-L7-5x`)

The `edge render` adapters (nginx, Kong, F5 XC, S-0023) live on `feat/gateway-adapters` and are not on this base. Until they merge, the equivalents are:

| ID | Rule |
|---|---|
| BK-L7-50 | nginx: `limit_req_zone $binary_remote_addr` (address) and `$ssl_client_fingerprint` (certificate, only with TLS ending at nginx) with `limit_req … burst= nodelay`, `limit_req_status 429`; `limit_conn` per address; `client_header_timeout 5s`, `client_body_timeout`, `keepalive_timeout 60s`, `keepalive_requests 1000`, `large_client_header_buffers`, `client_max_body_size 64k`, `underscores_in_headers off`, `http2_max_concurrent_streams 100`; per-upstream `max_conns` and a queue need nginx Plus, so the OSS gap is documented; the device bucket after the gate needs the gate's key in an `auth_request` response header (`auth_request_set`). |
| BK-L7-51 | Kong: `rate-limiting` with `policy: local` per IP and per header (the gate's key), `request-size-limiting` at 64 KiB; upstream `healthchecks` and no global counter store, as in §6. |
| BK-L7-52 | F5 Distributed Cloud: rate limiter per user identifier (IP, TLS fingerprint, header), slow DDoS mitigation (request headers timeout), service policy for methods and size, and its L3/L4 protection as the edge of BK-L7-01. |
| BK-L7-53 | When S-0023 merges, `edge render` gains the same profiles from `go/l7` and the drift check covers its outputs. |

## 8. Tests (`BK-L7-6x`)

| ID | Rule |
|---|---|
| BK-L7-60 | `go test ./l7/ ./gate/ ./cmd/possessio-l7lab/`: profiles, paranoia only tightens, posture words, runtime layer and its atomic swap, render, the drift check with its mutations, the gate's key from validated identity only. |
| BK-L7-61 | `deploy/lab/l7/validate.sh`: `envoy --mode validate` (Envoy 1.36.13) of the reference, of the S-0027 fixture and of the lab configuration. |
| BK-L7-62 | `deploy/lab/l7/run.sh`: a small load test in throwaway `pb-lab-l7-*` containers with CPU and memory caps (Envoy, the real `possessio-waf` in `enforce`, an ext_authz stub in the gate's place, a slow legacy backend), removed on exit. It shows 429 per address, per class and per device, 503 with `Retry-After` at the backend ceiling, that a forged certificate header does nothing, 405/413/slowloris refusals, and that `paranoia` tightens and `normal` comes back without restarting Envoy. Results in `deploy/lab/l7/results/`. |
| BK-L7-63 | The comparison with and without Possessio (legacy direct, Possessio `normal`, Possessio `paranoia`, with legitimate traffic in parallel) is the lab's `dos` step (§9). |
| BK-L7-64 | The production edge in Compose (`deploy/hardening/mtls/envoy-production.yaml`, the template of `apps.sh`) carries the `hcm` and `early-routes` blocks of the reference with its own indentation, `normalize_path`, `merge_slashes: false`, `path_with_escaped_slashes_action: KEEP_UNCHANGED` and the request body to the gate up to the WAF limit; `apps.sh` puts `early-routes` in front of the routes of every application; no virtual host accepts any `Host` (`go test ./l7/`, `TestProductionEdgeCarriesTheReferenceBlocks`; `deploy/container/test/installer.test.sh`) (ST-745). |
| BK-L7-65 | The `early-routes` block starts with a 400 for a control byte in `:path` (`ControlBytePathRegex`, RE2, full match): in the path, every C0 control and DEL, raw or `%XX`, behind any chain of `%25` and as `%u00XX`; in the query, the same without TAB, LF and CR. A `direct_response` with the WAF and the gate turned off on the route, before the method and size refusals, so it holds in every WAF mode and with the WAF filter removed from the listener (BK-WAF67, ST-769). With the WAF filter removed, a control byte whose `%` and digits are themselves encoded (`%25%30%30`) passes the route; only the WAF decodes it. Every :path the route refuses, the WAF refuses too (`go test ./l7/`, `TestControlByteEdgeIsInsideTheWAF`); the reference, the production template, the lab and the S-0027 fixture carry it first (`TestEdgesRefuseControlBytesFirst`), and `apps.sh` puts it in front of every application (`installer.test.sh`). |
| BK-L7-66 | The limits refuse in every mode: `monitor` and WAF `detect` do not turn them off, and the gate has no limit of its own besides these buckets. The console's "Traffic limits" screen says so in plain words, with the per-address value of the posture in force, and shows how many requests the buckets refused, the addresses refused most and the period covered. It reads the edge's access line (no path, no header) from the copy that `support-spool.sh` makes every 5 minutes, at most 4 MiB, and counts a 429 only with Envoy's `RL` flag, so an application's or a challenge's 429 is not counted. No line is written per refusal beyond the access line that already existed, and fail2ban still ignores 429 (`TestL7ViewShowsWhatWasLimited`). |

## 9. Lab results

See [deploy/lab/l7/README.md](../../deploy/lab/l7/README.md) for the numbers of the last run and how to reproduce them.

## 10. Body limit per application (`BK-UL`)

The body limit is one number per protected application, set on the console's "Protected applications" screen and written to `apps.env` as `POSSESSIO_APP_n_BODY_LIMIT` (bytes, inclusive). `apps.sh apply` carries the same number to every layer, so a body above it is 413 wherever it is refused. Package `go/bodylimit` holds the range, the parser and the cost figures that the console, the gate and the WAF share.

| ID | Rule |
|---|---|
| BK-UL01 | Each application has one body limit, 64 KiB by default. `apps.sh` writes it as follows. The application's virtual host buffers up to it (`per_request_buffer_limit_bytes`). Its early route answers 413 to a `content-length` above it. When any application is above the default, every virtual host sends the whole body up to its own limit to the gate (`ExtAuthzPerRoute.check_settings.with_request_body`, no partial body), so an over-limit body is 413 at the edge. The gate route gets `bodyLimit`. The relay gets `-body-limit`. The edge listener buffer is the largest limit among the applications. An application without the key renders byte for byte as before. |
| BK-UL02 | The limit is decimal bytes from 1024 to 1048576 (1 MiB), with no sign, units or leading zeros. The console, `apps.sh` and the gate configuration each refuse anything else with the range in the message. Why 1 MiB: it is Envoy's default per-connection buffer, the WAF reads a 1 MiB binary multipart body in about 30 ms (its budget is 200 ms), and the gate's budget at 1 MiB is four times the one sized for 256 KiB (BK-UL04). |
| BK-UL03 | On a route with `bodyLimit`, the gate answers 413 `request.BODY_TOO_LARGE` in every mode when the body that arrived, or any `content-length`, is above the limit. A route without `bodyLimit` keeps the rules of BK-L7-13. In process, the adapter takes the route's limit from the gate to decide whether it saw the whole body. |
| BK-UL04 | The gate's inspection budget (BK-L7-15) grows with the bytes that arrived, never with the limit: one budget up to 256 KiB, one more for each 256 KiB started, at most four; the ceiling on body text the gate reads (256 KiB) grows the same way, so a 1 MiB upload at a 1 MiB limit is read whole and passes. The work allowed per received byte is never above what a 64 KiB body may spend. The constructed worst cases that overrun the budget stay refused at 1 MiB, in about 4 to 40 ms; a token hidden in nested base64 at the end of a 1 MiB body is found. |
| BK-UL05 | The WAF engines hold bodies up to the hard ceiling. Each request's limit comes from the gRPC metadata `x-possessio-body-limit`, which the edge sets per virtual host and the client cannot reach. A missing, malformed or over-ceiling value falls back to 64 KiB (fails closed). Above the limit the answer is 413 with rule 18003. Changing a limit restarts no WAF. |
| BK-UL06 | HTTP/2 cuts a buffered body at the stream window, not at the virtual host buffer (measured on Envoy 1.36). So the stream window is the largest limit, and the streams per connection fall until streams × window ≤ 8 MiB: 32 streams at 256 KiB, 8 at 1 MiB, 100 at the default. |
| BK-UL07 | Before the admin applies a limit, the console shows plain text: the WAF's time for a text and for a binary body at the limit, the gate's budget factor, and the edge-wide effect (listener buffer, HTTP/2 streams). It also warns when text near the limit gets 504 (form or JSON above about 36 KiB, ST-1097, whatever the limit). Each limit change is its own `apps_body_limit` line in the console trail (application, old → new). The console never writes the edge: the admin runs `apps.sh apply`. |

Measured on a real Envoy 1.36 with two applications (64 KiB and 256 KiB), the WAF in `enforce` and `monitor`, and a binary multipart upload: at the limit, HTTP/1.1 with `content-length` and HTTP/2 give 200, and the backend and the gate see every byte. At limit+1, HTTP/1.1 with `content-length`, HTTP/1.1 chunked and HTTP/2 give 413. A chunked multipart body is 411 in `enforce` (rule 18032, unchanged). Bodies with no `content-type` at or under the limit get 504: that is the WAF's text cost (ST-1097), not the limit. Scripts: `deploy/lab/body-limit/`.

## 11. WebSocket and idle timeout per application (`BK-WS`)

Two options per protected application in `apps.env`, both off by default: `POSSESSIO_APP_n_WEBSOCKET=on` lets the application's clients open a WebSocket (socket.io, SignalR and the like), and `POSSESSIO_APP_n_IDLE_TIMEOUT` (seconds) gives its routes a longer idle and response timeout, for long polling. Without them `apps.sh` writes the edge byte for byte as before, and an `Upgrade` request is refused by Envoy with 403 `upgrade_failed`. Threats ST-1300 to ST-1302 in [threat-model.md](threat-model.md).

| ID | Rule |
|---|---|
| BK-WS01 | `POSSESSIO_APP_n_WEBSOCKET` is `on` or `off` (default `off`, not written). With `on`, the upgrade is enabled only on one route of that application's virtual host (`RouteAction.upgrade_configs`), never in the connection manager: other applications and the application's other routes keep answering 403 `upgrade_failed`. An `apps.env` without `on` and without `IDLE_TIMEOUT` renders the same `envoy.yaml`, byte for byte. |
| BK-WS02 | The WebSocket route matches only `GET` with `upgrade: websocket` (case ignored) and with neither `content-length` nor `transfer-encoding`, after the early routes of BK-L7-1x (control byte 400, method 405, declared body 413). A `GET` with `Upgrade` and a body goes to the normal route, where the upgrade is not enabled. HTTP/2 extended `CONNECT` (RFC 8441) stays off (`allow_connect` is not set, and `CONNECT` is 405): browsers open the WebSocket over HTTP/1.1. |
| BK-WS03 | The handshake goes through the WAF and the gate like any request of the application. On the WebSocket route the WAF's `ext_proc` asks for no body (`request_body_mode: NONE`) and receives the gRPC metadata `x-possessio-upgrade: websocket`, which the client cannot reach; with it the WAF decides on the request headers, and a body message on that stream is refused with 503 (configuration error, fails closed). Without the metadata the WAF waits for the body as before. The gate's `ext_authz` checks the handshake headers (Envoy does not buffer a WebSocket body for it). After the 101, the frames are neither inspected by the WAF nor checked by the gate: the application validates its own messages. |
| BK-WS04 | Limits of the WebSocket route: its own destination `app_<name>_ws` (the same address) with circuit breakers of 256 connections and 256 requests, so long connections never take the application's HTTP ceiling (BK-L7-3x), and overflow is 503 for new WebSockets only; no response deadline (`timeout: 0s`), 60 s idle (`idle_timeout`) and at most 1 h per connection (`max_stream_duration`); handshakes from one client address in a bucket of 10, refilled at one per second (the route replaces the normal address bucket with this one; the `paranoia` set still adds its own). The listener and overload ceilings of BK-L7-33 hold for these connections too. |
| BK-WS05 | `POSSESSIO_APP_n_IDLE_TIMEOUT` is whole seconds from 5 to 60, with no sign, unit or leading zero; 15 (the connection manager's `stream_idle_timeout` and Envoy's route timeout) is the default and is not written. Another value becomes `timeout` and `idle_timeout` on the application's route to its destination; `request_headers_timeout` (5 s) and `request_timeout` (30 s) stay, so a slow client still has to send its request in time. Why 60: the relay cuts a request at 60 s (`ReadTimeout` and `ResponseHeaderTimeout`), so a longer edge timeout would only move the error. The console and `apps.sh` refuse anything else with the range in the message. |
| BK-WS06 | The setup assistant asks, for each application, whether it uses WebSocket (default no) and writes `POSSESSIO_APP_n_WEBSOCKET=on` only for a yes. The console reads, keeps and changes both options on the "Protected applications" screen; each change is its own `apps_edge_option` line in the console audit trail; the admin applies with `apps.sh apply`. |
| BK-WS07 | On an application with both WebSocket and the output guard (S-0038), the WebSocket route turns the output guard off (`ExtProcPerRoute` `disabled: true` for `possessio.egress` and `possessio.egress_observe`), written by `apps.sh egress-edge` inside the route and taken away with the guard. The route is more specific than the virtual host, so it wins over what the virtual host turns on; the application's other routes keep the guard. Frames after the 101 never go through the output guard, as with the WAF and the gate (ST-1300). `apps.sh check` and `egress-edge` say so in a warning. |

Threats (risk after the mitigation in the last column):

| ID | Threat | Mitigation | Rules | Residual |
| --- | --- | --- | --- | --- |
| ST-1300 | A WebSocket tunnel carries traffic past the WAF and the gate: an upgrade on an application that does not use WebSocket, a body smuggled in an `Upgrade` request, or frames sent after the handshake | Off by default and enabled per application on one route only; the route takes only a bodiless `GET` with `upgrade: websocket`; the handshake goes through the WAF (headers, metadata the client cannot set) and the gate; any other upgrade is 403 | BK-WS01..WS03, BK-WS07 | Medium: frames after the 101 are not inspected (nor by the output guard); the application must validate its messages |
| ST-1301 | Long-lived WebSocket connections exhaust the application's backend concurrency or the edge's connections | Own destination with 256 connections, idle 60 s, at most 1 h per connection, handshakes per address 10 in a burst and 1 per second, listener and overload ceilings | BK-WS04 | Low: many addresses can still fill the 256 WebSockets of one application; its HTTP traffic keeps its own ceiling |
| ST-1302 | A longer idle timeout lets slow clients hold streams to the application longer (slowloris on the response side) | Only on the application that asks for it, at most 60 s; header and request timeouts unchanged; address buckets unchanged | BK-WS05 | Low |
