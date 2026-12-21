# Gateway adapters and the edge TLS terminator

**English** · [Português (Brasil)](adapters.pt-BR.md)

> Draft 0.1.0 · 2026-11-29. Decisions: [S-0001](adr/S-0001-decision-service-thin-adapters.md), [S-0010](adr/S-0010-envoy-reference-proxy.md), [S-0023](adr/S-0023-gateway-adapters.md). Rules: [edge.md](edge.md) `BK-E3x`, [cli.md](cli.md) `BK-L46..L49`.

## 1. What an adapter is

The gate decides; an adapter translates. An adapter reads the request the way its gateway sees it, hands the gate a `CheckRequest`, and applies the `Decision` the gate returns: forward with the headers to remove and to write, or answer with the gate's status, headers and body. It has no list of routes, no modes, no token or proof parsing and no fallback that allows.

```
client ──TLS/mTLS──> edge (Envoy | nginx | Kong | Sensedia | F5 XC + Envoy)
                        │  terminator: verifies the device certificate (CA + CRL), drops forged identity,
                        │  writes XFCC or the certificate header itself
                        ├──mTLS──> adapter (go/adapter) ──> gate.Check (decision)
                        │             translate in, translate out; never decides
                        └──> backend, with Possessio-Context from the gate and nothing forged
```

| Gateway | Adapter (where the call lands) | Gateway side | Certificate identity |
|---|---|---|---|
| Envoy (reference) | `ext_authz` v3 gRPC, `go/adapter/envoy` | `possessio edge render --target envoy` | XFCC with `SANITIZE_SET` (or `FORWARD_ONLY` behind an authenticated balancer) |
| Envoy `http_service` | `/v1/authz/<path>`, `go/adapter/httpapi` | `--target envoy --ext-authz http` | same |
| nginx | `/v1/auth-request`, `go/adapter/httpapi` | `--target nginx` (snippet for `http {}`) | `$ssl_client_escaped_cert` in `edge.certificateHeader`, only when `$ssl_client_verify = SUCCESS` |
| Kong | `POST /v1/check` | Lua plugin `deploy/adapters/kong` + `--target kong` | `tls.clientCertificate`, only a certificate Kong verified |
| Sensedia (6C) and other callout gateways | `POST /v1/check` | interceptor example `deploy/adapters/sensedia` | `tls.clientCertificate` or `tls.clientCertSha256` |
| F5 Distributed Cloud | none: XC has no external authorization call | `--target f5xc`: load balancer, origin pool, Envoy behind XC | XC writes XFCC; the Envoy behind it accepts it only over mTLS from XC |

All adapters run in the gate process (`cmd/possessio-gate`: gRPC on `POSSESSIO_GATE_GRPC_PORT`, HTTP decision listener on `POSSESSIO_GATE_DECISION_PORT`), over one core.

## 2. The translation core (`go/adapter/core`)

| Step | What the core does |
|---|---|
| Caller | Resolved from the transport only: the URI SAN (or CN) of the hop certificate with mTLS, or the declared loopback caller without TLS (profile A). It is an edge only if `callers[].edge` says so (BK-X20). |
| Headers in | Names lower-cased, values merged. `Possessio-Context`, `X-Possessio-*` and `Possessio-*` are dropped always. `X-Forwarded-Client-Cert` and `edge.certificateHeader` are dropped unless the caller is an edge and the request declares no `tls` object. |
| `tls` (callouts) | The gateway states the certificate it verified. XFCC and the certificate header inside `headers` are then the client's and are dropped even from an edge; the XFCC the gate sees is built from `tls` only, with values URL-escaped so a client cannot inject `;By=` or a second element (the gate refuses a malformed value). Ignored from a non-edge caller. |
| Decision out | Returned unchanged: kind, status, reason, mode, route, headers to write, response headers and body. The dropped header names are added to the removal list, so they never reach the backend. `UpstreamRemove` is applied before `UpstreamSet`; gateways that remove after writing (Envoy) use `RemoveAfterSet`. |
| Gate did not answer | `503 unavailable.GATE`, `retry-after: 5`, **no mode** and no route: the adapter does not know them and does not invent them. When the gate answers, even a `monitor-allow` during an outage of one of its dependencies, the adapter applies exactly that. |

Tests: a fake gate returns each kind of verdict and the adapter passes it through untouched; forged headers never reach the fake gate; the 57 `gate` cases of `spec/contract/gate-cases.json` run through the core, the Envoy gRPC mapping and the `/v1/check` JSON round trip with the same expectations as the gate itself (BK-X30).

### The request body: one rule for every mode and adapter

Accepted on 2026-12-09. A backend may read an access token from a form field or a JSON body, so the gate scans the body the edge hands over. The rule has four parts.

1. **What counts as seen.** A body is seen only when the edge delivered all of it: the edge did not flag it as partial, it is shorter than the inspection limit (`InspectLimit`, 64 KiB, `go/adapter/core`), and, when the request has one `content-length`, that is its size. A body of 64 KiB or more is never seen, whatever the edge says: Envoy was measured handing over a body cut at `max_request_bytes` without `x-envoy-auth-partial-body`.
2. **A token found in the part that arrived** is refused in every mode (`token.OUTSIDE_AUTHORIZATION`, `token.QUERY`), seen whole or not. The gate reads each layer of the request the way tolerant decoders do (percent-encoding, JSON escapes, UTF-16, base64 with skipped characters), up to six layers; `deploy/lab/decoders` checks that reading against PHP, Node, Python and Java.
3. **A body that was not seen and could carry a token** (form, JSON, multipart, no type or unknown type) on a route that takes a token: a request that met the route's requirement passes, in every mode; a request that passes only because the route is in `off` or `monitor` is refused with 413 `request.BODY_NOT_INSPECTED`. In `enforce` the second kind was already refused for its own failure. With `"gate": { "refuseUnseenBody": true }` the first kind is refused too, in every mode: without it, a client with a proven device of their own could carry somebody else's token in the part the gate did not see. It costs the uploads above the inspection limit, so it is off by default.
4. **Two cases refuse in every mode**, conforming request included: a body in a charset the gate does not read (`request.CHARSET_UNKNOWN`, 415), and an unseen body on a `POST` whose path routes differently under `PUT`, `PATCH` or `DELETE` (a method override the gate cannot see).

What the operator has to keep true:

- `InspectLimit` is a constant, not read from the edge's configuration. The edge must hand over at least 64 KiB (`with_request_body.max_request_bytes: 65536` in the Envoy template). With a smaller value, a body between that value and 64 KiB arrives cut, and whether the gate learns it depends on the edge's partial flag alone.
- The Envoy template also refuses a `content-length` above 64 KiB before the gate, for every client, and, with 413 too, any body above 64 KiB that arrives without `content-length` or over HTTP/2, at its connection buffer of the same size (BK-L7-13). An application that takes larger bodies needs that cap raised on its route, and then part 3 is what applies.
- nginx `auth_request` and Kong with `send_body` off never deliver a body. The gate then knows a body exists only from `content-length` or `transfer-encoding`: with one of them, part 3 applies to every request with a body; with neither (an HTTP/2 request without `content-length`), the gate takes the request as having no body and part 3 does not apply. On those gateways a token in a body is not detected at all, and a relaxed route should not be relied on to stop it.
- A compressed body that does not inflate whole within the gate's limit counts as not seen.

## 3. Wire contracts

### `POST /v1/check` (callouts)

Same as [`go/gate/README.md` §3](../../go/gate/README.md#3-http-check-api), plus:

```json
{
  "method": "POST",
  "path": "/v1/payments?x=1",
  "authority": "api.example.com",
  "headers": { "authorization": ["DPoP eyJ…"], "dpop": ["eyJ…"] },
  "tls": { "clientCertificate": "-----BEGIN%20CERTIFICATE-----%0A…", "clientCertSha256": "3f…" },
  "body": "<base64, optional>",
  "bodyPartial": false
}
```

`tls` present (even `{}`) means "the gateway writes certificate identity". Send it always from a callout. The answer is HTTP 200 with the verdict; 400 for a malformed request; the caller treats anything other than 200, a timeout or a connection error as 503.

### `/v1/authz/<path>` (Envoy `http_service`)

Allow: 200 with the headers to write and `x-envoy-auth-headers-to-remove`. Deny: the gate's status, headers and body.

### `/v1/auth-request` (nginx)

nginx understands only 2xx, 401 and 403 from `auth_request` and turns anything else into 500. The adapter answers 200 to allow, 401 for a gate 401 and 403 for every other refusal, with the real status in `possessio-status` and the gate's body in `possessio-body`. The rendered snippet returns that status and body unchanged (`@possessio_denied`) and maps an adapter error, timeout or 500 to `503 unavailable.GATE` (`@possessio_unavailable`). It reads the original request from `X-Original-URI`, `X-Original-Method` and `X-Original-Host`.

### Sensedia mapping

Sensedia does not read DPoP. The interceptor sends `/v1/check`: method, URI with query, `Host`, every client header (among them `Authorization` and `DPoP`, which the gate validates) and, in `tls`, the URL-encoded PEM or the hex SHA-256 of the certificate Sensedia itself validated in mTLS. Never read the certificate from a header the client sent. Only the full PEM can be written as the RFC 9440 `Client-Cert`, the gate default (S-0062): with only `clientCertSha256`, set `edge.certificateSource` to `xfcc` in the gate, or have the interceptor send the whole certificate. Otherwise nothing is written and the gate treats the request as carrying no certificate, so a certificate-bound token is refused (fails closed). The answer becomes: forward (remove `upstream.remove`, write `upstream.set`) or respond with `status`, `response.headers` and `response.body`; any failure is 503. See `deploy/adapters/sensedia`.

## 4. The edge TLS terminator (`possessio edge render`)

`possessio edge render --target envoy|nginx|kong|f5xc [--ext-authz grpc|http] [--layout l1|l2|l3] [--out dir | --stdout]` reads the routes and the `edge` section of `possessio.yaml` and writes the terminator configuration. Envoy is the reference.

```yaml
edge:
  listen: 8443
  serverCert: /etc/possessio/pki/edge-server.crt
  serverKey: /run/secrets/edge-server-key
  deviceCa: /etc/possessio/pki/device-ca-bundle.crt   # root and intermediates
  crl: /etc/possessio/pki/device.crl                  # published by possessio-crl, without IDP
  certificateHeader: x-client-cert                    # must equal edge.certificateHeader of the gate (nginx)
  gate: { host: gate.internal.example.com, grpcPort: 9191, httpPort: 9001, hopCert: …, hopKey: …, ca: … }
  balancerSan: balancer.internal.example.com          # layouts l2/l3
  f5xc: { namespace: possessio, originHost: edge-proxy.internal.example.com, originClientSan: xc-hop.internal.example.com }
```

| Property | Envoy | nginx | Kong | F5 XC |
|---|---|---|---|---|
| Device CA and CRL | `validation_context` with `crl` | `ssl_client_certificate`, `ssl_crl` | `nginx_proxy_ssl_client_certificate`, `nginx_proxy_ssl_crl` | trusted CA object; CRL manual (see `MANUAL-STEPS.md`) |
| CRL without IDP | `render` refuses a local `pki.crl` with Issuing Distribution Point | same | same | same |
| Certificate required for a host whose every route is `dpop+device+mtls` | `require_client_certificate: true` on that host's filter chain (SNI) | `ssl_verify_client on` | gate only (`nginx_proxy_*` is global) | `client_certificate_optional: false` when every host requires it |
| Certificate required per route on a mixed host | RBAC `authenticated` on that route | `if ($ssl_client_verify != SUCCESS) { return 403; }` | gate only | gate only |
| Forged identity from the client | `header_mutation` removes the four identity headers; the adapter drops `Possessio-*`/`X-Possessio-*` and lists them for removal | `proxy_set_header … ""` for the identity headers, XFCC and the certificate header | the plugin applies the adapter's removal list | `request_headers_to_remove`, then the Envoy behind XC |
| Trusted XFCC | `SANITIZE_SET` (L1) or `FORWARD_ONLY` over hop mTLS (L2/L3) | never XFCC; the certificate header from verified TLS | `tls` from verified TLS | XC writes it; accepted only over XC→Envoy mTLS |
| Link to the adapter | `ext_authz` gRPC or `http_service`, mTLS hop certificate, 250 ms | `auth_request` to `/v1/auth-request`, mTLS, 250 ms | plugin to `/v1/check`, mTLS, 250 ms | through the Envoy behind XC |
| Fail closed | `failure_mode_allow: false`, `status_on_error: 503` | `error_page 500 = @possessio_unavailable` | any error → 503 | the Envoy behind XC |

The Envoy output passes `possessio doctor`'s adapter checks (BK-L21, BK-X13, BK-E11), which the CLI tests assert. Golden files for every target are in `java/cli/src/test/resources/edge/golden`; `tools/edge/validate.sh` runs `envoy --mode validate` and `nginx -t` on them with a local binary or an image already present.

## 5. Limits and what is left

- nginx copies a fixed list of response headers on a refusal (`www-authenticate`, `retry-after`, `dpop-nonce`, `secure-session-challenge`) and writes only `Possessio-Context` upstream: the plain-header exception of BK-X14 is not rendered for nginx. A header name starting with `x-possessio-` that is not one of the four is dropped before the gate but is not cleared by nginx on the way to the backend (nginx cannot clear by prefix without `njs`); backends trust only `Possessio-Context` (BK-X14).
- Kong OSS cannot require the client certificate per route at the handshake; the gate refuses `dpop+device+mtls` routes without one.
- F5 XC: the JSON follows the public `views.http_loadbalancer` and `views.origin_pool` schemas and must be checked against the tenant's API version; uploading the CA, the CRL and the hop certificate objects is manual; XC has no external authorization, so the decision happens at the Envoy behind it.
- Sensedia: the interceptor uses the documented `$call`/`$http` objects; their exact names depend on the platform version and were not run against a tenant. The mapping logic is in `possessio-callout.js` and is tested on its own.
- Not validated locally: Kong (no Kong install; the plugin is tested with LuaJIT against a fake PDK) and F5 XC. End-to-end runs with each real gateway in front of a running gate are pending, as is the compatibility matrix of BK-E33.
- `possessio doctor` still checks only Envoy adapters (BK-L21); nginx and Kong checks are pending.
