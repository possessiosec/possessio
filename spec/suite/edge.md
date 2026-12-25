# Edge: `possessio-gate` and gateway adapters

**English** · [Português (Brasil)](edge.pt-BR.md)

> Draft 0.1.0 · 2026-11-27 · gate implemented in `go/gate`, adapters in `go/adapter` and `deploy/adapters`; see [docs/roadmap.md](../../docs/roadmap.md). Decisions: [S-0001](adr/S-0001-decision-service-thin-adapters.md), [S-0002](adr/S-0002-signed-context-assertion.md), [S-0003](adr/S-0003-modes-and-anti-downgrade.md).

## 1. Why

Legacy APIs accept bearer tokens and cookies. Teaching each one DPoP, certificate binding and DBSC means changing code nobody wants to touch, in several languages, each a chance to fail open. The gate puts that logic in one place, in front of the backend, and gives the backend one thing to trust: a short-lived signed assertion of who called and from which device.

## 2. Cross-cutting rules for every enforcement point (`BK-X`)

### Modes

| ID | Rule |
|---|---|
| BK-X1 | Every protected route has a mode: `off`, `monitor` or `enforce`. With no configuration the mode is `enforce`. |
| BK-X2 | In `monitor`, the gate runs every check `enforce` would run, in the same order, and records the exact reason it would have refused; it then allows the request and marks the context assertion with `mode=monitor`. |
| BK-X3 | Anti-downgrade in every mode: a token with `cnf.jkt` or `cnf.x5t#S256` is refused without its proof (BK-S1); a device or DBSC session that was ever bound is refused without its proof (a revoked or suspended device still counts: revoking a stolen phone does not return its user to the unbound path, who comes back by enrolling again); neither `off` nor `monitor` changes this. The binding is judged on what the backend may read, not only on what the gate could parse: a `cnf` token inside an `Authorization` the gate cannot read as one token (repeated, tab-separated, comma-joined), a bound session behind a repeated application cookie, and the device of the subject named by a token the gate could not verify all count as bound. The gate looks at a bounded number of candidate tokens and cookie values; a request with more than that is treated as bound, because the gate cannot say that none of them is. |
| BK-X4 | `monitor` and `off` require an owner and an expiry date in the configuration (maximum 30 days, renewable). An expired `monitor` or `off` becomes `enforce` and raises an alarm 7 days and 1 day before. |
| BK-X5 | Fail closed: if the cache, the registry, the JWKS or the clock check is unavailable, a route in `enforce` refuses with 503 and a typed reason; a route in `monitor` allows only requests that carry no binding (BK-X3) and records the failure. The gate never allows by exception handler. |
| BK-X6 | The mode is configuration of the server, signed or delivered over an authenticated channel, read with a cache of at most 60 s. No header, cookie, query parameter or client claim selects a mode. Every change is audited with who, when, old and new value. |

### Context assertion to the backend

| ID | Rule |
|---|---|
| BK-X10 | After an allow decision, the adapter sends the backend a `Possessio-Context` header holding a JWS (ES256) signed by the gate, with `iss` (gate), `aud` (backend id), `iat`, `exp` ≤ 30 s, `jti`, `sub`, `device_id` when bound, `jkt` when DPoP, `x5t#S256` when a certificate was checked, `acr`/`amr` from the token, `mode`, `checks`, `htm`, `htu` and the request id. `checks` is `passed` when every check passed and `failed` when the request was forwarded in `monitor` or `off` with a check refused or unanswered; with `failed`, `jkt` and `sub` are what the client presented, not what the gate verified, and the backend library exposes the difference. A backend on the plain-header exception (BK-X14) receives the same outcome in `X-Possessio-Checks`. |
| BK-X11 | The assertion is bound to the request: `htm` and `htu` match the request the backend receives, and the backend library (`possessio-context`, JVM, Kotlin, Node, Go, .NET planned) rejects a mismatch, an expired assertion and a reused `jti` within its lifetime. |
| BK-X12 | The gate signs with a key in a KMS or HSM, published as a JWKS on an internal endpoint; rotation publishes the new key before use and keeps the old one for at least `exp` + clock skew. |
| BK-X13 | The adapter removes `Possessio-Context`, `X-Possessio-*` and every configured identity header arriving from outside before calling the gate, and writes them only after the decision. Spellings with `_` in place of `-` (`X_Possessio_User`) are removed too, since some backends read them as the same header. |
| BK-X14 | Every backend verifies `Possessio-Context` (S-0002 variant B). Plain headers `X-Possessio-User`, `X-Possessio-Device`, `X-Possessio-Mode`, derived from the assertion, are an exception per backend, enabled only when (a) `doctor --probe` shows the backend does not verify the JWS, (b) the hop adapter → backend is mTLS or an isolated network only the adapter reaches (`trust: hop-mtls`), and (c) the operator confirmed the risk in the wizard. The exception has an owner and an expiry (≤ 90 days, renewable) and is listed by `doctor`. Without all three the gate refuses to start with plain headers enabled. |
| BK-X15 | The assertion carries identifiers only: no name, tax id, e-mail or phone; no token, proof, cookie or certificate body. |

### Callers and contract

| ID | Rule |
|---|---|
| BK-X20 | The gate authenticates the adapter that calls it (mTLS, or a Unix socket with file permissions in the sidecar profile) and accepts certificate identity only from callers declared as edge-capable. |
| BK-X21 | The adapter applies the verdict as returned: on deny it returns the gate's status, `WWW-Authenticate` and body unchanged; on challenge it returns the challenge; it never turns a gate error into an allow. |
| BK-X22 | Responses follow BK-S2: 401 for proof and token problems, 403 for binding and policy, 503 for unavailable dependencies; never 500 or 502 carrying an internal detail. |
| BK-X30 | The contract suite (BK-S8) gains cases for modes, anti-downgrade, assertion signing and header stripping. The gate, every adapter and every embedded integration pass the same cases with the same reasons. |

## 3. `possessio-gate` (`BK-E`)

### Inputs

| ID | Rule |
|---|---|
| BK-E10 | The gate accepts three call styles with one decision core: Envoy `ext_authz` v3 (gRPC), an HTTP check API (`POST /v1/check`, for nginx `auth_request` and HTTP-callout gateways), and, in profile C, validation embedded in-process through the JVM integration library. |
| BK-E11 | Certificate identity enters only as (a) the TLS peer certificate when the gate itself terminates TLS, (b) Envoy's `x-forwarded-client-cert` from a caller authenticated as edge (BK-X20), or (c) a configured header name from such a caller. Anything else is removed and logged. |
| BK-E12 | The certificate identity used for binding is the SHA-256 of the DER of the leaf, recomputed by the gate from the certificate when it is forwarded, compared with the forwarded hash when both are present (XFCC `Hash` and `Cert`). |
| BK-E13 | XFCC with more than one element is refused; when the edge writes `By`, it must equal the configured edge identity. |
| BK-E14 | The public URL for `htu` comes from configuration per route; forwarded host and port are used only from an authenticated hop and only if they match a configured public origin (BK-S3). A non-443 port is kept. |

### Decision

| ID | Rule |
|---|---|
| BK-E20 | The decision is one of `allow`, `deny(reason)`, `challenge(nonce or step-up)`, `monitor-allow(reason)`. The adapter receives it with the headers to add, remove and return. |
| BK-E21 | Order: route policy → DPoP proof (BK-S1..S8 order) → access token → certificate binding → device binding (BK-S5) → step-up (BK-W*) or DBSC session (BK-D*) → mode. `jti` is recorded only after every check passed. |
| BK-E22 | Device binding reads the registry with a cache of at most 60 s; a revoked device is refused within that time. |
| BK-E23 | Per-route policy declares which proofs are required: `dpop`, `dpop+device`, `dpop+device+mtls`, `dbsc`, `dbsc-or-dpop`, plus optional `acr` and step-up operations. |

### Adapters (`BK-E3x`)

Implementation, wire contracts and the generated terminator: [adapters.md](adapters.md).

| ID | Rule |
|---|---|
| BK-E30 | Open-source adapters: Envoy (`ext_authz` filter configuration, no custom C++), nginx (`auth_request` + `njs` only for header copy), Kong (Lua or Go plugin calling the HTTP check API). |
| BK-E31 | Commercial gateway adapters (Apigee, Azure API Management, others) are thin: they map the gateway's request and response objects to the check API and call the gate over HTTP or gRPC (profile B, the default, keeping Possessio code out of the gateway process). Hosting `possessio-server` in-process (profile C) is offered only when discovery measures a latency that does not fit the route budget (BK-L29). They contain no validation logic. |
| BK-E32 | Every adapter documents the gateway's own failure behavior (for example, `failure_mode_allow` in Envoy, timeout policies in commercial gateways) and ships configuration that fails closed. `possessio doctor` checks it (BK-L21). |
| BK-E33 | Adapters are versioned with the gate; a compatibility matrix lists the gateway versions each adapter was tested against, and a gateway upgrade reruns the contract suite before production. |
| BK-E34 | Every adapter goes through one translation core (`go/adapter/core`). The core removes `Possessio-Context`, `X-Possessio-*` and `Possessio-*` before the gate, and certificate identity unless the hop is an authenticated edge; it returns the gate's verdict unchanged and adds what it removed to the removal list. The only verdict an adapter writes is `503 unavailable.GATE` when the gate did not answer, without a mode ([adapters.md](adapters.md), S-0023). |
| BK-E35 | A callout that cannot sanitize headers itself declares the certificate it verified in the `tls` object of `POST /v1/check`; then XFCC and the certificate header inside `headers` are the client's and are dropped, even from an edge caller. |
| BK-E36 | Gateways that understand only some status codes from an authorization subrequest (nginx `auth_request`) get the real status in `possessio-status` and return it unchanged; an adapter error, timeout or unknown status becomes 503, never an allow. |
| BK-E37 | The terminator configuration for each supported edge is generated by `possessio edge render` (BK-L46..L49) and validated with the edge's own tool where it is installed. |

### Load balancer layouts

See [architecture.md §8](architecture.md#8-layouts-with-a-load-balancer-in-front).

| ID | Rule |
|---|---|
| BK-E40 | Client IP comes from PROXY protocol v2 behind an L4 balancer, or from the rightmost `X-Forwarded-For` entry written by an authenticated hop behind L7; never from the leftmost entry. |
| BK-E41 | Behind an L7 balancer that terminates mTLS, the proxy accepts XFCC only over mTLS from the balancer's certificate (pinned by SPKI or by issuing CA plus subject). |
| BK-E42 | The public origin is configuration. Forwarded host and port from the balancer are accepted only if they match it. |
| BK-E43 | In multi-tier edges, every hop accepts only the previous hop and removes identity headers it did not write; the first hop that terminates client TLS is the only writer of certificate identity. |
| BK-E44 | `jti`, nonce state and challenges are kept in one shared cache across all instances, with atomic set-if-absent and TTL ≥ the proof window. A connection the cache closed (restart, replacement) is discarded before use, so no good request is refused for it. |
| BK-E45 | No component relies on sticky sessions for security. |
| BK-E46 | Health checks use a separate listener outside mTLS and outside the gate; the health listener never proxies to the backend. |
| BK-E48 | Behind a third-party CDN or WAF, certificate identity is trusted only over origin-pull mTLS authenticated as that CDN account (its client certificate, not its IP ranges); otherwise the device mTLS host bypasses the CDN (layout L4a) or uses TCP passthrough (L4c). |
| BK-E49 | Envoy is the reference proxy (`ext_authz` decision, native XFCC with `SANITIZE_SET`, SDS for certificate rotation). nginx and Kong are supported adapters through `auth_request` or a plugin calling the check API, with no native C module ([S-0010](adr/S-0010-envoy-reference-proxy.md)). |
| BK-E47 | Proxies, gates and the IdP are NTP-synced; drift above 2 s raises an alarm; the gate refuses to start with drift above 30 s. |

## 4. Acceptance criteria

1. With no configuration, a protected route refuses a plain bearer token (BK-X1).
2. A route in `monitor` accepts a plain bearer token, records `MISSING`, and still refuses a `cnf.jkt` token presented as `Bearer` (BK-X2, BK-X3).
3. A `monitor` route whose expiry passed behaves as `enforce` and an alarm was raised before (BK-X4).
4. With Redis stopped, an `enforce` route answers 503 with a typed reason and nothing reaches the backend (BK-X5).
5. A `Possessio-Context` sent by the client never reaches the backend; the backend library rejects an assertion for another path or replayed (BK-X10, BK-X11, BK-X13).
6. Plain identity headers cannot be enabled without `trust: hop-mtls` (BK-X14).
7. XFCC sent to the proxy by anything other than the authenticated balancer is removed (BK-E11, BK-E41).
8. Two gate instances behind a balancer refuse the second use of a `jti` sent to the other instance (BK-E44).
9. Every adapter passes the contract suite (BK-X30).
