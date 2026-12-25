# possessio-gate

**English** · [Português (Brasil)](README.pt-BR.md)

> Status: **in development** (milestone M1). Spec: [`spec/suite/edge.md`](../../spec/suite/edge.md), decisions
> [S-0001](../../spec/suite/adr/S-0001-decision-service-thin-adapters.md), [S-0002](../../spec/suite/adr/S-0002-signed-context-assertion.md),
> [S-0003](../../spec/suite/adr/S-0003-modes-and-anti-downgrade.md), [S-0010](../../spec/suite/adr/S-0010-envoy-reference-proxy.md).

The gate is the single decision point in front of a legacy API. A proxy (Envoy is the reference) asks the gate
about each request; the gate validates the DPoP proof, the access token, the certificate forwarded by the edge
and the device binding, applies the route mode, and answers with a verdict plus the signed `Possessio-Context`
the backend should receive. Adapters apply the verdict as returned and contain no validation logic.

This page fixes the **interfaces other modules build on**. They are stable for M1; a change goes through this
page first.
## 1. Package API (`go/gate`)

| Type | Role |
|---|---|
| `Gate` | `New(cfg, clock, replay, registry, key)` and `Check(*CheckRequest) Decision`. Never returns an error: an internal failure or panic becomes 503 `unavailable.INTERNAL`. |
| `CheckRequest` | `RequestID`, `Method`, `RawPath` (with query, as the proxy received it), `Authority`, `Headers` (lower-case names, all values), `EdgeCaller`, `Caller`, `Body` and `BodySeen` (`false` means the adapter did not see the whole body). The gate core never reads the body. |
| `Decision` | `Forward`, `Kind` (`allow`, `monitor-allow`, `deny`, `challenge`, `respond`), `Status` (200; the core refuses only with 401, 403, 503; an extension may also refuse with 400, 404, 405, 413, 415; never 500 or 502), `Reason` as `<stage>.<REASON>` (`route.*`, `proof.*`, `token.*`, `binding.*`, `cert.*`, `device.*`, `unavailable.*`), effective `Mode`, `RouteID`, `Set`/`Remove` for the backend, `ResponseHeaders`, `Body`. |
| `Registry` | `FindByJKT`, `HasBoundDevice(sub)`, `Observe(Observation)` (append only). A read while the registry is down returns an error, never empty. `PostgresRegistry` (read side), `CachingRegistry` (cache of at most 60 s, BK-E22) and `MemoryRegistry` (lab). |

### Extension points (`gate/spi.go`, wired through `gate.Options`)

| Interface | Implemented by | Contract |
|---|---|---|
| `ProofModule` | `go/dbsc` (`Requirement() = "dbsc"`), `go/passkey` (`"step-up"`) | `Evaluate(*Context) (ModuleResult, error)`: passed with extra `AMR`, refused 401/403, or a challenge with headers; `Bound(*Context)` feeds anti-downgrade (BK-X3). A route that requires a requirement with no module makes the gate refuse to start. A dependency down: an error with `errors.Is(err, ErrUnavailable)`. |
| `DecisionExtension` | `go/guard`, `go/deceive` | `Review(*Context, Decision) (*Decision, error)`. **Restrict only, enforced by the gate**: over a refusal, a result that would forward is dropped and counted. A panic or error becomes 503. |

`Context` carries the request (identity headers from outside already removed), `RouteID`, `Mode`, public `HTU`,
verified `Subject`, `JKT`, `X5tS256`, `DeviceID`, verified token claims, `AMR` and the first failure found (in
`monitor` the stages keep running, so the logged reason is the one `enforce` would give).

## 2. Decision order (BK-E21)

route policy → DPoP proof (library order, **without** recording `jti`) → access token (JWKS) → certificate from
the edge (BK-E11..E13) → token binding (BK-S1) → device binding (BK-S5) → proof modules (DBSC, step-up) →
mode rule (formal `Suite/Gate.lean`) → `jti` recorded (atomic set-if-absent, shared cache) → context assertion
signed → extensions (restrict-only) → listeners.

## 3. HTTP check API

`POST /v1/check` on the decision listener (mTLS or Unix socket). Request:

```json
{
  "requestId": "6f1c…",
  "method": "GET",
  "path": "/v1/accounts?page=2",
  "authority": "api.example.com",
  "headers": { "authorization": ["DPoP eyJ…"], "dpop": ["eyJ…"], "x-forwarded-client-cert": ["By=…;Hash=…;Cert=…"] },
  "body": "<base64, optional>"
}
```

Response (always HTTP 200 for a well-formed check; the verdict is in the body):

```json
{
  "decision": "allow",
  "status": 200,
  "reason": null,
  "mode": "enforce",
  "route": "accounts",
  "upstream": { "set": { "possessio-context": "eyJ…" }, "remove": ["possessio-context", "x-possessio-user"] },
  "response": { "headers": {}, "body": null }
}
```

`decision` is `allow`, `monitor-allow`, `deny` or `challenge`. A malformed check is answered 400 and the
adapter must treat any non-200 answer, timeout or connection error as a refusal (BK-X21, ST-05).

Optional `"tls": {"clientCertificate": "<PEM, URL-encoded>", "clientCertSha256": "<hex>"}` (BK-E35): the
callout gateway declares the certificate it verified. With `tls` present, `x-forwarded-client-cert` and the
certificate header inside `headers` are treated as the client's and dropped, even from an edge caller. The Go
gate also serves `/v1/auth-request` for nginx (status in `possessio-status`, BK-E36). Details for every adapter
in [`spec/suite/adapters.md`](../../spec/suite/adapters.md).

### Device binding check for the IdP (`POST /v1/device-binding`, BK-I24)

On the internal listener (`go/adapter/internalapi`), for `possessio-keycloak` on `/token`. Caller authenticated
by mTLS (verified chain, SAN mapped in `POSSESSIO_GATE_TLS_CALLERS`), or by a signed body with `Possessio-Signature: t=<unix>,kid=<id>,v1=<b64url HMAC-SHA256(key, t + "." + body)>` (BK-I43;
`t` within 60 s, keys by `kid` in `deviceBindingKeys`, section 5). Body at most 64 KiB: `{"sub","jkt","client_id","x5t#S256"?}`.
The gate does `findByJkt`, checks `sub` and `x5t#S256`, queues a binding observation (route `idp:/token`) and answers
`200 {"status":"registered|unregistered|revoked|mismatch","device_id"?}`. A device of another user is `mismatch`
without `device_id`. Registry down, bad signature or
malformed body answer 503/401/400; the IdP treats anything other than 200 as unavailable and refuses the token.
The endpoint never changes device state (S-0006).

Other listeners: `GET /v1/jwks` (public assertion key, internal listener, `cache-control: max-age=60`, BK-X12), `GET /healthz`
on a separate health listener that never proxies (BK-E46).

## 4. Envoy `ext_authz`

Envoy is the reference proxy (BK-E49). The gate serves `envoy.service.auth.v3.Authorization/Check` over gRPC on
the decision listener; `failure_mode_allow` must be `false` (checked by `possessio doctor`, BK-L21). The
reference configuration lives in [`deploy/envoy/`](../../deploy/envoy/).

## 5. Configuration (`possessio-gate.json`)

Server configuration only (BK-X6): a file mounted read-only, re-read at most every 60 s; a change is audited
(who, when, old and new mode). An invalid file never loads: at start the gate refuses to run, on reload it keeps
the last valid one and raises an alarm.

```json
{
  "gate": { "issuer": "https://gate.internal.example.com", "assertionLifetimeSeconds": 30 },
  "token": { "issuer": "https://idp.example.com/realms/apps", "audience": "api", "jwksUri": "https://idp.example.com/…/certs" },
  "dpop": { "maxAgeSeconds": 300, "skewSeconds": 60 },
  "callers": [ { "id": "spiffe://example.com/envoy-edge", "edge": true } ],
  "edge": { "certificateSource": "rfc9440", "xfccBy": null, "certificateHeader": null },
  "deviceBindingKeys": [ { "kid": "kc-2026-12", "secret": "<base64url, at least 32 bytes>" } ],
  "defaultOrigin": "https://api.example.com",
  "routes": [
    {
      "id": "accounts", "match": "/v1/accounts/**", "methods": ["GET"], "origin": "https://api.example.com",
      "backend": "accounts-api", "require": "dpop+device",
      "mode": "monitor", "owner": "team-accounts", "setAt": "2026-11-28T00:00:00Z", "expiresAt": "2026-12-12T00:00:00Z",
      "changedBy": "maintainer@example.com"
    }
  ]
}
```

`dpop.maxAgeSeconds` goes from 1 to 300 and `dpop.skewSeconds` from 0 to 60; anything else refuses the file.

- `require`: `dpop`, `dpop+device`, `dpop+device+mtls`, `mtls`, `dpop-or-mtls`, `dbsc`, `dbsc-or-dpop` (BK-E23,
  BK-FP03), plus optional `acr` and `stepUp` operations. `mtls` takes a token bound to the client certificate
  (RFC 8705) without DPoP; `dpop-or-mtls` takes either binding and never a bearer token. A path that matches no
  route gets `require: dpop` in `enforce` (BK-X1).
- `dpop.algs`: accepted proof algorithms, default `["ES384", "ES256"]`; also `ML-DSA-65` (BK-CA01..CA05,
  [crypto-agility.md](../../spec/suite/crypto-agility.md)). The list is announced in `WWW-Authenticate` and each
  decision records `dpop_alg`. An empty, repeated or unknown name refuses the start (`DPOP_ALGS`).
- `token.algs`: access token algorithms accepted, from `RS256`, `PS256`, `ES256`, `EdDSA`; default
  `["RS256", "ES256"]` (BK-FP02).
- `conformance`: `{ "profile": "fapi2-sp" | "ofb-fapi-br", "paths": ["/open-banking/**"] }` turns on the FAPI 2.0 or
  Open Finance Brasil resource-server profile on those paths: always `enforce`, sender-constrained token only, the
  profile's algorithms, `x-fapi-interaction-id` checked and echoed ([fapi-profile.md](../../spec/suite/fapi-profile.md)).
- `errors`: `{ "format": "json" | "problem" }`; `problem` sends the gate's own refusals as RFC 9457
  `application/problem+json`, keeping the `error` member (BK-PD01, BK-PD02).
- `POSSESSIO_SSF_CONFIG` (environment): file of the identity provider signal receiver (OpenID SSF, CAEP, RISC). Revoked
  tokens, sessions and disabled accounts fall with 401 `token.REVOKED`, `token.SESSION_REVOKED`,
  `token.ACCOUNT_DISABLED`; push arrives at `POST /v1/ssf/push` on the internal listener
  ([ssf-signals.md](../../spec/suite/ssf-signals.md)).
- `mode` other than `enforce` needs `owner` and `expiresAt` ≤ `setAt` + 30 days (BK-X4); after `expiresAt` the
  route is `enforce`; alarms at 7 days and 1 day before.
- `match`: exact path, or a prefix ending in `/**`. The path is normalized once and ambiguous encodings
  (`%2F`, `%2E`, `%5C`, `..`, `//`, `;`) are refused before route lookup (ST-08).
- `deviceBindingKeys`: HMAC keys that sign `/v1/device-binding` bodies, by `kid` (several during a rotation).
  Without them the endpoint accepts mTLS callers only.
- `edge.certificateSource`: where the edge puts the client certificate. `rfc9440` (default, `Client-Cert` and
  `Client-Cert-Chain`, native in Cloudflare), `xfcc` (optional adapter for Envoy, Istio and F5 Distributed Cloud) or
  `header` (PEM in `certificateHeader`, nginx). One source only; the others are always stripped (BK-OS01..OS06,
  [open-standards.md](../../spec/suite/open-standards.md)).

### Reload while running

`cmd/possessio-gate` rereads the file every `POSSESSIO_GATE_RELOAD_SECONDS` (1 to 60, default 60) and on `SIGHUP`.
A new file is validated whole, like at start, and swapped atomically: each request sees the old configuration or
the new one, never a mix, and the DPoP, token and assertion settings follow it (the IdP JWKS cache is kept while
its source does not change). Each change of a route's effective mode goes to the decision log as a `config-mode`
event (route, before, after, `changedBy`, `owner`, `expiresAt`), and each swap as `config-reload` with both hashes.
An unreadable or invalid file, a route that needs an unregistered module, a `dpop+device+mtls` route in production
without the device CA, or a change to `challenge` or to a `flow` in `monitor` keeps the last valid configuration
and writes a `config-alarm` event (`challenge` and turning `flow` on load state at start; turning `flow` off
applies at once). `callers` and `edge.certificateHeader` only apply after a restart (the log says so). With
`POSSESSIO_SYNC_CONFIG` on, routes come from the bundles and the file is read at start only. Modes that expire
within 7 days or 1 day raise a `mode-alarm` event on every cycle.
## 6. What the backend receives

`Possessio-Context`: a JWS (ES256, `typ` `possessio-context+jwt`) with `iss`, `aud` (route `backend`), `iat`,
`exp` ≤ 30 s, `jti`, `sub`, `device_id`, `jkt`, `x5t#S256`, `acr`, `amr`, `mode`, `htm`, `htu`, `rid`
(BK-X10, BK-X15). Verify it with `go/pcontext` or, in a JVM backend, with `possessio-context`.

## 7. Running the gate (`go/cmd/possessio-gate`)

Policy lives in the file (section 5); the environment only says where things are. The image is built by
[`deploy/gate-go/Dockerfile`](../../deploy/gate-go/Dockerfile) (hardened production:
[`deploy/hardening/images/gate-go.Dockerfile`](../../deploy/hardening/images/gate-go.Dockerfile)) and the lab by
[`deploy/lab/`](../../deploy/lab/).

| Variable | Default | Meaning |
|---|---|---|
| `POSSESSIO_GATE_CONFIG` | `/etc/possessio/possessio-gate.json` | Policy file |
| `POSSESSIO_GATE_LISTEN` | `127.0.0.1` | Listener address |
| `POSSESSIO_GATE_DECISION_PORT`, `_GRPC_PORT`, `_INTERNAL_PORT`, `_HEALTH_PORT` | 9001, 9191, 9002, 9003 | `/v1/check`, `/v1/authz` and `/v1/auth-request`; `ext_authz`; `/v1/jwks` and `/v1/device-binding`; `/healthz` |
| `POSSESSIO_GATE_RELOAD_SECONDS` | 60 | How often the policy file is reread (1 to 60; section 5) |
| `POSSESSIO_GATE_TLS_CERT_FILE`, `_TLS_KEY_FILE`, `_TLS_CLIENT_CA_FILE`, `_TLS_CALLERS` | none | With them the decision, internal and gRPC listeners require a client certificate, and the caller comes from the verified SAN. Add the IdP's SAN to `_TLS_CALLERS` for `/v1/device-binding` over mTLS |
| `POSSESSIO_GATE_LOOPBACK_CALLER` | none | Without TLS only: caller id given to connections from `127.0.0.1` (proxy in the same network namespace) |
| `POSSESSIO_GATE_ASSERTION_KEY` | required | Assertion key: file (lab only), AWS KMS or Vault Transit (`go/keys`). `generate` creates an ephemeral key (lab only) |
| `POSSESSIO_REPLAY` | `redis` | `redis` needs `POSSESSIO_REDIS_URL` (password in `POSSESSIO_REDIS_PASSWORD_FILE`, mTLS through `POSSESSIO_REDIS_TLS_*_FILE`). `memory` is lab only |
| `POSSESSIO_REGISTRY` | `postgres` | `postgres` needs `POSSESSIO_REGISTRY_JDBC_URL` (password in `POSSESSIO_REGISTRY_PASSWORD_FILE`), with the `possessio_gate` role of `deploy/sql/gate-read-side.sql`. `memory` (empty) is lab only |
| `POSSESSIO_SYNC_CONFIG` | none | Turns on control-plane sync (`go/cpsync`). `possessio-gate sync-trust -config FILE -out /etc/possessio/sync-trust/trust.json` writes only the public keys of its floor for the console to verify the applied bundle (BK-CO39) |
| `POSSESSIO_REONBOARD_CONFIG` | none | Turns on the passkey pages for `"require": "reonboard"` routes (`go/reonboard`, S-0018): JSON of the protected application (fields, login points, enrollment mode, brand, upstream, optional directory and SMTP relay, store file); format in `go/cmd/possessio-gate/reonboard.go`. Keys in `POSSESSIO_REONBOARD_PSEUDONYM_KEY_FILE`, `_CODE_KEY_FILE` and `_DBSC_KEY_FILE` (base64url, 32 bytes or more, same on every replica). One gate replica until the shared store. Enrollment is `email` by default (application login, password and a code to the e-mail on file); `"enroll": "password"` drops the code and is **High risk** ([ST-1111](../../spec/suite/threat-model.md)): whoever holds a stolen password enrolls before the owner on an account with no passkey yet. Only turn it on explicitly; the gate logs the warning at start and records `enroll_password_on` in the audit trail |
| `POSSESSIO_GATE_LAB` or `POSSESSIO_GATE_PROFILE=lab` | `false` | Allows the lab-only values above. Never in production |

At start an invalid file or a missing dependency setting stops the gate with exit code 2. `possessio-gate
healthcheck` serves the image without a shell.

Not done yet in the gate: stateless nonce, wiring the step-up module, guard bundles and DBSC storage into
`cmd/possessio-gate`, the SNTP clock drift check (BK-E47) and profile D (gate terminates TLS) in the lab.

### SSF revocation Redis preflight

With the gateway's Redis environment configured, run
`possessio-gate check-ssf-redis` before enabling the SSF receiver. It does not
start the gateway or require PostgreSQL. It requires the production Redis
transport (mTLS, named ACL user, password file) and exits zero only when the
required operations pass in all four SSF key namespaces. Failures name the stage
without printing credentials or Redis responses.

The check writes random canary keys with a 60-second TTL and never uses account
or session identifiers. It is not a recurring health check, does not send a
revocation event, and does not change startup policy. To test against a real,
isolated Redis, build the gateway and run
`bash deploy/lab/ssf-redis-preflight.sh /path/to/possessio-gate /path/to/redis-server`.
The test needs Bash, OpenSSL and Bun and binds Redis to loopback only.
