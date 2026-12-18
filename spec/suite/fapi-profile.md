# Financial-grade resource server profile (`BK-FP`)

**English** · [Português (Brasil)](fapi-profile.pt-BR.md)

Decision: [S-0063](adr/S-0063-fapi-profile.md). Code: `go/gate/conformance.go`, `go/server/token.go`. Tests:
`go/gate/conformance_test.go`, `go/server/token_algs_test.go`, and the `FAPI*` clauses of
[`spec/conformance/clauses.json`](../conformance/clauses.json) checked by `go/conformance/fapi_test.go`.

## 1. Why

Banks in Brazil answer to the Open Finance Brasil security profile (FAPI-BR), and FAPI 2.0 is the profile that
financial APIs elsewhere converge on. Both are written for the authorization server, the client and the resource
server. The gate sits in front of an application that cannot be changed, so it plays the resource server's part:
it is where the token is accepted or refused. This profile makes those rules a switch in `possessio-gate.json`
instead of a checklist each deployment has to rebuild.

Versions checked on 2026-12-10: FAPI 2.0 Security Profile, Final, published 2025-02-22; FAPI 2.0 Message Signing,
Final, 2025-09-25; Open Finance Brasil FAPI-BR v2.2.1, published 2026-07-07 (it still builds on FAPI 1.0 Advanced
for the resource server).

## 2. Rules

| ID | Rule |
| --- | --- |
| BK-FP01 | `conformance.profile` is `fapi2-sp` or `ofb-fapi-br`; `conformance.paths` lists exact paths or `/**` prefixes. The scope is by path, not by route, so a sync bundle that replaces the routes cannot take a path out of the profile. `conformance.origin` (optional) limits the profile to one host with the host rule of route selection: another host that a route declares, serving the same path, stays outside the profile; a host that no route declares, or none, stays inside. Without `origin` the profile covers every host. An `origin` that no route declares refuses the file (`CONFORMANCE_ORIGIN`). |
| BK-FP02 | `token.algs` is the allowlist of access token algorithms (RFC 8725 §3.1), from `RS256`, `PS256`, `ES256` and `EdDSA` (Ed25519). Default `RS256`, `ES256`. `none`, MAC algorithms and unknown names refuse the file. A JWK with `alg` only verifies that algorithm. RSA keys under 2048 bits are not loaded. |
| BK-FP03 | Route requirements `mtls` (token bound to the client certificate, RFC 8705 §3, no DPoP) and `dpop-or-mtls` (either binding; a request with a DPoP header or scheme goes the DPoP way). A bearer token is refused on both. `mtls` asks the edge for the client certificate; `dpop-or-mtls` accepts it when present. |
| BK-FP04 | Inside a profile path the route requirement must bind the token to the sender: `fapi2-sp` takes `dpop`, `dpop+device`, `dpop+device+mtls`, `mtls`, `dpop-or-mtls`; `ofb-fapi-br` takes `mtls`, `dpop+device+mtls`. A route that falls inside a profile path with another requirement, or in `monitor` or `off`, refuses the file (`config.CONFORMANCE_REQUIRE`, `config.CONFORMANCE_MODE`) and the bundle. A broader route (the default `/**`, for example) that serves a profile path with another requirement refuses the request with 403 `fapi.ROUTE_REQUIRE`. |
| BK-FP05 | A profile path is always `enforce`: the mode of the route that serves it is ignored. |
| BK-FP06 | `token.algs` must share at least one algorithm with the profile (`fapi2-sp`: `PS256`, `ES256`, `EdDSA`; `ofb-fapi-br`: `PS256`), or the file is refused. On a profile path a token signed with another algorithm is refused with 401 `token.ALG_PROFILE`. |
| BK-FP07 | `ofb-fapi-br`: the token carries `iat` and `exp` and lives at most 900 seconds (FAPI-BR §5.1 item 11); otherwise 401 `token.LIFETIME_PROFILE`. |
| BK-FP08 | `x-fapi-interaction-id`: a UUID (RFC 9562), at most one. A malformed or repeated one is refused with 400 `fapi.INTERACTION_ID_INVALID`. Under `ofb-fapi-br` a missing one is refused with 400 `fapi.INTERACTION_ID_MISSING`; under `fapi2-sp` the gate creates one. The value goes to the backend and back in the response, refused or not. |
| BK-FP09 | Everything else on a profile path is the gate's ordinary behaviour: the token only in `Authorization` (never in the query, FAPI 2.0 §5.3.4 item 2), expiry and signature checked, DPoP proof and certificate checked as on any route. |

## 3. What the gate does not cover

- Authorization server rules (PAR, PKCE, client authentication, JAR, JARM, token lifetime at issue). They belong to
  the identity provider.
- Revocation of a JWT access token before it expires (FAPI 2.0 §5.3.4 item 3) is covered when the gate receives the
  identity provider's signals (OpenID SSF with CAEP and RISC, [ssf-signals.md](ssf-signals.md)). Without the
  receiver, the token is still sender-constrained and, under FAPI-BR, lives at most 900 s.
- Whether the scope covers the resource (§5.3.4 item 4). The application receives the verified claims in the signed
  assertion. Next step: a per-route scope requirement for applications that do not check scope.
- TLS versions and cipher suites (§5.2): the edge terminates TLS.
- FAPI 2.0 Message Signing: its final text covers JAR, JARM, signed introspection and ID tokens, all between the
  client and the authorization server. Nothing in it is for the resource server. Request and response signing with
  HTTP Message Signatures (RFC 9421) is separate work.

## 4. Threats

| ID | Threat | Mitigation | Rules | Risk |
| --- | --- | --- | --- | --- |
| ST-880 | A sync bundle replaces the routes and leaves a financial path with a weaker requirement or a relaxed mode | Scope by path; the bundle passes the same route check as the file; a broader route serving a profile path refuses the request | BK-FP01, BK-FP04 | Low |
| ST-881 | A token signed with an algorithm outside the profile (RS256, or a key published for another algorithm) passes on a profile path | Allowlist by configuration, profile check on the verified header, JWK `alg` respected | BK-FP02, BK-FP06 | Low |
| ST-882 | A bearer token is accepted on a financial path because the route was written for the legacy mTLS client and DPoP was never presented | `mtls` and `dpop-or-mtls` refuse a token without `cnf`; the certificate must match `x5t#S256` | BK-FP03, BK-FP04 | Low |
| ST-883 | A downgrade from DPoP to certificate (or back) on `dpop-or-mtls`: a token bound to a key is presented without its proof | The binding check runs on the token's own `cnf`: `jkt` needs the proof, `x5t#S256` needs the certificate | BK-FP03 | Low |
| ST-884 | A forged or repeated `x-fapi-interaction-id` pollutes the bank's trace or injects text into logs | UUID form only, one header, the gate's value is the one forwarded and returned | BK-FP08 | Low |
| ST-885 | A long-lived token issued by a misconfigured identity provider stays usable on an FAPI-BR path | Lifetime check on the verified token | BK-FP07 | Low |
| ST-886 | An operator turns a financial path to `monitor` to "debug" and forgets it | Profile paths are always `enforce`; the file is refused | BK-FP04, BK-FP05 | Low |

## 5. Next steps

- Per-route scope requirement (the deviation above). Revocation is done by signals ([ssf-signals.md](ssf-signals.md)).
- Request and response signing with HTTP Message Signatures (RFC 9421) and Content-Digest (RFC 9530).
- The `Client-Cert` header (RFC 9440) in place of XFCC is separate work; `mtls` routes use whatever
  header the edge configures.
