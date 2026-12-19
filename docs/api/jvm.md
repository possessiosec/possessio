# API reference: JVM integration (`possessio-server`)

**English** · [Português (Brasil)](../pt-BR/api/jvm.md) · [Español](../es/api/jvm.md) · [简体中文](../zh-Hans/api/jvm.md)

Package `dev.possessio.server`. JVM 17, no dependencies. Exceptions carry only a reason, never the proof or token.

## `DPoPProofValidator`

Validates a DPoP proof in the order of [`spec/README.md` §6](../../spec/README.md#6-server-validation). ES256 only. Thread-safe.

| Member | Description |
|---|---|
| `static builder()` | |
| `validate(DPoPRequest) throws DPoPValidationException → ValidatedProof` | Runs every check; records `(jkt, jti)` in the replay cache only if all pass |
| `static ath(String accessToken)` | `base64url(SHA-256(token))` |
| `MAX_PROOF_LENGTH = 8192` | Maximum accepted header length |

### `DPoPProofValidator.Builder`

| Method | Default | Description |
|---|---|---|
| `clock(Clock)` | `Clock.systemUTC()` | |
| `maxAge(Duration)` | 300 s | Oldest acceptable `iat`. With required nonces, 60 s is usually enough |
| `clockSkew(Duration)` | 60 s | Tolerance for `iat` in the future |
| `replayCache(ReplayCache)` | `InMemoryReplayCache` | Use a shared cache with several nodes |
| `nonceVerifier(NonceVerifier)` | none | Checks a nonce when present |
| `requireNonce(boolean)` | `false` | Every proof must carry a valid nonce. Needs a verifier |

### Checks, in order

| # | Check | Reason on failure |
|---|---|---|
| 1 | Exactly one `DPoP` header, no comma, at most 8 KiB | `MISSING`, `MULTIPLE`, `MALFORMED` |
| 2 | Three base64url parts, strict JSON header and payload, no `crit` | `MALFORMED` |
| 3 | `typ` = `dpop+jwt`, `alg` = `ES256` | `TYP`, `ALG` |
| 4 | Public P-256 `jwk` with no `d`, 32-byte coordinates, point on the curve; valid signature | `JWK`, `SIGNATURE` |
| 5 | `htm` equals the method; `htu` equals the expected public URL after normalization | `HTM`, `HTU` |
| 6 | Integer `iat` within `[now − maxAge, now + clockSkew]` | `IAT` |
| 7 | Nonce valid when required, or when present and a verifier is set | `NONCE` |
| 8 | `jti` of 8 to 128 characters | `MALFORMED` |
| 9 | `ath` matches the token; `jkt` matches `cnf.jkt` | `ATH`, `JKT_MISMATCH` |
| 10 | `(jkt, jti)` not seen within `maxAge + clockSkew` | `JTI` |

## `DPoPRequest` (record)

`DPoPRequest(List<String> dpopHeaders, String method, String htu, String accessToken, String expectedJkt)`

| Field | Description |
|---|---|
| `dpopHeaders` | **All** received `DPoP` header values, to detect duplicates |
| `method` | HTTP method |
| `htu` | Public URL of the call (see `PublicHtu`) |
| `accessToken` | Token from `Authorization: DPoP`, or `null` at the token endpoint |
| `expectedJkt` | The token's `cnf.jkt`, or `null` |

## `ValidatedProof` (record)

`jkt`, `jti`, `issuedAt`, `nonce`. Log `jkt`; never log the proof or token.

## `DPoPValidationException`

| Member | Description |
|---|---|
| `reason()` | `MISSING`, `MULTIPLE`, `MALFORMED`, `TYP`, `ALG`, `JWK`, `SIGNATURE`, `HTM`, `HTU`, `IAT`, `NONCE`, `JTI`, `ATH`, `JKT_MISMATCH`. Use in rejection metrics |
| `errorCode()` | `use_dpop_nonce` for `NONCE`, `invalid_token` for `MISSING`, `invalid_dpop_proof` otherwise |
| `useDPoPNonce()` | `true` for `NONCE`: send a fresh `DPoP-Nonce` |
| `wwwAuthenticate()` | `DPoP error="…", algs="ES384 ES256"`, for 401 responses |
| `tokenEndpointBody()` | `{"error":"…"}`, for 400 responses at the token endpoint |

## `TokenBinding`

| Member | Description |
|---|---|
| `parseAuthorization(String header) → Authorization(scheme, token)` | Throws `IllegalArgumentException` without scheme or token |
| `check(Map<String,Object> cnf, String scheme, String proofJkt, String presentedX5t) throws TokenBindingException → Result` | Anti-downgrade (`BK-S1`): `cnf.jkt` requires the `DPoP` scheme and a proof from that key; `cnf.x5t#S256` requires the same certificate |
| `Result` | `BEARER`, `DPOP`, `MTLS`, `DPOP_AND_MTLS` |

### `TokenBindingException`

`reason()`: `DOWNGRADE` (bound token sent as Bearer), `MISSING_PROOF`, `JKT_MISMATCH`, `MISSING_CERTIFICATE`, `CERTIFICATE_MISMATCH`. Answer 401 `invalid_token`.

## `DeviceBinding` and `DeviceRecord`

Server-side device binding (`BK-S5`), the recommended pattern: DPoP mandatory, `cnf.x5t#S256` optional.

| Member | Description |
|---|---|
| `record DeviceRecord(String deviceId, String subject, Set<String> registeredJkts, Optional<String> certificateX5t, boolean active)` | Registry entry, written only by the enrollment service |
| `static DeviceRecord check(Optional<DeviceRecord> device, String tokenSubject, String proofJkt, String presentedX5t) throws DeviceBindingException` | Active device of the same subject, proof key registered for it; a presented certificate must equal `certificateX5t` |

`DeviceBindingException.reason()`: `UNKNOWN_DEVICE`, `REVOKED`, `USER_MISMATCH`, `KEY_NOT_REGISTERED` (no proof, or key not registered), `CERTIFICATE_MISMATCH`.

## `PublicHtu`

| Member | Description |
|---|---|
| `normalize(String url)` | Same rule as the clients (`BK-P5`) |
| `from(String scheme, String hostPort, String rawPath)` | Builds the public `htu` from trusted edge values (for example `X-Forwarded-Proto`, `X-Forwarded-Host`) and the raw request path. Rejects `@` and malformed hosts; drops query and fragment |

## Nonces

| Type | Description |
|---|---|
| `NonceVerifier` | `boolean isValid(String nonce)` |
| `NonceKey(String kid, byte[] secret)` | HMAC key with an identifier that travels inside the nonce. `kid`: 1–16 chars `[A-Za-z0-9_-]`; secret of at least 32 bytes, identical on every node |
| `StatelessNonceService(List<NonceKey> keys, Duration window, Clock clock)` | Nonce `<kid>.<window>.<HMAC>`. The first key issues (`current()`, `currentKid()`), all keys validate; accepts the current and previous windows. `StatelessNonceService(byte[] secret, …)` keeps working with kid `k0` |

**Rotating the HMAC key** (`BK-S6`) without breaking clients holding a nonce: deploy `[new, old]` to every node, wait at least two windows, then deploy `[new]`.

## Access tokens and JWKS

| Type | Description |
|---|---|
| `JwksSource` | `String fetch() throws IOException`: your HTTP client, with a short timeout |
| `JwksKeyResolver(JwksSource, Duration minRefetchInterval, [Duration refreshInterval, [Duration maxStaleness,]] Clock)` | `resolve(kid, alg)`, `invalidate()`. Several keys per set (RS256 ≥ 2048 bits, ES256), `use=enc` ignored; nothing is accepted without a key (`BK-S7`). Each successful fetch replaces the whole set, and the set is refetched every `refreshInterval` (default 5 min), so a key removed by the IdP stops verifying within that interval. An unknown `kid` triggers at most one extra fetch per `minRefetchInterval`. A failed fetch keeps the known keys and is retried at most once per `minRefetchInterval`; with no successful fetch for `maxStaleness` (default 1 h), every key is refused (fail closed). `invalidate()` forces a fetch on the next call, for example on an IdP rotation notice |

| `AccessTokenVerifier.builder().keys(r).issuer(…).audience(…).clock(…).clockSkew(…)` | `verify(jwt)` → `VerifiedToken` (`claims()`, `subject()`, `cnf()`): signature, `exp`, `nbf`, `iss`, `aud` |
| `TokenVerificationException.reason()` | `MALFORMED`, `ALG`, `UNKNOWN_KEY`, `SIGNATURE`, `EXPIRED`, `NOT_YET_VALID`, `ISSUER`, `AUDIENCE`. Answer 401 `invalid_token` |

## Contract suite

`dev.possessio.server.contract`: `ContractSuite.run(json, Adapter)`, `Adapter`, `PossessioAdapter`, `ContractAdapterMain` (JSON-lines CLI). Cases and protocol in [`spec/contract/`](../../spec/contract/README.md). A gateway plugin that wraps Possessio must pass the same cases (`BK-S8`).

## Replay cache

| Type | Description |
|---|---|
| `ReplayCache` | `boolean firstSeen(String jkt, String jti, Duration ttl)`: records the pair and returns `true` if it was new. **Must be atomic** (for example Redis `SET NX PX`) |
| `InMemoryReplayCache()` / `(Clock)` | Single node and tests. Sweeps expired entries above 100 000 entries |

## Certificates

| Type | Members |
|---|---|
| `CertificateBinding` | `x5tS256(byte[] der)`, `x5tS256FromHex(String hex)` |
| `Xfcc` | `parse(String header) → List<Element>`, Envoy-style `By=…;Hash=…;Cert="…";Chain="…";Subject="…";URI=…;DNS=…`, one element per hop |
| `Xfcc.Element` | `by`, `hash`, `cert`, `chain`, `subject`, `uris`, `dns`; `x5tS256()`, `certificateDer()`, `uriWithPrefix(String)` |

## Utilities

| Type | Members |
|---|---|
| `Jwk` | `thumbprint(Map<String,Object>)` (RFC 7638 for EC, RSA, OKP), `p256PublicKey(Object)` (strict import) |
| `Json` | `parseObject(String)`: strict parser that rejects duplicate members, deep nesting and trailing data |
