# Getting started: JVM integration

**English** · [Português (Brasil)](../pt-BR/getting-started/server-jvm.md) · [Español](../es/getting-started/server-jvm.md) · [简体中文](../zh-Hans/getting-started/server-jvm.md)

`possessio-server` validates DPoP proofs and token bindings in any service on JVM 17+, servlet filter, gateway plugin or sidecar. It has no dependencies beyond the JDK and is safe for concurrent use.

The steps below do **not** parse or verify the access token itself. Your existing JWT library or token introspection gives you the token's `cnf` claim; Possessio checks that the request proves what `cnf` says. (To verify the token against the IdP JWKS, see `AccessTokenVerifier` in the [API reference](../api/jvm.md#access-tokens-and-jwks).)

## 1. Add the dependency

```kotlin
implementation("dev.possessio:possessio-server:0.1.0")
```

```xml
<dependency>
  <groupId>dev.possessio</groupId>
  <artifactId>possessio-server</artifactId>
  <version>0.1.0</version>
</dependency>
```

## 2. Build the validator once

```java
byte[] nonceSecret = loadSecret("dpop-nonce-secret");            // 32+ random bytes, same on every node
StatelessNonceService nonces = new StatelessNonceService(nonceSecret, Duration.ofMinutes(5), Clock.systemUTC());

DPoPProofValidator validator = DPoPProofValidator.builder()
    .replayCache(redisReplayCache)          // shared across nodes; see below
    .nonceVerifier(nonces)
    .requireNonce(true)                     // optional; see "Nonces"
    .maxAge(Duration.ofSeconds(60))         // default 300 s
    .clockSkew(Duration.ofSeconds(60))      // default 60 s
    .build();
```

## 3. Validate each request

```java
// 1. Token: verify signature/expiry with your own library, then read cnf.
TokenBinding.Authorization auth = TokenBinding.parseAuthorization(request.getHeader("Authorization"));
Map<String, Object> cnf = verifiedClaims(auth.token()).cnf();     // may be null
String cnfJkt = cnf == null ? null : (String) cnf.get("jkt");

// 2. Public htu, from the trusted edge, never from the internal URL.
String htu = PublicHtu.from(trustedForwardedProto, trustedForwardedHost, request.getRequestURI());

// 3. Proof (only when the client used the DPoP scheme or the token is DPoP-bound).
ValidatedProof proof = null;
List<String> dpop = Collections.list(request.getHeaders("DPoP"));
if (!dpop.isEmpty() || cnfJkt != null || "dpop".equalsIgnoreCase(auth.scheme())) {
    proof = validator.validate(new DPoPRequest(dpop, request.getMethod(), htu, auth.token(), cnfJkt));
}

// 4. Certificate presented at the edge (mTLS), if any.
String presentedX5t = trustedClientCertificateThumbprint(request);  // see below, or null

// 5. Anti-downgrade: the request must prove whatever the token is bound to.
TokenBinding.Result binding = TokenBinding.check(cnf, auth.scheme(),
    proof == null ? null : proof.jkt(), presentedX5t);

// 6. Device binding (recommended pattern): the proof key is registered for an active
//    device of this user; a presented certificate must be the registered one.
DeviceRecord device = DeviceBinding.check(registry.findByJkt(proof == null ? null : proof.jkt()),
    verifiedClaims(auth.token()).subject(), proof == null ? null : proof.jkt(), presentedX5t);
```

`TokenBinding.check` returns `BEARER`, `DPOP`, `MTLS` or `DPOP_AND_MTLS`. Use it to enforce policy per route, for example "this route requires `DPOP` or stronger".

`DeviceBinding.check` is the server-side device binding of the recommended pattern (DPoP mandatory, `cnf.x5t#S256` optional). The registry lookup is yours: index it by `jkt` (or by certificate thumbprint or device id), cache it briefly, invalidate on revocation and fail closed when it is unavailable. Failures (`UNKNOWN_DEVICE`, `REVOKED`, `USER_MISMATCH`, `KEY_NOT_REGISTERED`, `CERTIFICATE_MISMATCH`) should be answered with 401 or 403 and never forwarded to the backend.

## 4. Answer errors correctly

```java
} catch (DPoPValidationException e) {
    if (e.useDPoPNonce()) response.setHeader("DPoP-Nonce", nonces.current());
    response.setStatus(401);
    response.setHeader("WWW-Authenticate", e.wwwAuthenticate());   // DPoP error="…", algs="ES384 ES256"
    log.info("dpop_reject reason={}", e.reason());                  // never the proof or the token
} catch (TokenBindingException e) {
    response.setStatus(401);
    response.setHeader("WWW-Authenticate", "DPoP error=\"invalid_token\", algs=\"ES256\"");
    log.info("binding_reject reason={}", e.reason());
}
```

At the token endpoint, answer `400` with `e.tokenEndpointBody()` (`{"error":"…"}`) instead of `WWW-Authenticate`.

Send the current nonce on successful responses too (`DPoP-Nonce: nonces.current()`), so clients pick up the next window before the old one expires.

## 5. Forwarded client certificates (mTLS)

When the edge terminates TLS, it forwards the client certificate in a header. For an Envoy-style `x-forwarded-client-cert`:

```java
List<Xfcc.Element> hops = Xfcc.parse(request.getHeader("x-forwarded-client-cert"));
Xfcc.Element client = hops.get(0);           // the element added by your trusted edge
String presentedX5t = client.hash() != null
    ? client.x5tS256()                        // from the Hash field (SHA-256 hex)
    : CertificateBinding.x5tS256(client.certificateDer().orElseThrow());
Optional<String> deviceId = client.uriWithPrefix("urn:example:device:");
```

If your edge forwards the certificate in another header (PEM or base64 DER), decode it and call `CertificateBinding.x5tS256(der)`.

Accept this header **only** from the trusted edge, and make sure the edge deletes any copy sent by the client. See [Server requirements](../server-requirements.md#5-edge-and-tls-termination).

## 6. Replay cache in production

`InMemoryReplayCache` is for one node and tests. With several nodes, implement `ReplayCache` on a shared store. The operation must be atomic:

```java
ReplayCache redisReplayCache = (jkt, jti, ttl) ->
    "OK".equals(redis.set("dpop:" + jkt + ":" + jti, "1", SetParams.setParams().nx().px(ttl.toMillis())));
```

The validator writes the `(jkt, jti)` pair only after every other check passed, so an invalid proof cannot fill the cache or burn a legitimate `jti`. The TTL it passes is `maxAge + clockSkew`, which is enough: an older proof already fails the `iat` check.

Decide what happens when the cache is down. Failing open turns DPoP into a bearer token with extra steps; fail closed or degrade only for low-risk routes.

## 7. Nonces

- **Not required** (`requireNonce(false)`, default): a nonce in the proof is checked if a verifier is configured; proofs without nonce pass on `iat` and `jti` alone.
- **Required**: every proof must carry a valid nonce. Clients get one through `use_dpop_nonce` and the library retries once. Shorter windows and a shorter `maxAge` reduce the value of pre-computed proofs.

`StatelessNonceService` derives the nonce from an HMAC of the time window. Nothing is stored; the current and previous windows are accepted. Every node needs the same secret.

Next: [API reference (JVM integration)](../api/jvm.md) and [Server requirements](../server-requirements.md).
