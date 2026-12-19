# Inicio rápido: integración JVM

[English](../../getting-started/server-jvm.md) · [Português (Brasil)](../../pt-BR/getting-started/server-jvm.md) · **Español** · [简体中文](../../zh-Hans/getting-started/server-jvm.md)

> Traducción de la versión en inglés. Si difieren, prevalece la [versión en inglés](../../getting-started/server-jvm.md).

`possessio-server` valida pruebas DPoP y vinculaciones de token en cualquier servicio en la JVM 17+, servlet filter, plugin de gateway o sidecar. No depende de nada fuera del JDK y es seguro para uso concurrente.

Los pasos de abajo **no** analizan ni verifican el access token en sí. Su biblioteca JWT actual o la introspección del token le da el claim `cnf` del token; Possessio verifica que la solicitud demuestra lo que dice `cnf`. (Para verificar el token contra el JWKS del IdP, vea `AccessTokenVerifier` en la [referencia de la API](../api/jvm.md#access-tokens-y-jwks).)

## 1. Agregue la dependencia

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

## 2. Construya el validador una sola vez

```java
byte[] nonceSecret = loadSecret("dpop-nonce-secret");            // 32+ bytes aleatorios, iguales en todos los nodos
StatelessNonceService nonces = new StatelessNonceService(nonceSecret, Duration.ofMinutes(5), Clock.systemUTC());

DPoPProofValidator validator = DPoPProofValidator.builder()
    .replayCache(redisReplayCache)          // compartida entre nodos; vea abajo
    .nonceVerifier(nonces)
    .requireNonce(true)                     // opcional; vea "Nonces"
    .maxAge(Duration.ofSeconds(60))         // por defecto 300 s
    .clockSkew(Duration.ofSeconds(60))      // por defecto 60 s
    .build();
```

## 3. Valide cada solicitud

```java
// 1. Token: verifique firma/vencimiento con su propia biblioteca y luego lea cnf.
TokenBinding.Authorization auth = TokenBinding.parseAuthorization(request.getHeader("Authorization"));
Map<String, Object> cnf = verifiedClaims(auth.token()).cnf();     // puede ser null
String cnfJkt = cnf == null ? null : (String) cnf.get("jkt");

// 2. htu público, del borde de confianza, nunca de la URL interna.
String htu = PublicHtu.from(trustedForwardedProto, trustedForwardedHost, request.getRequestURI());

// 3. Prueba (solo cuando el cliente usó el esquema DPoP o el token está vinculado a DPoP).
ValidatedProof proof = null;
List<String> dpop = Collections.list(request.getHeaders("DPoP"));
if (!dpop.isEmpty() || cnfJkt != null || "dpop".equalsIgnoreCase(auth.scheme())) {
    proof = validator.validate(new DPoPRequest(dpop, request.getMethod(), htu, auth.token(), cnfJkt));
}

// 4. Certificado presentado en el borde (mTLS), si lo hay.
String presentedX5t = trustedClientCertificateThumbprint(request);  // vea abajo, o null

// 5. Anti-downgrade: la solicitud debe demostrar aquello a lo que el token está vinculado.
TokenBinding.Result binding = TokenBinding.check(cnf, auth.scheme(),
    proof == null ? null : proof.jkt(), presentedX5t);

// 6. Vinculación al dispositivo (patrón recomendado): la clave de la prueba está registrada para un
//    dispositivo activo de este usuario; un certificado presentado debe ser el registrado.
DeviceRecord device = DeviceBinding.check(registry.findByJkt(proof == null ? null : proof.jkt()),
    verifiedClaims(auth.token()).subject(), proof == null ? null : proof.jkt(), presentedX5t);
```

`TokenBinding.check` devuelve `BEARER`, `DPOP`, `MTLS` o `DPOP_AND_MTLS`. Úselo para aplicar políticas por ruta, por ejemplo "esta ruta exige `DPOP` o algo más fuerte".

`DeviceBinding.check` es la vinculación al dispositivo en el servidor del patrón recomendado (DPoP obligatorio, `cnf.x5t#S256` opcional). La búsqueda en el registro es suya: indéxelo por `jkt` (o por thumbprint del certificado o id del dispositivo), use una caché breve, invalídela en la revocación y rechace cuando no esté disponible. Los fallos (`UNKNOWN_DEVICE`, `REVOKED`, `USER_MISMATCH`, `KEY_NOT_REGISTERED`, `CERTIFICATE_MISMATCH`) deben responderse con 401 o 403 y nunca reenviarse al backend.

## 4. Responda los errores correctamente

```java
} catch (DPoPValidationException e) {
    if (e.useDPoPNonce()) response.setHeader("DPoP-Nonce", nonces.current());
    response.setStatus(401);
    response.setHeader("WWW-Authenticate", e.wwwAuthenticate());   // DPoP error="…", algs="ES384 ES256"
    log.info("dpop_reject reason={}", e.reason());                  // nunca la prueba ni el token
} catch (TokenBindingException e) {
    response.setStatus(401);
    response.setHeader("WWW-Authenticate", "DPoP error=\"invalid_token\", algs=\"ES256\"");
    log.info("binding_reject reason={}", e.reason());
}
```

En el token endpoint, responda `400` con `e.tokenEndpointBody()` (`{"error":"…"}`) en lugar de `WWW-Authenticate`.

Envíe el nonce actual también en las respuestas exitosas (`DPoP-Nonce: nonces.current()`), para que los clientes tomen la ventana siguiente antes de que venza la anterior.

## 5. Certificados de cliente reenviados (mTLS)

Cuando el borde termina el TLS, reenvía el certificado de cliente en un encabezado. Para un `x-forwarded-client-cert` al estilo de Envoy:

```java
List<Xfcc.Element> hops = Xfcc.parse(request.getHeader("x-forwarded-client-cert"));
Xfcc.Element client = hops.get(0);           // el elemento agregado por su borde de confianza
String presentedX5t = client.hash() != null
    ? client.x5tS256()                        // a partir del campo Hash (SHA-256 en hex)
    : CertificateBinding.x5tS256(client.certificateDer().orElseThrow());
Optional<String> deviceId = client.uriWithPrefix("urn:example:device:");
```

Si su borde reenvía el certificado en otro encabezado (PEM o DER en base64), decodifíquelo y llame a `CertificateBinding.x5tS256(der)`.

Acepte este encabezado **solo** del borde de confianza, y asegúrese de que el borde borre cualquier copia enviada por el cliente. Vea [Requisitos del servidor](../server-requirements.md#5-borde-y-terminación-tls).

## 6. Caché de replay en producción

`InMemoryReplayCache` es para un solo nodo y para pruebas. Con varios nodos, implemente `ReplayCache` sobre un almacenamiento compartido. La operación debe ser atómica:

```java
ReplayCache redisReplayCache = (jkt, jti, ttl) ->
    "OK".equals(redis.set("dpop:" + jkt + ":" + jti, "1", SetParams.setParams().nx().px(ttl.toMillis())));
```

El validador registra el par `(jkt, jti)` solo después de que pasaron todas las demás verificaciones, así que una prueba inválida no llena la caché ni "quema" un `jti` legítimo. El TTL que pasa es `maxAge + clockSkew`, lo cual basta: una prueba más antigua ya falla en la verificación de `iat`.

Decida qué pasa cuando la caché no está disponible. Dejar pasar convierte a DPoP en un token bearer con pasos extra; rechace, o degrade solo en rutas de bajo riesgo.

## 7. Nonces

- **No obligatorio** (`requireNonce(false)`, por defecto): un nonce en la prueba se verifica si hay un verificador configurado; las pruebas sin nonce pasan solo por `iat` y `jti`.
- **Obligatorio**: toda prueba debe llevar un nonce válido. Los clientes lo obtienen con `use_dpop_nonce` y la biblioteca reintenta una vez. Ventanas y `maxAge` más cortos reducen el valor de las pruebas calculadas de antemano.

`StatelessNonceService` deriva el nonce de un HMAC de la ventana de tiempo. No se guarda nada; se aceptan la ventana actual y la anterior. Todos los nodos necesitan el mismo secreto.

Siguiente: [Referencia de la API (integración JVM)](../api/jvm.md) y [Requisitos del servidor](../server-requirements.md).
