# Referencia de la API: integración JVM (`possessio-server`)

[English](../../api/jvm.md) · [Português (Brasil)](../../pt-BR/api/jvm.md) · **Español** · [简体中文](../../zh-Hans/api/jvm.md)

> Traducción de la versión en inglés. Si difieren, prevalece la [versión en inglés](../../api/jvm.md).

Paquete `dev.possessio.server`. JVM 17, sin dependencias. Las excepciones solo llevan un motivo, nunca la prueba ni el token.

## `DPoPProofValidator`

Valida una prueba DPoP en el orden de [`spec/README.es.md` §6](../../../spec/README.es.md#6-validación-en-el-servidor). Solo ES256. Seguro entre hilos.

| Miembro | Descripción |
|---|---|
| `static builder()` | |
| `validate(DPoPRequest) throws DPoPValidationException → ValidatedProof` | Ejecuta todas las verificaciones; registra `(jkt, jti)` en la caché de replay solo si todas pasan |
| `static ath(String accessToken)` | `base64url(SHA-256(token))` |
| `MAX_PROOF_LENGTH = 8192` | Longitud máxima aceptada del encabezado |

### `DPoPProofValidator.Builder`

| Método | Por defecto | Descripción |
|---|---|---|
| `clock(Clock)` | `Clock.systemUTC()` | |
| `maxAge(Duration)` | 300 s | `iat` más antiguo aceptado. Con nonces obligatorios, 60 s suele bastar |
| `clockSkew(Duration)` | 60 s | Tolerancia para `iat` en el futuro |
| `replayCache(ReplayCache)` | `InMemoryReplayCache` | Use una caché compartida con varios nodos |
| `nonceVerifier(NonceVerifier)` | ninguno | Verifica el nonce cuando está presente |
| `requireNonce(boolean)` | `false` | Toda prueba debe llevar un nonce válido. Requiere un verificador |

### Verificaciones, en orden

| # | Verificación | Motivo del rechazo |
|---|---|---|
| 1 | Exactamente un encabezado `DPoP`, sin coma, hasta 8 KiB | `MISSING`, `MULTIPLE`, `MALFORMED` |
| 2 | Tres partes base64url, header y payload en JSON estricto, sin `crit` | `MALFORMED` |
| 3 | `typ` = `dpop+jwt`, `alg` = `ES256` | `TYP`, `ALG` |
| 4 | `jwk` pública P-256 sin `d`, coordenadas de 32 bytes, punto en la curva; firma válida | `JWK`, `SIGNATURE` |
| 5 | `htm` igual al método; `htu` igual a la URL pública esperada tras la normalización | `HTM`, `HTU` |
| 6 | `iat` entero dentro de `[ahora − maxAge, ahora + clockSkew]` | `IAT` |
| 7 | Nonce válido cuando se exige, o cuando está presente y hay un verificador | `NONCE` |
| 8 | `jti` de 8 a 128 caracteres | `MALFORMED` |
| 9 | `ath` coincide con el token; `jkt` coincide con `cnf.jkt` | `ATH`, `JKT_MISMATCH` |
| 10 | `(jkt, jti)` no visto dentro de `maxAge + clockSkew` | `JTI` |

## `DPoPRequest` (record)

`DPoPRequest(List<String> dpopHeaders, String method, String htu, String accessToken, String expectedJkt)`

| Campo | Descripción |
|---|---|
| `dpopHeaders` | **Todos** los valores recibidos del encabezado `DPoP`, para detectar duplicados |
| `method` | Método HTTP |
| `htu` | URL pública de la llamada (vea `PublicHtu`) |
| `accessToken` | Token de `Authorization: DPoP`, o `null` en el token endpoint |
| `expectedJkt` | El `cnf.jkt` del token, o `null` |

## `ValidatedProof` (record)

`jkt`, `jti`, `issuedAt`, `nonce`. Registre el `jkt`; nunca registre la prueba ni el token.

## `DPoPValidationException`

| Miembro | Descripción |
|---|---|
| `reason()` | `MISSING`, `MULTIPLE`, `MALFORMED`, `TYP`, `ALG`, `JWK`, `SIGNATURE`, `HTM`, `HTU`, `IAT`, `NONCE`, `JTI`, `ATH`, `JKT_MISMATCH`. Úselo en métricas de rechazo |
| `errorCode()` | `use_dpop_nonce` para `NONCE`, `invalid_token` para `MISSING`, `invalid_dpop_proof` en los demás casos |
| `useDPoPNonce()` | `true` para `NONCE`: envíe un `DPoP-Nonce` nuevo |
| `wwwAuthenticate()` | `DPoP error="…", algs="ES384 ES256"`, para respuestas 401 |
| `tokenEndpointBody()` | `{"error":"…"}`, para respuestas 400 en el token endpoint |

## `TokenBinding`

| Miembro | Descripción |
|---|---|
| `parseAuthorization(String header) → Authorization(scheme, token)` | Lanza `IllegalArgumentException` sin esquema o sin token |
| `check(Map<String,Object> cnf, String scheme, String proofJkt, String presentedX5t) throws TokenBindingException → Result` | Anti-downgrade (`BK-S1`): `cnf.jkt` exige el esquema `DPoP` y una prueba de esa clave; `cnf.x5t#S256` exige el mismo certificado |
| `Result` | `BEARER`, `DPOP`, `MTLS`, `DPOP_AND_MTLS` |

### `TokenBindingException`

`reason()`: `DOWNGRADE` (token vinculado enviado como Bearer), `MISSING_PROOF`, `JKT_MISMATCH`, `MISSING_CERTIFICATE`, `CERTIFICATE_MISMATCH`. Responda 401 `invalid_token`.

## `DeviceBinding` y `DeviceRecord`

Vinculación al dispositivo en el servidor (`BK-S5`), el patrón recomendado: DPoP obligatorio, `cnf.x5t#S256` opcional.

| Miembro | Descripción |
|---|---|
| `record DeviceRecord(String deviceId, String subject, Set<String> registeredJkts, Optional<String> certificateX5t, boolean active)` | Entrada del registro, escrita solo por el servicio de enrolamiento |
| `static DeviceRecord check(Optional<DeviceRecord> device, String tokenSubject, String proofJkt, String presentedX5t) throws DeviceBindingException` | Dispositivo activo del mismo subject, clave de la prueba registrada para él; un certificado presentado debe ser igual a `certificateX5t` |

`DeviceBindingException.reason()`: `UNKNOWN_DEVICE`, `REVOKED`, `USER_MISMATCH`, `KEY_NOT_REGISTERED` (sin prueba, o clave no registrada), `CERTIFICATE_MISMATCH`.

## `PublicHtu`

| Miembro | Descripción |
|---|---|
| `normalize(String url)` | La misma regla que los clientes (`BK-P5`) |
| `from(String scheme, String hostPort, String rawPath)` | Construye el `htu` público a partir de valores confiables del borde (por ejemplo `X-Forwarded-Proto`, `X-Forwarded-Host`) y la ruta cruda de la solicitud. Rechaza `@` y hosts mal formados; descarta query y fragmento |

## Nonces

| Tipo | Descripción |
|---|---|
| `NonceVerifier` | `boolean isValid(String nonce)` |
| `NonceKey(String kid, byte[] secret)` | Clave HMAC con un identificador que viaja dentro del nonce. `kid`: 1 a 16 caracteres `[A-Za-z0-9_-]`; secreto de al menos 32 bytes, idéntico en todos los nodos |
| `StatelessNonceService(List<NonceKey> keys, Duration window, Clock clock)` | Nonce `<kid>.<ventana>.<HMAC>`. La primera clave emite (`current()`, `currentKid()`), todas validan; acepta la ventana actual y la anterior. `StatelessNonceService(byte[] secret, …)` sigue funcionando, con kid `k0` |

**Rotar la clave HMAC** (`BK-S6`) sin romper a los clientes que ya tienen un nonce: despliegue `[nueva, antigua]` en todos los nodos, espere al menos dos ventanas y luego despliegue `[nueva]`.

## Access tokens y JWKS

| Tipo | Descripción |
|---|---|
| `JwksSource` | `String fetch() throws IOException`: su cliente HTTP, con un timeout corto |
| `JwksKeyResolver(JwksSource, Duration minRefetchInterval, [Duration refreshInterval, [Duration maxStaleness,]] Clock)` | `resolve(kid, alg)`, `invalidate()`. Varias claves por conjunto (RS256 ≥ 2048 bits, ES256), `use=enc` ignorado; nada se acepta sin clave (`BK-S7`). Cada búsqueda exitosa reemplaza el conjunto completo, y el conjunto se vuelve a buscar cada `refreshInterval` (por defecto 5 min): una clave retirada por el IdP deja de verificar en ese plazo. Un `kid` desconocido dispara como máximo una búsqueda extra por `minRefetchInterval`. Una búsqueda fallida conserva las claves conocidas y se reintenta como máximo una vez por `minRefetchInterval`; sin búsqueda exitosa durante `maxStaleness` (por defecto 1 h), se rechaza toda clave (falla cerrada). `invalidate()` fuerza la búsqueda en la siguiente llamada, por ejemplo ante un aviso de rotación del IdP |

| `AccessTokenVerifier.builder().keys(r).issuer(…).audience(…).clock(…).clockSkew(…)` | `verify(jwt)` → `VerifiedToken` (`claims()`, `subject()`, `cnf()`): firma, `exp`, `nbf`, `iss`, `aud` |
| `TokenVerificationException.reason()` | `MALFORMED`, `ALG`, `UNKNOWN_KEY`, `SIGNATURE`, `EXPIRED`, `NOT_YET_VALID`, `ISSUER`, `AUDIENCE`. Responda 401 `invalid_token` |

## Suite de contrato

`dev.possessio.server.contract`: `ContractSuite.run(json, Adapter)`, `Adapter`, `PossessioAdapter`, `ContractAdapterMain` (CLI en JSON lines). Casos y protocolo en [`spec/contract/`](../../../spec/contract/README.es.md). Un plugin de gateway que envuelva Possessio debe pasar los mismos casos (`BK-S8`).

## Caché de replay

| Tipo | Descripción |
|---|---|
| `ReplayCache` | `boolean firstSeen(String jkt, String jti, Duration ttl)`: registra el par y devuelve `true` si era nuevo. **Debe ser atómica** (por ejemplo, `SET NX PX` de Redis) |
| `InMemoryReplayCache()` / `(Clock)` | Un solo nodo y pruebas. Limpia las entradas vencidas por encima de 100 000 entradas |

## Certificados

| Tipo | Miembros |
|---|---|
| `CertificateBinding` | `x5tS256(byte[] der)`, `x5tS256FromHex(String hex)` |
| `Xfcc` | `parse(String header) → List<Element>`, al estilo de Envoy `By=…;Hash=…;Cert="…";Chain="…";Subject="…";URI=…;DNS=…`, un elemento por salto |
| `Xfcc.Element` | `by`, `hash`, `cert`, `chain`, `subject`, `uris`, `dns`; `x5tS256()`, `certificateDer()`, `uriWithPrefix(String)` |

## Utilidades

| Tipo | Miembros |
|---|---|
| `Jwk` | `thumbprint(Map<String,Object>)` (RFC 7638 para EC, RSA, OKP), `p256PublicKey(Object)` (importación estricta) |
| `Json` | `parseObject(String)`: parser estricto que rechaza miembros duplicados, anidamiento profundo y datos sobrantes |
