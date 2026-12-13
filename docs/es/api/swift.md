# Referencia de la API: Swift (`Possessio`)

[English](../../api/swift.md) · [Português (Brasil)](../../pt-BR/api/swift.md) · **Español** · [简体中文](../../zh-Hans/api/swift.md)

> Traducción de la versión en inglés. Si difieren, prevalece la [versión en inglés](../../api/swift.md).

`import Possessio`. Todos los tipos públicos son `Sendable`. Los errores son `PossessioError` y nunca llevan material de claves, tokens ni pruebas.

## Cliente

### `PossessioClient`

El cliente HTTP de las APIs protegidas. Aplica DPoP y/o mTLS según la configuración.

| Miembro | Descripción |
|---|---|
| `init(configuration: PossessioConfiguration, sessionConfiguration: URLSessionConfiguration = .ephemeral)` | Cliente sobre `URLSession`, con el delegate que aplica mTLS, pinning y la regla de redirección |
| `init(configuration: PossessioConfiguration, transport: any HTTPTransport)` | Cliente sobre su propio transporte. mTLS y pinning pasan a ser tarea del transporte |
| `data(for: URLRequest, accessToken: String? = nil) async throws -> (Data, HTTPURLResponse)` | Envía la solicitud. Con DPoP: `Authorization: DPoP <token>`, prueba nueva por envío, manejo de nonce y reloj, como máximo un reintento. Sin DPoP: `Authorization: Bearer <token>`. Pase `nil` en el token endpoint |
| `resetConnections()` | Reemplaza la `URLSession`, descartando conexiones del pool y sesiones TLS reanudadas. Llámelo después de renovar o revocar el certificado mTLS |
| `configuration` | La configuración en uso |

### `PossessioConfiguration`

| Miembro | Descripción |
|---|---|
| `init(dpop: DPoPConfiguration? = nil, mtls: MTLSConfiguration? = nil, serverTrust: (any ServerTrustEvaluator)? = nil)` | Cada capa es opcional |
| `followsRedirects: Bool` | `false` con DPoP activo |

### `DPoPConfiguration`

| Miembro | Descripción |
|---|---|
| `init(key: any DPoPSigningKey, clock: ServerClock = ServerClock(), nonces: NonceStore = NonceStore(), skewRetryThreshold: TimeInterval = 5)` | `skewRetryThreshold`: cuánto (en segundos) debe mover el reloj el `Date` del servidor para reintentar un `invalid_dpop_proof` |
| `factory`, `nonces`, `clock`, `skewRetryThreshold` | Componentes en uso |

### `MTLSConfiguration`

| Miembro | Descripción |
|---|---|
| `init(identityProvider: any ClientIdentityProvider)` | La identidad se lee en cada handshake |

### `HTTPTransport`, `URLSessionTransport`

`protocol HTTPTransport: Sendable { func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) }`. `URLSessionTransport` es la implementación por defecto.

### `ServerTrustEvaluator`

`func evaluate(_ challenge: URLAuthenticationChallenge) -> (URLSession.AuthChallengeDisposition, URLCredential?)`. Solo recibe desafíos de confianza en el servidor. `nil` en la configuración significa la evaluación por defecto del sistema.

## Claves DPoP

### `DPoPSigningKey`

| Miembro | Descripción |
|---|---|
| `publicJWK: ECPublicJWK` | Clave pública como JWK |
| `protection: KeyProtection` | Dónde vive la clave privada |
| `sign(_ message: Data) throws -> Data` | ECDSA P-256 con SHA-256, devuelve R ‖ S (64 bytes) |

Implementaciones:

| Tipo | Descripción |
|---|---|
| `SecureEnclaveP256SigningKey(privateKey:)` | Clave CryptoKit en el Secure Enclave. No existe en tvOS |
| `SoftwareP256SigningKey(privateKey: = .init())` | Clave CryptoKit en software. Pruebas y respaldo |
| `SecKeyP256SigningKey(privateKey: SecKey, protection:) throws` | Cualquier `SecKey` del Keychain |

### `KeyProtection`

`secureEnclave`, `software`. Valores `String`, `Codable`. Envíelo a la telemetría.

### `KeychainDPoPKeyStore`

Guarda la clave DPoP de la sesión como elemento del Keychain con `AfterFirstUnlockThisDeviceOnly` (sin copia de seguridad, sin migración).

| Miembro | Descripción |
|---|---|
| `init(service: String, account: String = "session-key")` | `service` identifica su app, por ejemplo `com.example.app.dpop` |
| `createNew(requireSecureEnclave: Bool = false) throws -> any DPoPSigningKey` | Borra la clave anterior y crea una nueva (Secure Enclave cuando exista). Lanza `.secureEnclaveUnavailable` si se exige y no existe |
| `load() throws -> (any DPoPSigningKey)?` | Clave actual o `nil`. Lanza un error si el blob guardado no se puede abrir: trátela como clave perdida |
| `delete()` | Elimina la clave |

### `ReinstallGuard`

`static func runOnFirstLaunch(defaults: UserDefaults = .standard, marker: String, cleanup: () throws -> Void) rethrows -> Bool`. Ejecuta `cleanup` una vez por instalación y devuelve `true` si se ejecutó.

## Piezas de DPoP

### `DPoPProofFactory`

| Miembro | Descripción |
|---|---|
| `init(key:, clock: = ServerClock(), jti: @Sendable () -> String = UUID)` | `jti` inyectable solo para pruebas |
| `makeProof(method: String, url: URL, accessToken: String? = nil, nonce: String? = nil) throws -> String` | JWS compacto. `jti` nuevo en cada llamada |

### `DPoP`

| Miembro | Descripción |
|---|---|
| `static htu(for: URL) throws -> String` | `htu` normalizado (`BK-P5`) |
| `static ath(for: String) -> String` | `base64url(SHA-256(token))` |

### `ServerClock`

| Miembro | Descripción |
|---|---|
| `init(now: @Sendable () -> Date = { Date() })` | |
| `epochSeconds() -> Int` | Hora del dispositivo más el desfase del servidor |
| `update(dateHeader: String?) -> TimeInterval` | Lee un encabezado `Date` IMF-fixdate; devuelve cuánto se movió el desfase (0 si es inválido) |
| `currentOffset: TimeInterval` | |

### `NonceStore` (actor)

| Miembro | Descripción |
|---|---|
| `nonce(for: URL) -> String?` | Último nonce del origen de la URL (esquema + host + puerto) |
| `store(_ nonce: String, for: URL)` | |
| `removeAll()` | Llámelo en el logout |

### `DPoPChallenge`

`useNonce`, `invalidProof`, `invalidToken`, `none`. `static classify(statusCode: Int, wwwAuthenticate: String?, body: Data) -> DPoPChallenge` lee `401` + `WWW-Authenticate: DPoP error=…` o `400` + JSON `{"error":…}`.

## mTLS

### `ClientIdentity`

| Miembro | Descripción |
|---|---|
| `init(identity: SecIdentity, intermediates: [SecCertificate] = [])` | Las intermedias se envían en el handshake; nunca incluya la raíz |
| `certificateDER: Data?` | Certificado del dispositivo |
| `x5tS256: String?` | `cnf.x5t#S256` del certificado del dispositivo |

### `ClientIdentityProvider`

`func currentIdentity() -> ClientIdentity?`, llamado en cada handshake. Implementaciones: `FixedIdentityProvider(_:)` y `MutableIdentityProvider(_:)`, con `set(_:)` para enrolamiento, renovación y revocación.

### `KeychainIdentityStore`

| Miembro | Descripción |
|---|---|
| `init(namespace: String)` | Prefijo de las etiquetas de clave y de los rótulos de certificado |
| `createKey(generation: String, requireSecureEnclave: Bool = false) throws -> (SecKey, KeyProtection)` | Clave permanente de una generación; Secure Enclave cuando exista |
| `static publicKeyX963(of: SecKey) throws -> Data` | Punto público sin comprimir, para el CSR |
| `static signCSR(_ tbs: Data, with: SecKey) throws -> Data` | Firma ECDSA en DER sobre el info del CSR |
| `storeCertificate(der: Data, generation: String) throws` | El Keychain lo une con la clave en una `SecIdentity` |
| `identity(certificateDER: Data, intermediates: [SecCertificate] = []) throws -> ClientIdentity?` | Identidad cuyo certificado es exactamente `certificateDER` |
| `delete(generation: String)` | Elimina clave y certificado |

### `CertificateSigningRequest`

| Miembro | Descripción |
|---|---|
| `static make(publicKey: P256.Signing.PublicKey, commonName: String? = nil, sign: (Data) throws -> Data) throws -> Data` | PKCS#10 en DER |
| `static make(publicKeyX963: Data, commonName: String? = nil, sign:) throws -> Data` | Igual, a partir de un punto X9.63. `sign` devuelve una firma ECDSA en DER |
| `static split(_ csr: Data) throws -> (info: Data, signature: Data)` | Para pruebas y servidores |

El CSR tiene subject vacío (o solo CN), SPKI P-256, atributos vacíos y `ecdsa-with-SHA256` (`BK-M4`).

### `CertificateThumbprint`

`static x5tS256(der: Data) -> String` y `static x5tS256(sha256Hex: String) throws -> String` (a partir del `Hash` de un XFCC).

## Codificación

| Tipo | Miembros |
|---|---|
| `ECPublicJWK` | `init(x:y:) throws`, `init(publicKey:)`, `init(x963:) throws`, `kty`, `crv`, `x`, `y`, `canonicalJSON`, `thumbprint` |
| `Base64URL` | `encode(_:)`, `decode(_:) throws` (sin padding) |
| `ECDSASignature` | `raw(fromDER:) throws`, `der(fromRaw:) throws` |

## Pinning y errores de TLS

| Tipo | Descripción |
|---|---|
| `PinSet(_ pins: [String: Set<String>]) throws` | Host → pins SPKI (SHA-256 en base64 del SubjectPublicKeyInfo). Al menos 2 por host: la clave actual y una de respaldo offline (`BK-C8`). `pins(for:)` |
| `SPKIPinningEvaluator(pinSet:requireSystemTrust:)` | `ServerTrustEvaluator`: evaluación del sistema con el nombre del host y luego algún certificado de la cadena debe coincidir con un pin. Los hosts sin pin reciben solo la evaluación del sistema. `check(trust:host:)`, `takeFailure(for:)` |
| `PinningError` | `systemTrustFailed`, `certificateDateInvalid`, `noPinMatch` (con el host) |
| `X509.subjectPublicKeyInfo(_:)`, `X509.spkiSHA256(_:)` | SPKI y pin a partir del DER de un certificado |
| `PossessioClient.serverClockOffset` | Desfase actual del reloj del servidor, en segundos (`BK-C9`) |
| `CertificateDateClassifier.classify(chain:at:)`, `classify(trust:at:)`, `X509.validity(_:)` | Clasificación explícita de fechas (`valid`, `notYetValid`, `expired`). `SPKIPinningEvaluator` verifica primero las fechas, así que un fallo de fecha se convierte en `deviceClockSuspect`, nunca en un certificado rechazado (`BK-C9`) |

## Renovación del certificado

`RenewalPolicy(baseDelay:maxDelay:jitter:random:)`, `decide(now:window:state:)` → `RenewalDecision` (`notYet`, `wait`, `renewNow`, `expired`), `backoff(failures:)`; `RenewalWindow`, `RenewalState` (persístalo entre arranques de la app); `RetryAfter.parse(_:now:)`, `RetryAfter.applies(toStatus:)` (`BK-M5`).

## Errores

`PossessioError`: `invalidBase64URL`, `invalidKey(String)`, `invalidSignature(String)`, `invalidURL`, `keychain(status: Int32)`, `secureEnclaveUnavailable`, `encoding(String)`, `invalidPinSet(host:)`, `pinning(host:)` (el evaluador de pinning canceló el handshake), `deviceClockSuspect` (TLS falló por las fechas del certificado: muestre un mensaje de "revise el reloj", no borre la identidad ni pida login).
