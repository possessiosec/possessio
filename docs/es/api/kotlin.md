# Referencia de la API: Kotlin (`possessio-core`, `possessio-okhttp`, `possessio-android`)

[English](../../api/kotlin.md) · [Português (Brasil)](../../pt-BR/api/kotlin.md) · **Español** · [简体中文](../../zh-Hans/api/kotlin.md)

> Traducción de la versión en inglés. Si difieren, prevalece la [versión en inglés](../../api/kotlin.md).

## `possessio-core` (paquete `dev.possessio`)

Kotlin/JVM puro, sin dependencias, compatible con Android minSdk 23 (sin `java.util.Base64`, sin `java.time`).

### DPoP

| Tipo | Miembros |
|---|---|
| `object DPoP` | `htu(url: String): String`, `htu(scheme, host, port, encodedPath): String`, `ath(accessToken: String): String` |
| `interface DPoPSigner` | `publicJwk: EcPublicJwk`, `protection: KeyProtection`, `sign(message: ByteArray): ByteArray` (R ‖ S, 64 bytes) |
| `class JcaDPoPSigner(keyPair: KeyPair, protection: KeyProtection)` | `DPoPSigner` sobre `SHA256withECDSA` de JCA. Funciona con claves del Android Keystore y en software |
| `enum class KeyProtection` | `STRONGBOX`, `TRUSTED_ENVIRONMENT`, `SECURE_ENCLAVE`, `SOFTWARE` |
| `class DPoPProofFactory(signer, clock = ServerClock(), jti = UUID)` | `create(method: String, htu: String, accessToken: String? = null, nonce: String? = null): String`. El argumento `htu` es la URL de la solicitud; se normaliza |
| `class ServerClock(nowMillis = System::currentTimeMillis)` | `epochSeconds(): Long`, `update(dateHeader: String?): Long` (segundos que se movió el desfase, 0 si es inválido) |
| `class NonceStore` | `operator get(url): String?`, `operator set(url, nonce)`, `clear()`. Indexado por origen |
| `enum class DPoPChallenge` | `USE_NONCE`, `INVALID_PROOF`, `INVALID_TOKEN`, `NONE`; `classify(status: Int, wwwAuthenticate: String?, body: String?)` |

### mTLS

| Tipo | Miembros |
|---|---|
| `class ClientIdentity(privateKey: PrivateKey, chain: List<X509Certificate>)` | `x5tS256`, `alias` (`possessio-<x5t>`, cambia con cada certificado para que el `KeyManager` nunca mezcle generaciones). La cadena no puede estar vacía |
| `fun interface ClientIdentitySource` | `current(): ClientIdentity?`, leído en cada handshake |
| `class MutableIdentitySource(initial: ClientIdentity? = null)` | `set(identity)` para enrolamiento, renovación y revocación |
| `class IdentityKeyManager(source)` | `X509ExtendedKeyManager` que entrega la identidad actual. Nunca actúa como servidor |
| `object CertificateThumbprint` | `x5tS256(der: ByteArray)`, `x5tS256FromHex(hex: String)` |
| `object Pkcs10` | `build(publicKey: ECPublicKey, commonName: String? = null, sign: (ByteArray) -> ByteArray): ByteArray` (sign devuelve `SHA256withECDSA` en DER), `split(csr): Pair<ByteArray, ByteArray>` |

### Codificación

| Tipo | Miembros |
|---|---|
| `object Base64Url` | `encode(ByteArray)`, `decode(String)` (rechaza padding y caracteres fuera del alfabeto) |
| `class EcPublicJwk(x, y)` | `x`, `y`, `canonicalJson()`, `thumbprint()`; `EcPublicJwk.from(ECPublicKey)` |
| `object EcdsaSignatures` | `derToJose(der)`, `joseToDer(raw)` |

## `possessio-okhttp` (paquete `dev.possessio.okhttp`)

### `Possessio`

| Miembro | Descripción |
|---|---|
| `Possessio.Builder().dpop(signer, clock = ServerClock(), nonces = NonceStore(), skewRetryThresholdSeconds = 5)` | Activa DPoP |
| `Possessio.Builder().mtls(identity: ClientIdentitySource, trustManager: X509TrustManager)` | Activa mTLS. `trustManager` valida el servidor, como antes |
| `Possessio.Builder().pins(PinSet.of(mapOf(host to setOf(current, backup))))` | Pinning SPKI, al menos 2 pins por host (`BK-C8`). Una discrepancia lanza `PinningFailureException(host)` |
| `Possessio.Builder().clock(clock)` | Reloj del servidor compartido; `possessio.clock.offsetSeconds` es el desfase actual (`BK-C9`) |
| `Possessio.Builder().serverTrust(trustManager)` | Sin mTLS: valida el servidor con el trust manager de la app envuelto en `DateAwareTrustManager`. Con mTLS el envoltorio es automático (`BK-C9`) |
| `build(): Possessio` | |
| `install(builder: OkHttpClient.Builder): OkHttpClient.Builder` | Con DPoP: desactiva redirecciones y agrega los interceptores de reintento (aplicación) y de prueba (red). Con mTLS: define la `SSLSocketFactory` |
| `resetConnections(client: OkHttpClient)` | Invalida las sesiones TLS en caché y descarta las conexiones del pool. Llámelo después de renovar o revocar el certificado |
| `dpop: DPoPOptions?`, `mtls: MtlsOptions?` | Opciones en uso (`factory`, `nonces`, `skewRetryThresholdSeconds`; `identity`, `trustManager`) |

Comportamiento:

- El interceptor de prueba corre como interceptor de **red**, así que cada intento real, incluidos los reintentos internos de OkHttp, recibe una prueba nueva.
- `ath` se calcula a partir de `Authorization: DPoP <token>`. Con cualquier otro esquema, la prueba no lleva `ath`.
- El `DPoP-Nonce` y el `Date` de cada respuesta actualizan el almacén de nonces y el reloj.
- El interceptor de reintento repite una llamada como máximo una vez (`use_dpop_nonce`, o `invalid_dpop_proof` después de que el reloj se movió al menos el umbral), nunca con cuerpos one-shot.
- Un interceptor externo convierte los fallos de TLS en errores tipados: `PinningFailureException(host)` y `DeviceClockException(serverOffsetSeconds)` (certificado vencido o todavía no válido: el reloj del dispositivo probablemente está mal; no borre la identidad). OkHttp prueba otras rutas y conserva el fallo original como excepción suprimida; Possessio también busca ahí.

`CertificateDateClassifier.classify(chain, now)` y `DateAwareTrustManager(delegate)` clasifican las fechas de forma explícita con `checkValidity()`: en Android el error PKIX solo dice "Trust anchor for certification path not found". Un fallo de fecha se convierte en `CertificateDateException` → `DeviceClockException(status = NOT_YET_VALID | EXPIRED)`, nunca en un certificado rechazado.

En `possessio-core`: `Spki.sha256Pin(cert)`, `Spki.isValidPin(pin)`, `TlsErrors` y la política de renovación del certificado: `RenewalPolicy(baseDelaySeconds, maxDelaySeconds, jitter, random).decide(now, RenewalWindow, RenewalState)` → `RenewalDecision` (`NotYet`, `Wait`, `RenewNow`, `Expired`), `RetryAfter.parse(value, now)` (`BK-M5`).

## `possessio-android` (paquete `dev.possessio.android`)

### `AndroidKeyStoreKeys`

Claves EC en el Android Keystore. La clave DPoP es P-384 en el TEE por defecto (ES384, S-0064); `curve = EcCurve.P256` usa StrongBox cuando existe y registra un aviso de seguridad. La clave mTLS sigue P-256, StrongBox cuando existe, TEE en los demás casos. No exportables, sin autenticación del usuario por uso, nunca en copias de seguridad.

| Miembro | Descripción |
|---|---|
| `createDPoPKey(alias: String, preferStrongBox: Boolean = true, curve: EcCurve = EcCurve.P384): DPoPSigner` | Borra la entrada anterior y crea una clave nueva |
| `loadDPoPKey(alias: String): DPoPSigner?` | `null` si no existe; lanza `KeyLostException` si la entrada existe pero no se puede usar |
| `createMtlsKey(alias: String, attestationChallenge: ByteArray?, preferStrongBox: Boolean = true, curve: EcCurve = EcCurve.P256): KeyPair` | Clave con `DIGEST_NONE` y `DIGEST_SHA256`, y el desafío del enrolamiento en la Key Attestation (API 24+) |
| `attestationChain(alias: String): List<ByteArray>` | Cadena de la Key Attestation (DER) que se envía en el enrolamiento |
| `mtlsIdentity(alias: String, issuedChain: List<X509Certificate>): ClientIdentity?` | Clave del Keystore más la cadena emitida por su CA |
| `protectionOf(key: PrivateKey): KeyProtection` | Dónde está realmente la clave |
| `delete(alias: String)` | |

### `KeyLostException`

La clave desapareció o quedó inutilizable (restauración, reinicio de seguridad, fallo del fabricante). Borre los tokens y vaya al login. Nunca reintente en bucle.
