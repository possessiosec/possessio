# API reference: Kotlin (`possessio-core`, `possessio-okhttp`, `possessio-android`)

**English** · [Português (Brasil)](../pt-BR/api/kotlin.md) · [Español](../es/api/kotlin.md) · [简体中文](../zh-Hans/api/kotlin.md)

## `possessio-core` (package `dev.possessio`)

Pure Kotlin/JVM, no dependencies, Android minSdk 23 compatible (no `java.util.Base64`, no `java.time`).

### DPoP

| Type | Members |
|---|---|
| `object DPoP` | `htu(url: String): String`, `htu(scheme, host, port, encodedPath): String`, `ath(accessToken: String): String` |
| `interface DPoPSigner` | `publicJwk: EcPublicJwk`, `protection: KeyProtection`, `sign(message: ByteArray): ByteArray` (raw R ‖ S, 64 bytes) |
| `class JcaDPoPSigner(keyPair: KeyPair, protection: KeyProtection)` | `DPoPSigner` over JCA `SHA256withECDSA`. Works with Android Keystore and software keys |
| `enum class KeyProtection` | `STRONGBOX`, `TRUSTED_ENVIRONMENT`, `SECURE_ENCLAVE`, `SOFTWARE` |
| `class DPoPProofFactory(signer, clock = ServerClock(), jti = UUID)` | `create(method: String, htu: String, accessToken: String? = null, nonce: String? = null): String`. The `htu` argument is the request URL; it is normalized |
| `class ServerClock(nowMillis = System::currentTimeMillis)` | `epochSeconds(): Long`, `update(dateHeader: String?): Long` (seconds the offset moved, 0 if invalid) |
| `class NonceStore` | `operator get(url): String?`, `operator set(url, nonce)`, `clear()`. Keyed by origin |
| `enum class DPoPChallenge` | `USE_NONCE`, `INVALID_PROOF`, `INVALID_TOKEN`, `NONE`; `classify(status: Int, wwwAuthenticate: String?, body: String?)` |

### mTLS

| Type | Members |
|---|---|
| `class ClientIdentity(privateKey: PrivateKey, chain: List<X509Certificate>)` | `x5tS256`, `alias` (`possessio-<x5t>`, changes with each certificate so the `KeyManager` never mixes generations). The chain must not be empty |
| `fun interface ClientIdentitySource` | `current(): ClientIdentity?`, read on every handshake |
| `class MutableIdentitySource(initial: ClientIdentity? = null)` | `set(identity)` for enrollment, renewal and revocation |
| `class IdentityKeyManager(source)` | `X509ExtendedKeyManager` that serves the current identity. Never acts as a server |
| `object CertificateThumbprint` | `x5tS256(der: ByteArray)`, `x5tS256FromHex(hex: String)` |
| `object Pkcs10` | `build(publicKey: ECPublicKey, commonName: String? = null, sign: (ByteArray) -> ByteArray): ByteArray` (sign returns DER `SHA256withECDSA`), `split(csr): Pair<ByteArray, ByteArray>` |

### Encoding

| Type | Members |
|---|---|
| `object Base64Url` | `encode(ByteArray)`, `decode(String)` (rejects padding and characters outside the alphabet) |
| `class EcPublicJwk(x, y)` | `x`, `y`, `canonicalJson()`, `thumbprint()`; `EcPublicJwk.from(ECPublicKey)` |
| `object EcdsaSignatures` | `derToJose(der)`, `joseToDer(raw)` |

## `possessio-okhttp` (package `dev.possessio.okhttp`)

### `Possessio`

| Member | Description |
|---|---|
| `Possessio.Builder().dpop(signer, clock = ServerClock(), nonces = NonceStore(), skewRetryThresholdSeconds = 5)` | Turns DPoP on |
| `Possessio.Builder().mtls(identity: ClientIdentitySource, trustManager: X509TrustManager)` | Turns mTLS on. `trustManager` validates the server, as before |
| `Possessio.Builder().pins(PinSet.of(mapOf(host to setOf(current, backup))))` | SPKI pinning, at least 2 pins per host (`BK-C8`). A mismatch throws `PinningFailureException(host)` |
| `Possessio.Builder().clock(clock)` | Shared server clock; `possessio.clock.offsetSeconds` is the current offset (`BK-C9`) |
| `Possessio.Builder().serverTrust(trustManager)` | Without mTLS: validates the server with the app's trust manager wrapped in `DateAwareTrustManager`. With mTLS the wrap is automatic (`BK-C9`) |
| `build(): Possessio` | |
| `install(builder: OkHttpClient.Builder): OkHttpClient.Builder` | With DPoP: disables redirects, adds the retry (application) and proof (network) interceptors. With mTLS: sets the `SSLSocketFactory` |
| `resetConnections(client: OkHttpClient)` | Invalidates cached TLS sessions and evicts pooled connections. Call after renewing or revoking the certificate |
| `dpop: DPoPOptions?`, `mtls: MtlsOptions?` | Options in use (`factory`, `nonces`, `skewRetryThresholdSeconds`; `identity`, `trustManager`) |

Behavior:

- The proof interceptor runs as a **network** interceptor, so every real attempt, including OkHttp's internal retries, gets a fresh proof.
- `ath` is computed from `Authorization: DPoP <token>`. With any other scheme, the proof has no `ath`.
- The `DPoP-Nonce` and `Date` of every response update the nonce store and the clock.
- The retry interceptor repeats a call at most once (`use_dpop_nonce`, or `invalid_dpop_proof` after a clock move of at least the threshold), never with a one-shot body.
- An outer interceptor turns TLS failures into typed errors: `PinningFailureException(host)` and `DeviceClockException(serverOffsetSeconds)` (certificate expired or not yet valid: the device clock is probably wrong; do not wipe identity). OkHttp retries other routes and keeps the original failure as a suppressed exception; Possessio looks there too.

`CertificateDateClassifier.classify(chain, now)` and `DateAwareTrustManager(delegate)` classify dates explicitly with `checkValidity()`: on Android the PKIX error only says "Trust anchor for certification path not found". A date failure becomes `CertificateDateException` → `DeviceClockException(status = NOT_YET_VALID | EXPIRED)`, never a refused certificate.

In `possessio-core`: `Spki.sha256Pin(cert)`, `Spki.isValidPin(pin)`, `TlsErrors`, and the certificate renewal policy: `RenewalPolicy(baseDelaySeconds, maxDelaySeconds, jitter, random).decide(now, RenewalWindow, RenewalState)` → `RenewalDecision` (`NotYet`, `Wait`, `RenewNow`, `Expired`), `RetryAfter.parse(value, now)` (`BK-M5`).

## `possessio-android` (package `dev.possessio.android`)

### `AndroidKeyStoreKeys`

EC keys in the Android Keystore. The DPoP key is P-384 in the TEE by default (ES384, S-0064); `curve = EcCurve.P256` uses StrongBox when available and logs a security warning. The mTLS key stays P-256, StrongBox when available, TEE otherwise. Non-exportable, no per-use user authentication, never in backups.

| Member | Description |
|---|---|
| `createDPoPKey(alias: String, preferStrongBox: Boolean = true, curve: EcCurve = EcCurve.P384): DPoPSigner` | Deletes the previous entry and creates a new key |
| `loadDPoPKey(alias: String): DPoPSigner?` | `null` if absent; throws `KeyLostException` if the entry exists but cannot be used |
| `createMtlsKey(alias: String, attestationChallenge: ByteArray?, preferStrongBox: Boolean = true, curve: EcCurve = EcCurve.P256): KeyPair` | Key with `DIGEST_NONE` and `DIGEST_SHA256`, and the enrollment challenge in Key Attestation (API 24+) |
| `attestationChain(alias: String): List<ByteArray>` | Key Attestation chain (DER) to send at enrollment |
| `mtlsIdentity(alias: String, issuedChain: List<X509Certificate>): ClientIdentity?` | Keystore key plus the chain issued by your CA |
| `protectionOf(key: PrivateKey): KeyProtection` | Where the key actually is |
| `delete(alias: String)` | |

### `KeyLostException`

The key disappeared or became unusable (restore, security reset, vendor bug). Delete tokens and go to login. Never retry in a loop.
