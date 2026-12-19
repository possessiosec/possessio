# Referência da API: Kotlin (`possessio-core`, `possessio-okhttp`, `possessio-android`)

[English](../../api/kotlin.md) · **Português (Brasil)** · [Español](../../es/api/kotlin.md) · [简体中文](../../zh-Hans/api/kotlin.md)

## `possessio-core` (pacote `dev.possessio`)

Kotlin/JVM puro, sem dependências, compatível com Android minSdk 23 (sem `java.util.Base64`, sem `java.time`).

### DPoP

| Tipo | Membros |
|---|---|
| `object DPoP` | `htu(url: String): String`, `htu(scheme, host, port, encodedPath): String`, `ath(accessToken: String): String` |
| `interface DPoPSigner` | `publicJwk: EcPublicJwk`, `protection: KeyProtection`, `sign(message: ByteArray): ByteArray` (R ‖ S, 64 bytes) |
| `class JcaDPoPSigner(keyPair: KeyPair, protection: KeyProtection)` | `DPoPSigner` sobre o `SHA256withECDSA` da JCA. Funciona com chaves do Android Keystore e em software |
| `enum class KeyProtection` | `STRONGBOX`, `TRUSTED_ENVIRONMENT`, `SECURE_ENCLAVE`, `SOFTWARE` |
| `class DPoPProofFactory(signer, clock = ServerClock(), jti = UUID)` | `create(method: String, htu: String, accessToken: String? = null, nonce: String? = null): String`. O argumento `htu` é a URL da requisição; ela é normalizada |
| `class ServerClock(nowMillis = System::currentTimeMillis)` | `epochSeconds(): Long`, `update(dateHeader: String?): Long` (segundos que o deslocamento mudou, 0 se inválido) |
| `class NonceStore` | `operator get(url): String?`, `operator set(url, nonce)`, `clear()`. Chave por origem |
| `enum class DPoPChallenge` | `USE_NONCE`, `INVALID_PROOF`, `INVALID_TOKEN`, `NONE`; `classify(status: Int, wwwAuthenticate: String?, body: String?)` |

### mTLS

| Tipo | Membros |
|---|---|
| `class ClientIdentity(privateKey: PrivateKey, chain: List<X509Certificate>)` | `x5tS256`, `alias` (`possessio-<x5t>`, muda a cada certificado para o `KeyManager` nunca misturar gerações). A cadeia não pode ser vazia |
| `fun interface ClientIdentitySource` | `current(): ClientIdentity?`, lido a cada handshake |
| `class MutableIdentitySource(initial: ClientIdentity? = null)` | `set(identity)` para matrícula, renovação e revogação |
| `class IdentityKeyManager(source)` | `X509ExtendedKeyManager` que entrega a identidade atual. Nunca atua como servidor |
| `object CertificateThumbprint` | `x5tS256(der: ByteArray)`, `x5tS256FromHex(hex: String)` |
| `object Pkcs10` | `build(publicKey: ECPublicKey, commonName: String? = null, sign: (ByteArray) -> ByteArray): ByteArray` (sign devolve `SHA256withECDSA` em DER), `split(csr): Pair<ByteArray, ByteArray>` |

### Codificação

| Tipo | Membros |
|---|---|
| `object Base64Url` | `encode(ByteArray)`, `decode(String)` (recusa padding e caracteres fora do alfabeto) |
| `class EcPublicJwk(x, y)` | `x`, `y`, `canonicalJson()`, `thumbprint()`; `EcPublicJwk.from(ECPublicKey)` |
| `object EcdsaSignatures` | `derToJose(der)`, `joseToDer(raw)` |

## `possessio-okhttp` (pacote `dev.possessio.okhttp`)

### `Possessio`

| Membro | Descrição |
|---|---|
| `Possessio.Builder().dpop(signer, clock = ServerClock(), nonces = NonceStore(), skewRetryThresholdSeconds = 5)` | Liga o DPoP |
| `Possessio.Builder().mtls(identity: ClientIdentitySource, trustManager: X509TrustManager)` | Liga o mTLS. O `trustManager` valida o servidor, como antes |
| `Possessio.Builder().pins(PinSet.of(mapOf(host to setOf(current, backup))))` | Pinning SPKI, pelo menos 2 pins por host (`BK-C8`). Divergência lança `PinningFailureException(host)` |
| `Possessio.Builder().clock(clock)` | Relógio do servidor compartilhado; `possessio.clock.offsetSeconds` é o deslocamento atual (`BK-C9`) |
| `Possessio.Builder().serverTrust(trustManager)` | Sem mTLS: valida o servidor com o trust manager do app embrulhado num `DateAwareTrustManager`. Com mTLS o embrulho é automático (`BK-C9`) |
| `build(): Possessio` | |
| `install(builder: OkHttpClient.Builder): OkHttpClient.Builder` | Com DPoP: desliga redirects, acrescenta os interceptors de repetição (aplicação) e de proof (rede). Com mTLS: define a `SSLSocketFactory` |
| `resetConnections(client: OkHttpClient)` | Invalida sessões TLS em cache e descarta conexões do pool. Chame depois de renovar ou revogar o certificado |
| `dpop: DPoPOptions?`, `mtls: MtlsOptions?` | Opções em uso (`factory`, `nonces`, `skewRetryThresholdSeconds`; `identity`, `trustManager`) |

Comportamento:

- O interceptor de proof roda como interceptor de **rede**, então toda tentativa real, inclusive as repetições internas do OkHttp, recebe um proof novo.
- O `ath` sai de `Authorization: DPoP <token>`. Com qualquer outro esquema, o proof vai sem `ath`.
- O `DPoP-Nonce` e o `Date` de toda resposta atualizam o armazenamento de nonces e o relógio.
- O interceptor de repetição repete uma chamada no máximo uma vez (`use_dpop_nonce`, ou `invalid_dpop_proof` depois de o relógio mudar pelo menos o limite), nunca com corpo one-shot.
- Um interceptor externo transforma falhas de TLS em erros tipados: `PinningFailureException(host)` e `DeviceClockException(serverOffsetSeconds)` (certificado vencido ou ainda não válido: o relógio do aparelho provavelmente está errado; não apague a identidade). O OkHttp tenta outras rotas e guarda a falha original como exceção suprimida; o Possessio procura lá também.

`CertificateDateClassifier.classify(chain, now)` e `DateAwareTrustManager(delegate)` classificam a data de forma explícita com `checkValidity()`: no Android o erro PKIX só diz "Trust anchor for certification path not found". Uma falha de data vira `CertificateDateException` → `DeviceClockException(status = NOT_YET_VALID | EXPIRED)`, nunca um certificado recusado.

No `possessio-core`: `Spki.sha256Pin(cert)`, `Spki.isValidPin(pin)`, `TlsErrors` e a política de renovação do certificado: `RenewalPolicy(baseDelaySeconds, maxDelaySeconds, jitter, random).decide(now, RenewalWindow, RenewalState)` → `RenewalDecision` (`NotYet`, `Wait`, `RenewNow`, `Expired`), `RetryAfter.parse(value, now)` (`BK-M5`).

## `possessio-android` (pacote `dev.possessio.android`)

### `AndroidKeyStoreKeys`

Chaves EC no Android Keystore. A chave DPoP é P-384 no TEE por padrão (ES384, S-0064); `curve = EcCurve.P256` usa o StrongBox quando houver e grava um aviso de segurança no log. A chave mTLS segue P-256, StrongBox quando houver, TEE nos demais. Não exportáveis, sem autenticação do usuário por uso, nunca em backup.

| Membro | Descrição |
|---|---|
| `createDPoPKey(alias: String, preferStrongBox: Boolean = true, curve: EcCurve = EcCurve.P384): DPoPSigner` | Apaga a entrada anterior e cria uma chave nova |
| `loadDPoPKey(alias: String): DPoPSigner?` | `null` se não existir; lança `KeyLostException` se a entrada existir mas não puder ser usada |
| `createMtlsKey(alias: String, attestationChallenge: ByteArray?, preferStrongBox: Boolean = true, curve: EcCurve = EcCurve.P256): KeyPair` | Chave com `DIGEST_NONE` e `DIGEST_SHA256`, e o desafio da matrícula na Key Attestation (API 24+) |
| `attestationChain(alias: String): List<ByteArray>` | Cadeia da Key Attestation (DER) a mandar na matrícula |
| `mtlsIdentity(alias: String, issuedChain: List<X509Certificate>): ClientIdentity?` | Chave do Keystore mais a cadeia emitida pela sua CA |
| `protectionOf(key: PrivateKey): KeyProtection` | Onde a chave de fato está |
| `delete(alias: String)` | |

### `KeyLostException`

A chave sumiu ou ficou inutilizável (restauração, reset de segurança, bug de fabricante). Apague os tokens e vá para o login. Nunca repita em loop.
