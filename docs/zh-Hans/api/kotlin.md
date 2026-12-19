# API 参考：Kotlin（`possessio-core`、`possessio-okhttp`、`possessio-android`）

[English](../../api/kotlin.md) · [Português (Brasil)](../../pt-BR/api/kotlin.md) · [Español](../../es/api/kotlin.md) · **简体中文**

> 本文译自英文版。如有出入，以[英文版](../../api/kotlin.md)为准。

## `possessio-core`（包 `dev.possessio`）

纯 Kotlin/JVM，无依赖，兼容 Android minSdk 23（不使用 `java.util.Base64` 和 `java.time`）。

### DPoP

| 类型 | 成员 |
|---|---|
| `object DPoP` | `htu(url: String): String`、`htu(scheme, host, port, encodedPath): String`、`ath(accessToken: String): String` |
| `interface DPoPSigner` | `publicJwk: EcPublicJwk`、`protection: KeyProtection`、`sign(message: ByteArray): ByteArray`（R ‖ S，64 字节） |
| `class JcaDPoPSigner(keyPair: KeyPair, protection: KeyProtection)` | 基于 JCA `SHA256withECDSA` 的 `DPoPSigner`。适用于 Android Keystore 密钥和软件密钥 |
| `enum class KeyProtection` | `STRONGBOX`、`TRUSTED_ENVIRONMENT`、`SECURE_ENCLAVE`、`SOFTWARE` |
| `class DPoPProofFactory(signer, clock = ServerClock(), jti = UUID)` | `create(method: String, htu: String, accessToken: String? = null, nonce: String? = null): String`。`htu` 参数是请求 URL，会被规范化 |
| `class ServerClock(nowMillis = System::currentTimeMillis)` | `epochSeconds(): Long`、`update(dateHeader: String?): Long`（偏移变化的秒数，无效时为 0） |
| `class NonceStore` | `operator get(url): String?`、`operator set(url, nonce)`、`clear()`。按源索引 |
| `enum class DPoPChallenge` | `USE_NONCE`、`INVALID_PROOF`、`INVALID_TOKEN`、`NONE`；`classify(status: Int, wwwAuthenticate: String?, body: String?)` |

### mTLS

| 类型 | 成员 |
|---|---|
| `class ClientIdentity(privateKey: PrivateKey, chain: List<X509Certificate>)` | `x5tS256`、`alias`（`possessio-<x5t>`，随每张证书变化，使 `KeyManager` 不会混用不同的代）。证书链不能为空 |
| `fun interface ClientIdentitySource` | `current(): ClientIdentity?`，每次握手时读取 |
| `class MutableIdentitySource(initial: ClientIdentity? = null)` | `set(identity)`，用于注册、续期和吊销 |
| `class IdentityKeyManager(source)` | 提供当前身份的 `X509ExtendedKeyManager`。从不充当服务器 |
| `object CertificateThumbprint` | `x5tS256(der: ByteArray)`、`x5tS256FromHex(hex: String)` |
| `object Pkcs10` | `build(publicKey: ECPublicKey, commonName: String? = null, sign: (ByteArray) -> ByteArray): ByteArray`（sign 返回 DER 格式的 `SHA256withECDSA`）、`split(csr): Pair<ByteArray, ByteArray>` |

### 编码

| 类型 | 成员 |
|---|---|
| `object Base64Url` | `encode(ByteArray)`、`decode(String)`（拒绝填充和字母表之外的字符） |
| `class EcPublicJwk(x, y)` | `x`、`y`、`canonicalJson()`、`thumbprint()`；`EcPublicJwk.from(ECPublicKey)` |
| `object EcdsaSignatures` | `derToJose(der)`、`joseToDer(raw)` |

## `possessio-okhttp`（包 `dev.possessio.okhttp`）

### `Possessio`

| 成员 | 说明 |
|---|---|
| `Possessio.Builder().dpop(signer, clock = ServerClock(), nonces = NonceStore(), skewRetryThresholdSeconds = 5)` | 开启 DPoP |
| `Possessio.Builder().mtls(identity: ClientIdentitySource, trustManager: X509TrustManager)` | 开启 mTLS。`trustManager` 和以前一样负责验证服务器 |
| `Possessio.Builder().pins(PinSet.of(mapOf(host to setOf(current, backup))))` | SPKI 证书固定，每个主机至少 2 个 pin（`BK-C8`）。不匹配时抛出 `PinningFailureException(host)` |
| `Possessio.Builder().clock(clock)` | 共享的服务器时钟；`possessio.clock.offsetSeconds` 为当前偏移（`BK-C9`） |
| `Possessio.Builder().serverTrust(trustManager)` | 未启用 mTLS 时：用包装在 `DateAwareTrustManager` 中的应用 trust manager 验证服务器。启用 mTLS 时会自动包装（`BK-C9`） |
| `build(): Possessio` | |
| `install(builder: OkHttpClient.Builder): OkHttpClient.Builder` | 启用 DPoP 时：关闭重定向，添加重试（应用）拦截器和证明（网络）拦截器。启用 mTLS 时：设置 `SSLSocketFactory` |
| `resetConnections(client: OkHttpClient)` | 使缓存的 TLS 会话失效，并丢弃连接池中的连接。续期或吊销证书后调用 |
| `dpop: DPoPOptions?`、`mtls: MtlsOptions?` | 当前使用的选项（`factory`、`nonces`、`skewRetryThresholdSeconds`；`identity`、`trustManager`） |

行为：

- 证明拦截器作为**网络**拦截器运行，因此每次真实尝试（包括 OkHttp 内部重试）都会得到新的证明。
- `ath` 由 `Authorization: DPoP <token>` 计算。使用其他方案时，证明中不含 `ath`。
- 每个响应的 `DPoP-Nonce` 和 `Date` 会更新 nonce 存储和时钟。
- 重试拦截器每次调用最多重试一次（`use_dpop_nonce`，或时钟移动至少达到阈值后的 `invalid_dpop_proof`），对 one-shot 请求体从不重试。
- 外层拦截器把 TLS 失败转换为类型化错误：`PinningFailureException(host)` 和 `DeviceClockException(serverOffsetSeconds)`（证书已过期或尚未生效：设备时钟很可能有误；不要删除身份）。OkHttp 会尝试其他路由，并把原始失败保存为被抑制的异常；Possessio 也会在那里查找。

`CertificateDateClassifier.classify(chain, now)` 和 `DateAwareTrustManager(delegate)` 使用 `checkValidity()` 显式分类日期：在 Android 上，PKIX 错误只会提示 "Trust anchor for certification path not found"。日期失败会变成 `CertificateDateException` → `DeviceClockException(status = NOT_YET_VALID | EXPIRED)`，绝不会变成证书被拒绝。

在 `possessio-core` 中：`Spki.sha256Pin(cert)`、`Spki.isValidPin(pin)`、`TlsErrors`，以及证书续期策略：`RenewalPolicy(baseDelaySeconds, maxDelaySeconds, jitter, random).decide(now, RenewalWindow, RenewalState)` → `RenewalDecision`（`NotYet`、`Wait`、`RenewNow`、`Expired`）、`RetryAfter.parse(value, now)`（`BK-M5`）。

## `possessio-android`（包 `dev.possessio.android`）

### `AndroidKeyStoreKeys`

Android Keystore 中的 EC 密钥。DPoP 密钥默认是 TEE 中的 P-384（ES384，S-0064）；`curve = EcCurve.P256` 在有 StrongBox 时使用它，并在日志中记录安全警告。mTLS 密钥仍为 P-256：有 StrongBox 时使用它，否则使用 TEE。不可导出，每次使用不要求用户认证，从不进入备份。

| 成员 | 说明 |
|---|---|
| `createDPoPKey(alias: String, preferStrongBox: Boolean = true, curve: EcCurve = EcCurve.P384): DPoPSigner` | 删除旧条目并创建新密钥 |
| `loadDPoPKey(alias: String): DPoPSigner?` | 不存在时为 `null`；条目存在但不可用时抛出 `KeyLostException` |
| `createMtlsKey(alias: String, attestationChallenge: ByteArray?, preferStrongBox: Boolean = true, curve: EcCurve = EcCurve.P256): KeyPair` | 带 `DIGEST_NONE` 和 `DIGEST_SHA256` 的密钥，并在 Key Attestation 中包含注册挑战值（API 24+） |
| `attestationChain(alias: String): List<ByteArray>` | 注册时发送的 Key Attestation 证书链（DER） |
| `mtlsIdentity(alias: String, issuedChain: List<X509Certificate>): ClientIdentity?` | Keystore 密钥加上你的 CA 签发的证书链 |
| `protectionOf(key: PrivateKey): KeyProtection` | 密钥实际所在的位置 |
| `delete(alias: String)` | |

### `KeyLostException`

密钥消失或变得不可用（恢复、安全重置、厂商缺陷）。删除令牌并转到登录。绝不循环重试。
