# 快速入门：Android（及 JVM 客户端）

[English](../../getting-started/android.md) · [Português (Brasil)](../../pt-BR/getting-started/android.md) · [Español](../../es/getting-started/android.md) · **简体中文**

> 本文译自英文版。如有出入，以[英文版](../../getting-started/android.md)为准。

要求：JDK 17 工具链、Android minSdk 23、OkHttp 5。`possessio-core` 没有依赖；`possessio-okhttp` 依赖 OkHttp；`possessio-android` 使用平台的 Android Keystore。

## 1. 添加依赖

```kotlin
dependencies {
    implementation("dev.possessio:possessio-okhttp:0.1.0")   // 会带上 possessio-core
    implementation("dev.possessio:possessio-android:0.1.0")  // Android Keystore 密钥
}
```

在普通 JVM 客户端上，只使用 `possessio-okhttp`，配合 `JcaDPoPSigner` 和软件密钥。

> 在首个版本发布前，Maven 坐标是临时的；请查看仓库 README。

## 2. 仅 DPoP

### 登录时创建密钥

```kotlin
import dev.possessio.android.AndroidKeyStoreKeys

val signer = AndroidKeyStoreKeys.createDPoPKey("com.example.app.dpop")   // 删除旧密钥
telemetry("dpop_key_protection", signer.protection.name)                  // STRONGBOX、TRUSTED_ENVIRONMENT 或 SOFTWARE
```

先尝试 StrongBox，然后是 TEE。StrongBox 较慢（每次签名几十到几百毫秒），而 DPoP 会为每个请求签名。请在低端设备上测量；`createDPoPKey(alias, preferStrongBox = false)` 会直接使用 TEE。

之后启动时：

```kotlin
val signer = try {
    AndroidKeyStoreKeys.loadDPoPKey("com.example.app.dpop")   // 没有会话时为 null
} catch (e: KeyLostException) {
    // 恢复、安全重置或厂商缺陷。删除令牌并引导用户登录。
    // 绝不循环重试。
    null
}
```

### 创建客户端

```kotlin
import dev.possessio.okhttp.Possessio

val possessio = Possessio.Builder()
    .dpop(signer)
    .build()

val api: OkHttpClient = possessio.install(OkHttpClient.Builder()).build()
```

`install` 会添加两个拦截器并关闭重定向（证明是为原始 URL 签名的）。这个客户端只用于受保护的 API，并且每个登录会话保留一个实例：它保存校正后的时钟和按源保存的 nonce。

### 获取 DPoP 绑定令牌

调用令牌端点时不带 `Authorization` 头。网络拦截器会添加不含 `ath` 的证明。

```kotlin
val tokenRequest = Request.Builder()
    .url("https://auth.example.com/oauth2/token")
    .post(FormBody.Builder()
        .add("grant_type", "authorization_code")
        .add("code", code)
        .add("redirect_uri", redirectUri)
        .add("client_id", clientId)
        .add("code_verifier", verifier)
        .build())
    .build()
api.newCall(tokenRequest).execute().use { /* 解析 token_type = DPoP */ }
```

授权或 PAR 请求中的 `dpop_jkt` 使用 `signer.publicJwk.thumbprint()`。

### 调用 API

与 Swift 客户端不同，OkHttp 集成不负责管理令牌。请自行写入 `Authorization` 头：

```kotlin
val request = Request.Builder()
    .url("https://api.example.com/v1/accounts")
    .header("Authorization", "DPoP $accessToken")   // ath 由这个令牌计算得出
    .build()
api.newCall(request).execute()
```

使用 `Authorization: Bearer …` 时仍会发送证明，但不含 `ath`。DPoP 绑定令牌请使用 `DPoP`。

重试拦截器每次调用最多重试一次，仅在 `use_dpop_nonce` 或时钟校正时进行，且对 one-shot 请求体从不重试。`invalid_token` 会返回给你：请刷新令牌（single-flight）后再次调用。

### 登出

```kotlin
AndroidKeyStoreKeys.delete("com.example.app.dpop")
// 删除已保存的令牌；下次登录时创建新的 Possessio 实例
```

## 3. 加入 mTLS

mTLS 需要设备 CA 和注册端点。参见[服务器要求](../server-requirements.md#4-注册服务)。

### 注册

```kotlin
val generation = UUID.randomUUID().toString()
val alias = "com.example.app.mtls.$generation"

// 1. 在 Key Attestation 证书中带上注册挑战值的密钥。
val challenge: ByteArray = fetchEnrollmentChallenge()           // 来自你的服务器
val keyPair = AndroidKeyStoreKeys.createMtlsKey(alias, challenge)
val attestation: List<ByteArray> = AndroidKeyStoreKeys.attestationChain(alias)

// 2. CSR（PKCS#10），在 Keystore 内签名。
val csr: ByteArray = Pkcs10.build(keyPair.public as ECPublicKey) { info ->
    Signature.getInstance("SHA256withECDSA").run {
        initSign(keyPair.private); update(info); sign()
    }
}

// 3. 通过 DPoP 客户端发送 CSR + 证明链（+ Play Integrity 令牌）。
val issuedChain: List<X509Certificate> = enroll(csr, attestation)

// 4. 构造身份。
val identity = AndroidKeyStoreKeys.mtlsIdentity(alias, issuedChain)
    ?: error("找不到 $alias 的密钥")
```

把签发的证书链保存在应用私有存储中，并持久化保存 `generation`。

### 使用身份

```kotlin
val identities = MutableIdentitySource(identity)

val trustManager: X509TrustManager = TrustManagerFactory
    .getInstance(TrustManagerFactory.getDefaultAlgorithm())
    .apply { init(null as KeyStore?) }
    .trustManagers.filterIsInstance<X509TrustManager>().first()

val possessio = Possessio.Builder()
    .dpop(signer)                        // 保持 DPoP 开启，或省略
    .mtls(identities, trustManager)
    .build()
val api = possessio.install(OkHttpClient.Builder()).build()
```

`trustManager` 就是你当前用于验证服务器的那个。证书固定仍由 OkHttp 的 `CertificatePinner` 负责。

### 续期

```kotlin
// 按上文创建下一代，然后：
identities.set(newIdentity)
possessio.resetConnections(api)          // 丢弃连接池中的连接，使缓存的 TLS 会话失效
AndroidKeyStoreKeys.delete(previousAlias)
```

如果令牌带有 `cnf.x5t#S256`，续期后请立即刷新令牌，因为它绑定的是旧证书。

### StrongBox 与 TLS

TLS 需要 `DIGEST_NONE` 签名（Conscrypt 先计算哈希再调用密钥）。部分 StrongBox 实现在握手期间会拒绝这种方式。请在真机上测试，如果握手失败，使用 `createMtlsKey(alias, challenge, preferStrongBox = false)` 作为后备。

## 4. 备份

Keystore 密钥永远不会进入备份。你的令牌、mTLS 证书链和保存的 generation 也不应进入：请将它们排除在自动备份和设备间迁移之外。

```xml
<!-- res/xml/data_extraction_rules.xml（API 31+） -->
<data-extraction-rules>
    <cloud-backup><exclude domain="sharedpref" path="possessio.xml"/></cloud-backup>
    <device-transfer><exclude domain="sharedpref" path="possessio.xml"/></device-transfer>
</data-extraction-rules>
```

对于 API 23 到 30，使用带相同排除项的 `android:fullBackupContent`。恢复后失去密钥的应用必须进入 `KeyLostException` 路径，而不是陷入循环。

## 5. ProGuard 与 R8

`possessio-android` 自带 consumer rules。无需额外配置。

## 检查清单

- [ ] 每次登录使用新的 DPoP 密钥，登出时删除。
- [ ] 将 `signer.protection` 发送到遥测。
- [ ] 使用 DPoP 绑定令牌的调用带有 `Authorization: DPoP <token>`。
- [ ] 受保护 API 使用专用的 `OkHttpClient`，每个会话一个。
- [ ] 遇到 `invalid_token` 时采用 single-flight 刷新。
- [ ] `KeyLostException` 引导至登录，绝不进入重试循环。
- [ ] 令牌和 mTLS 证书链已排除在备份之外。
- [ ] （mTLS）续期后调用 `resetConnections(client)` 并刷新令牌。
- [ ] 在有和没有 StrongBox 的真机上都测试过。

下一步：[API 参考（Kotlin）](../api/kotlin.md)。
