# 快速入门：iOS 及其他 Apple 平台

[English](../../getting-started/ios.md) · [Português (Brasil)](../../pt-BR/getting-started/ios.md) · [Español](../../es/getting-started/ios.md) · **简体中文**

> 本文译自英文版。如有出入，以[英文版](../../getting-started/ios.md)为准。

要求：Xcode 26+、Swift 6。平台：iOS 16+、macOS 13+、watchOS 9+、tvOS 16+、visionOS 1+。该包没有运行时依赖。

## 1. 添加包

```swift
// Package.swift
dependencies: [
    .package(url: "<仓库 URL>", from: "0.1.0"),
],
targets: [
    .target(name: "App", dependencies: [.product(name: "Possessio", package: "possessio")]),
]
```

在 Xcode 中：File > Add Package Dependencies，然后粘贴仓库 URL。

## 2. 仅 DPoP

### 登录时创建密钥

每次登录开始时创建新密钥。`createNew()` 会删除相同 service 和 account 下的旧密钥。

```swift
import Possessio

let keys = KeychainDPoPKeyStore(service: "com.example.app.dpop")
let key = try keys.createNew()          // Secure Enclave；模拟器上为软件密钥
log("dpop_key_protection", key.protection.rawValue)
```

如果你的策略拒绝软件密钥，请传入 `requireSecureEnclave: true`。在没有 Secure Enclave 的设备上，它会抛出 `PossessioError.secureEnclaveUnavailable`。

之后启动时重新加载：

```swift
do {
    if let key = try keys.load() { /* 复用 */ } else { /* 没有会话：显示登录 */ }
} catch {
    // 数据块无法打开（恢复到另一台设备、Secure Enclave 被重置）。
    // 按密钥丢失处理：删除令牌，引导用户登录。
}
```

### 创建客户端

```swift
let client = PossessioClient(configuration: .init(
    dpop: DPoPConfiguration(key: key),
    serverTrust: nil   // 或你现有的证书固定，见下文
))
```

每个登录会话使用一个 `PossessioClient` 并复用它。它保存校正后的时钟和按源保存的 nonce。

### 获取 DPoP 绑定令牌

调用令牌端点时不传 `accessToken`。证明放在 `DPoP` 头中；授权服务器返回 `token_type: DPoP`，并在令牌中写入 `cnf.jkt`。

```swift
var token = URLRequest(url: URL(string: "https://auth.example.com/oauth2/token")!)
token.httpMethod = "POST"
token.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
token.httpBody = formEncoded([
    "grant_type": "authorization_code", "code": code,
    "redirect_uri": redirectURI, "client_id": clientID, "code_verifier": verifier,
])
let (body, response) = try await client.data(for: token)
```

如果授权服务器也支持绑定授权码，请在授权（或 PAR）请求中发送 `dpop_jkt`：

```swift
let dpopJKT = key.publicJWK.thumbprint
```

刷新令牌的方式相同：`grant_type=refresh_token`，不传 `accessToken`，使用同一个客户端。

### 调用 API

```swift
let request = URLRequest(url: URL(string: "https://api.example.com/v1/accounts")!)
let (data, response) = try await client.data(for: request, accessToken: accessToken)
```

客户端会设置 `Authorization: DPoP <token>`，签名带 `ath` 的证明，应用已保存的 nonce，并在遇到 `use_dpop_nonce` 或时钟校正时重试一次。它从不重试 `invalid_token`：请执行你的刷新逻辑（single-flight，使并发调用等待同一次刷新），然后再次调用。

### 登出

```swift
keys.delete()
await client.configuration.dpop?.nonces.removeAll()
// 删除已保存的令牌
```

## 3. 加入 mTLS

mTLS 需要设备 CA 和注册端点。参见[服务器要求](../server-requirements.md#4-注册服务)。

### 注册

```swift
let store = KeychainIdentityStore(namespace: "com.example.app.mtls")
let generation = UUID().uuidString            // 每次注册和续期都使用新值

// 1. 这一代的密钥（有 Secure Enclave 时使用它）。
let (mtlsKey, protection) = try store.createKey(generation: generation)

// 2. CSR（PKCS#10），在 Secure Enclave 内签名。
let csr = try CertificateSigningRequest.make(
    publicKeyX963: KeychainIdentityStore.publicKeyX963(of: mtlsKey),
    sign: { try KeychainIdentityStore.signCSR($0, with: mtlsKey) })

// 3. 通过受 DPoP 保护的客户端，把 CSR 连同 App Attest 断言发送给你的注册服务。
//    它返回证书（DER）和中间证书。
let (certDER, intermediates) = try await enroll(csr: csr, using: client)

// 4. 保存证书；钥匙串会把它和密钥组合成一个 SecIdentity。
try store.storeCertificate(der: certDER, generation: generation)
guard let identity = try store.identity(certificateDER: certDER, intermediates: intermediates)
else { throw EnrollmentError.identityNotFound }
```

持久化保存 `generation`（例如保存在 `UserDefaults` 中），以便之后找到并删除它。

### 使用身份

```swift
let identities = MutableIdentityProvider(identity)

let client = PossessioClient(configuration: .init(
    dpop: DPoPConfiguration(key: key),                  // 保持 DPoP 开启，或传 nil
    mtls: MTLSConfiguration(identityProvider: identities)
))
```

每次 TLS 握手都会读取身份。没有身份时，握手会在不带客户端证书的情况下继续，要求 mTLS 的主机会拒绝。

### 续期

在到期之前尽早续期（例如在有效期的三分之二时）：

```swift
let next = UUID().uuidString
// ... 按上文执行 createKey(generation: next)、CSR、注册、storeCertificate、identity(...)
identities.set(newIdentity)
client.resetConnections()          // 丢弃连接池中的连接和恢复的 TLS 会话
store.delete(generation: previous)
```

如果不调用 `resetConnections()`，现有连接和恢复的 TLS 会话会继续出示旧证书。

由于令牌通过 `cnf.x5t#S256` 绑定到证书，在旧证书下签发的令牌在续期后将不再匹配。请在 `resetConnections()` 之后立即通过新连接刷新令牌。

## 4. 服务器信任（证书固定）

`serverTrust` 接受你自己的 `ServerTrustEvaluator`。它只接收服务器信任质询；客户端证书质询由库处理。

```swift
struct Pinning: ServerTrustEvaluator {
    func evaluate(_ challenge: URLAuthenticationChallenge) -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        guard let trust = challenge.protectionSpace.serverTrust, isPinned(trust) else {
            return (.cancelAuthenticationChallenge, nil)
        }
        return (.useCredential, URLCredential(trust: trust))
    }
}
```

传入 `nil` 则使用系统默认的评估。

## 5. 重新安装

iOS 钥匙串在应用被删除后仍会保留，`UserDefaults` 则不会。重新安装后的首次启动时，请删除上一次安装留下的内容：

```swift
ReinstallGuard.runOnFirstLaunch(marker: "possessio.installed") {
    keys.delete()
    if let old = storedGeneration { store.delete(generation: old) }
    deleteStoredTokens()
}
```

## 6. 自定义传输与测试

`PossessioClient(configuration:transport:)` 接受任何 `HTTPTransport`。可用于单元测试，或接入其他 HTTP 栈。使用自定义传输时，mTLS 和证书固定由传输层负责。

## 检查清单

- [ ] 每次登录使用新的 DPoP 密钥，登出时删除。
- [ ] 将 `key.protection` 发送到遥测。
- [ ] 令牌端点和刷新都通过同一个 `PossessioClient` 调用，且不传 `accessToken`。
- [ ] 遇到 `invalid_token` 时采用 single-flight 刷新。
- [ ] 受 DPoP 保护的主机上没有依赖重定向的端点。
- [ ] （mTLS）在到期前续期，然后调用 `resetConnections()` 并刷新令牌。
- [ ] 首次启动时执行 `ReinstallGuard`。
- [ ] 在真机上测试过：模拟器没有 Secure Enclave。

下一步：[API 参考（Swift）](../api/swift.md)。
