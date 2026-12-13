# API 参考：Swift（`Possessio`）

[English](../../api/swift.md) · [Português (Brasil)](../../pt-BR/api/swift.md) · [Español](../../es/api/swift.md) · **简体中文**

> 本文译自英文版。如有出入，以[英文版](../../api/swift.md)为准。

`import Possessio`。所有公开类型都是 `Sendable`。错误类型为 `PossessioError`，从不包含密钥材料、令牌或证明。

## 客户端

### `PossessioClient`

受保护 API 的 HTTP 客户端。根据配置应用 DPoP 和/或 mTLS。

| 成员 | 说明 |
|---|---|
| `init(configuration: PossessioConfiguration, sessionConfiguration: URLSessionConfiguration = .ephemeral)` | 基于 `URLSession` 的客户端，其 delegate 负责 mTLS、证书固定和重定向规则 |
| `init(configuration: PossessioConfiguration, transport: any HTTPTransport)` | 基于你自己的传输层的客户端。mTLS 和证书固定由传输层负责 |
| `data(for: URLRequest, accessToken: String? = nil) async throws -> (Data, HTTPURLResponse)` | 发送请求。启用 DPoP 时：`Authorization: DPoP <token>`，每次发送新证明，处理 nonce 和时钟，最多重试一次。未启用 DPoP 时：`Authorization: Bearer <token>`。在令牌端点传 `nil` |
| `resetConnections()` | 替换 `URLSession`，丢弃连接池中的连接和恢复的 TLS 会话。续期或吊销 mTLS 证书后调用 |
| `configuration` | 当前使用的配置 |

### `PossessioConfiguration`

| 成员 | 说明 |
|---|---|
| `init(dpop: DPoPConfiguration? = nil, mtls: MTLSConfiguration? = nil, serverTrust: (any ServerTrustEvaluator)? = nil)` | 每一层都是可选的 |
| `followsRedirects: Bool` | 启用 DPoP 时为 `false` |

### `DPoPConfiguration`

| 成员 | 说明 |
|---|---|
| `init(key: any DPoPSigningKey, clock: ServerClock = ServerClock(), nonces: NonceStore = NonceStore(), skewRetryThreshold: TimeInterval = 5)` | `skewRetryThreshold`：服务器 `Date` 必须让时钟移动多少秒，`invalid_dpop_proof` 才会被重试 |
| `factory`、`nonces`、`clock`、`skewRetryThreshold` | 当前使用的组件 |

### `MTLSConfiguration`

| 成员 | 说明 |
|---|---|
| `init(identityProvider: any ClientIdentityProvider)` | 每次握手都会读取身份 |

### `HTTPTransport`、`URLSessionTransport`

`protocol HTTPTransport: Sendable { func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) }`。`URLSessionTransport` 是默认实现。

### `ServerTrustEvaluator`

`func evaluate(_ challenge: URLAuthenticationChallenge) -> (URLSession.AuthChallengeDisposition, URLCredential?)`。只接收服务器信任质询。配置中为 `nil` 表示使用系统默认评估。

## DPoP 密钥

### `DPoPSigningKey`

| 成员 | 说明 |
|---|---|
| `publicJWK: ECPublicJWK` | JWK 形式的公钥 |
| `protection: KeyProtection` | 私钥所在位置 |
| `sign(_ message: Data) throws -> Data` | 使用 SHA-256 的 ECDSA P-256，返回 R ‖ S（64 字节） |

实现：

| 类型 | 说明 |
|---|---|
| `SecureEnclaveP256SigningKey(privateKey:)` | 位于 Secure Enclave 的 CryptoKit 密钥。tvOS 上不可用 |
| `SoftwareP256SigningKey(privateKey: = .init())` | CryptoKit 软件密钥。用于测试和后备 |
| `SecKeyP256SigningKey(privateKey: SecKey, protection:) throws` | 钥匙串中的任意 `SecKey` |

### `KeyProtection`

`secureEnclave`、`software`。`String` 原始值，`Codable`。请上报到遥测。

### `KeychainDPoPKeyStore`

以 `AfterFirstUnlockThisDeviceOnly`（不备份、不迁移）的钥匙串条目保存会话的 DPoP 密钥。

| 成员 | 说明 |
|---|---|
| `init(service: String, account: String = "session-key")` | `service` 用于标识你的应用，例如 `com.example.app.dpop` |
| `createNew(requireSecureEnclave: Bool = false) throws -> any DPoPSigningKey` | 删除旧密钥并创建新密钥（有 Secure Enclave 时使用它）。要求但不可用时抛出 `.secureEnclaveUnavailable` |
| `load() throws -> (any DPoPSigningKey)?` | 当前密钥或 `nil`。保存的数据块无法打开时抛出错误：按密钥丢失处理 |
| `delete()` | 删除密钥 |

### `ReinstallGuard`

`static func runOnFirstLaunch(defaults: UserDefaults = .standard, marker: String, cleanup: () throws -> Void) rethrows -> Bool`。每次安装只执行一次 `cleanup`，执行了则返回 `true`。

## DPoP 组件

### `DPoPProofFactory`

| 成员 | 说明 |
|---|---|
| `init(key:, clock: = ServerClock(), jti: @Sendable () -> String = UUID)` | `jti` 仅为测试而可注入 |
| `makeProof(method: String, url: URL, accessToken: String? = nil, nonce: String? = nil) throws -> String` | 紧凑 JWS。每次调用都生成新的 `jti` |

### `DPoP`

| 成员 | 说明 |
|---|---|
| `static htu(for: URL) throws -> String` | 规范化的 `htu`（`BK-P5`） |
| `static ath(for: String) -> String` | `base64url(SHA-256(token))` |

### `ServerClock`

| 成员 | 说明 |
|---|---|
| `init(now: @Sendable () -> Date = { Date() })` | |
| `epochSeconds() -> Int` | 设备时间加上服务器偏移 |
| `update(dateHeader: String?) -> TimeInterval` | 解析 IMF-fixdate 格式的 `Date` 头；返回偏移变化量（无效时为 0） |
| `currentOffset: TimeInterval` | |

### `NonceStore`（actor）

| 成员 | 说明 |
|---|---|
| `nonce(for: URL) -> String?` | URL 所属源（协议 + 主机 + 端口）的最后一个 nonce |
| `store(_ nonce: String, for: URL)` | |
| `removeAll()` | 登出时调用 |

### `DPoPChallenge`

`useNonce`、`invalidProof`、`invalidToken`、`none`。`static classify(statusCode: Int, wwwAuthenticate: String?, body: Data) -> DPoPChallenge` 读取 `401` + `WWW-Authenticate: DPoP error=…` 或 `400` + JSON `{"error":…}`。

## mTLS

### `ClientIdentity`

| 成员 | 说明 |
|---|---|
| `init(identity: SecIdentity, intermediates: [SecCertificate] = [])` | 中间证书会在握手中发送；切勿包含根证书 |
| `certificateDER: Data?` | 设备证书 |
| `x5tS256: String?` | 设备证书的 `cnf.x5t#S256` |

### `ClientIdentityProvider`

`func currentIdentity() -> ClientIdentity?`，每次握手时调用。实现：`FixedIdentityProvider(_:)` 和 `MutableIdentityProvider(_:)`，后者通过 `set(_:)` 支持注册、续期和吊销。

### `KeychainIdentityStore`

| 成员 | 说明 |
|---|---|
| `init(namespace: String)` | 密钥标签和证书标签的前缀 |
| `createKey(generation: String, requireSecureEnclave: Bool = false) throws -> (SecKey, KeyProtection)` | 某一代的持久密钥；有 Secure Enclave 时使用它 |
| `static publicKeyX963(of: SecKey) throws -> Data` | 未压缩的公钥点，用于 CSR |
| `static signCSR(_ tbs: Data, with: SecKey) throws -> Data` | 对 CSR info 的 DER ECDSA 签名 |
| `storeCertificate(der: Data, generation: String) throws` | 钥匙串会将其与密钥组合成 `SecIdentity` |
| `identity(certificateDER: Data, intermediates: [SecCertificate] = []) throws -> ClientIdentity?` | 证书恰好为 `certificateDER` 的身份 |
| `delete(generation: String)` | 删除密钥和证书 |

### `CertificateSigningRequest`

| 成员 | 说明 |
|---|---|
| `static make(publicKey: P256.Signing.PublicKey, commonName: String? = nil, sign: (Data) throws -> Data) throws -> Data` | DER 格式的 PKCS#10 |
| `static make(publicKeyX963: Data, commonName: String? = nil, sign:) throws -> Data` | 同上，基于 X9.63 点。`sign` 返回 DER ECDSA 签名 |
| `static split(_ csr: Data) throws -> (info: Data, signature: Data)` | 用于测试和服务器 |

CSR 具有空 subject（或仅 CN）、P-256 SPKI、空属性和 `ecdsa-with-SHA256`（`BK-M4`）。

### `CertificateThumbprint`

`static x5tS256(der: Data) -> String` 和 `static x5tS256(sha256Hex: String) throws -> String`（来自 XFCC 的 `Hash`）。

## 编码

| 类型 | 成员 |
|---|---|
| `ECPublicJWK` | `init(x:y:) throws`、`init(publicKey:)`、`init(x963:) throws`、`kty`、`crv`、`x`、`y`、`canonicalJSON`、`thumbprint` |
| `Base64URL` | `encode(_:)`、`decode(_:) throws`（无填充） |
| `ECDSASignature` | `raw(fromDER:) throws`、`der(fromRaw:) throws` |

## 证书固定与 TLS 错误

| 类型 | 说明 |
|---|---|
| `PinSet(_ pins: [String: Set<String>]) throws` | 主机 → SPKI pin（SubjectPublicKeyInfo 的 SHA-256，base64）。每个主机至少 2 个：当前密钥和一把离线备用密钥（`BK-C8`）。`pins(for:)` |
| `SPKIPinningEvaluator(pinSet:requireSystemTrust:)` | `ServerTrustEvaluator`：先用主机名进行系统评估，然后链中某张证书必须匹配一个 pin。未配置 pin 的主机只做系统评估。`check(trust:host:)`、`takeFailure(for:)` |
| `PinningError` | `systemTrustFailed`、`certificateDateInvalid`、`noPinMatch`（带主机名） |
| `X509.subjectPublicKeyInfo(_:)`、`X509.spkiSHA256(_:)` | 从证书 DER 中取得 SPKI 和 pin |
| `PossessioClient.serverClockOffset` | 当前服务器时钟偏移（秒）（`BK-C9`） |
| `CertificateDateClassifier.classify(chain:at:)`、`classify(trust:at:)`、`X509.validity(_:)` | 显式的日期分类（`valid`、`notYetValid`、`expired`）。`SPKIPinningEvaluator` 先检查日期，因此日期失败会变成 `deviceClockSuspect`，绝不会变成证书被拒绝（`BK-C9`） |

## 证书续期

`RenewalPolicy(baseDelay:maxDelay:jitter:random:)`、`decide(now:window:state:)` → `RenewalDecision`（`notYet`、`wait`、`renewNow`、`expired`）、`backoff(failures:)`；`RenewalWindow`、`RenewalState`（在应用多次启动之间持久化）；`RetryAfter.parse(_:now:)`、`RetryAfter.applies(toStatus:)`（`BK-M5`）。

## 错误

`PossessioError`：`invalidBase64URL`、`invalidKey(String)`、`invalidSignature(String)`、`invalidURL`、`keychain(status: Int32)`、`secureEnclaveUnavailable`、`encoding(String)`、`invalidPinSet(host:)`、`pinning(host:)`（握手被证书固定评估器取消）、`deviceClockSuspect`（TLS 因证书日期失败：显示"请检查时钟"提示，不要删除身份或要求登录）。
