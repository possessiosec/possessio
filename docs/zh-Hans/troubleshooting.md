# 故障排查

[English](../troubleshooting.md) · [Português (Brasil)](../pt-BR/troubleshooting.md) · [Español](../es/troubleshooting.md) · **简体中文**

> 本文译自英文版。如有出入，以[英文版](../troubleshooting.md)为准。

从服务器记录的拒绝原因入手（`DPoPValidationException.reason()` 或 `TokenBindingException.reason()`）。

## DPoP 拒绝

| 原因 | 常见原因 | 解决方法 |
|---|---|---|
| `MISSING` | 没有 `DPoP` 头到达验证器。某个代理丢弃了它，或者应用使用了没有 Possessio 的客户端 | 检查每一跳是否转发 `DPoP`；受保护的调用使用 Possessio 客户端 |
| `MULTIPLE` | 两个 `DPoP` 头，或一个头中含逗号。通常是代理合并了请求头，或者应用代码也设置了 `DPoP` | 不要自行设置 `DPoP`；检查代理的请求头合并 |
| `MALFORMED` | 请求头被截断（代理上的大小限制）、base64url 无效、`jti` 长度不对 | 提高请求头大小限制；检查中间环节是否重新编码 |
| `TYP`、`ALG`、`JWK` | 证明不是由 Possessio 生成，或被篡改 | 检查客户端；没有可调整的参数 |
| `SIGNATURE` | 证明被篡改，或非 Possessio 的签名器返回 DER 而不是 R ‖ S | 在自定义签名器中使用 `ECDSASignature.raw(fromDER:)` / `EcdsaSignatures.derToJose` |
| `HTM` | 中间环节改变了方法（例如 method override） | 不要在 DPoP 路由上改写方法 |
| `HTU` | 服务器与内部 URL 比较、主机或端口不同，或路径被改写或解码 | 用 `PublicHtu.from` 根据受信任边缘的请求头构造期望值；将记录的期望值与解码后的测试证明中的声明对比 |
| `IAT` | 服务器时钟偏差，或证明早于 `maxAge`（常见于缓慢的重试队列） | 在服务器上使用 NTP；客户端会根据 `Date` 自行校正时钟 |
| `NONCE` | 要求 nonce 但缺失、已过期，或来自使用不同密钥的另一个节点 | 所有节点使用相同的 nonce 密钥；在响应中发送 `DPoP-Nonce` |
| `JTI` | 真实的重放，或 Possessio 之外的重试层重新发送了同一请求 | 不要在代理或服务网格中重发 DPoP 请求；重试必须重新经过库 |
| `ATH` | `Authorization` 中的令牌与生成证明时所用的不同，或应用发送了 `Bearer`（Kotlin：只有 `Authorization: DPoP` 才会计算 `ath`） | 发送 `Authorization: DPoP <token>` |
| `JKT_MISMATCH` | 令牌绑定到旧密钥（新登录创建了新密钥，但仍在使用旧令牌） | 创建新的 DPoP 密钥时清除令牌 |

## 绑定拒绝

| 原因 | 常见原因 | 解决方法 |
|---|---|---|
| `DOWNGRADE` | DPoP 绑定令牌以 `Bearer` 发送 | 客户端必须使用 `DPoP` 方案；检查功能开关 |
| `MISSING_PROOF` | 存在 `cnf.jkt`，但没有把已验证的证明传给 `check` | 在调用 `TokenBinding.check` 之前先验证证明 |
| `MISSING_CERTIFICATE` | 令牌带有 `cnf.x5t#S256`，但请求到达时没有转发的证书 | 调用 mTLS 主机名；检查边缘是否把请求头转发到这一跳 |
| `CERTIFICATE_MISMATCH` | 令牌是在上一代证书下签发的 | 续期并调用 `resetConnections` 之后刷新令牌 |

## 客户端症状

| 症状 | 原因 | 解决方法 |
|---|---|---|
| 启动后的首次调用需要两次往返 | 服务器要求 nonce，而首次调用没有 | 属于预期行为。nonce 按源保存，在客户端生命周期内有效；请复用客户端 |
| 证书续期后调用失败 | 连接池中的连接或恢复的 TLS 会话仍使用旧证书 | 调用 `resetConnections()`（Swift）或 `resetConnections(client)`（OkHttp） |
| 部分 Android 设备上 mTLS 握手失败 | StrongBox 在 TLS 期间拒绝 `DIGEST_NONE` 签名 | `createMtlsKey(..., preferStrongBox = false)` |
| 恢复或系统更新后出现 `KeyLostException` | Keystore 条目不可用 | 删除令牌并转到登录；绝不循环重试 |
| 恢复后 iOS 上 `load()` 抛出错误 | 来自另一台设备的 Secure Enclave 数据块 | 同上：按密钥丢失处理 |
| 测试中出现 `secureEnclaveUnavailable` | 模拟器没有 Secure Enclave | 在模拟器中不要传 `requireSecureEnclave: true`；在真机上测试硬件路径 |
| 重定向不再生效 | 启用 DPoP 时禁用重定向 | 直接调用最终 URL |

## 命名冲突

Possessio 保持简短的名称（`DPoP`、`PinSet`、`ServerClock`、`X509`…），并按照 Swift 和 Kotlin API 指南的建议，依靠模块和包作为命名空间。没有任何公开的 Swift 类型名为 `Possessio`，因此 `Possessio.<类型>` 总是解析到本库。

| 症状 | 原因 | 解决方法 |
|---|---|---|
| Swift 中出现 `'X' is ambiguous for type lookup` | 你的应用或其他模块有同名类型 | 加上限定（`Possessio.PinSet`），或只导入用到的部分（`import struct Possessio.PinSet`、`import enum Possessio.CertificateDateClassifier`） |
| `Possessio.<类型>` 解析到你自己的代码 | 你的应用 target（模块）也叫 `Possessio` | 重命名应用 target（例如 `PossessioDemo`）；与所导入库同名的模块无法消除歧义 |
| Kotlin 中与你自己的 `Possessio`、`PinSet` 或 `RetryAfter` 冲突 | 其他包中有相同的简单名称 | 使用别名导入：`import dev.possessio.okhttp.Possessio as PossessioOkHttp` |
| 出现 `Module was compiled with an incompatible version of Kotlin`，或 AGP 拒绝元数据 | 应用中的 Kotlin/AGP 版本过旧 | Possessio 发布 Kotlin 2.2 元数据（`languageVersion`/`apiVersion` 2.2，stdlib 2.2.0）；请使用 Kotlin 2.1+ / AGP 9.x。不要使用 `-Xskip-metadata-version-check` |
