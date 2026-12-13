# React Native、Flutter 与 Web

[English](bindings.md) · [Português (Brasil)](bindings.pt-BR.md) · [Español](bindings.es.md) · **简体中文**

> 草案 0.1.0 · 2026-11-28。规则 `BK-B1..B29`，威胁 `ST-98..ST-109`, `ST-210..ST-216`。以英文版为准。
> 依据：[README.zh-Hans.md](README.zh-Hans.md) 中的规则（`BK-K`、`BK-J`、`BK-P`、`BK-C`、`BK-M`）、[passkey-and-dbsc.md](passkey-and-dbsc.md)（`BK-W`、`BK-D`）、W3C WebCrypto、W3C WebAuthn Level 3、Apple App Attest、Android Key Attestation、WICG DBSC 草案。

React Native 和 Flutter 采用**原生 SDK（Swift 与 Kotlin）之上的薄封装层**。密钥只在原生代码中创建、保存和使用；JavaScript 与 Dart 只能看到请求的结果，看不到密钥，也看不到 proof。Web 端有**自己的 TypeScript 实现**，因为浏览器没有可调用的原生 SDK。

## 1. 各平台真正能保证什么

以下内容对照各平台 API 核实，而非假设。"原生"指底层运行的 Swift 或 Kotlin SDK。

| 功能 | iOS / Android 原生 | React Native | Flutter | Web |
|---|---|---|---|---|
| 硬件中不可导出的密钥 | 是：Secure Enclave；StrongBox，其次 TEE（`KeyProtection`） | **是**，使用原生密钥；JS 只能看到 `jkt` 和 `protection` | **是**，同 React Native | **否。** WebCrypto 的 `extractable: false` 阻止 JavaScript 读取密钥，但浏览器把它保存在用户配置中，通常是软件形式。报告为 `protection: "browser"`。 |
| TLS 中的客户端证书（mTLS） | 是（URLSession、OkHttp） | **只能通过 `Possessio.fetch`**，它在原生侧运行 URLSession/OkHttp。全局 `fetch`、`XMLHttpRequest`、`<Image>`、`WebSocket` 和 WebView **不会**出示证书 | **只能通过 `Possessio.fetch`**（经平台通道到原生客户端）。`dart:io` 的 `HttpClient`、`package:http`、`dio`、`Image.network` 和 `WebSocket` **不行**：`SecurityContext.usePrivateKey` 需要私钥字节，而不可导出的密钥永远不会给出 | **否。** 网页无法用设备密钥配置客户端证书，浏览器自行从系统证书库选择证书。保证改由 DBSC 和 DPoP 提供。 |
| DPoP proof | 是 | 是，原生，每次发送都在 `Possessio.fetch` 内生成 | 是，同 React Native | **是**，TypeScript + WebCrypto，规则和向量相同 |
| 证明（Attestation） | App Attest；Key Attestation | **是**，原生，与会话密钥绑定（BK-B8） | **是**，同 React Native | 浏览器中**没有**应用或设备证明。WebAuthn 的证明描述的是认证器，而非设备或页面，且 passkey 通常为 `none`。 |
| Passkey | AuthenticationServices；Credential Manager | **是**，原生调用，JSON 输入输出 | **是**，同 React Native | **是**，WebAuthn（`navigator.credentials`） |
| 浏览器会话与设备绑定 | 不适用 | 不适用 | 不适用 | **DBSC**，由浏览器自身完成并在服务器端终结（`BK-D`）。仅限提供 DBSC 的浏览器；其他浏览器按 BK-D40 处理。 |

平台下限：iOS 16（Swift 包），App Attest 需 iOS 14+，Android minSdk 23（Key Attestation 24+，StrongBox 28+，通过 Credential Manager 使用 passkey 需 28+）。React Native 使用新架构（Swift 模块通过 interop 层）。Flutter 3.24+，仅限 iOS 和 Android；Flutter Web 和桌面不在范围内（Flutter Web 将沿用 Web 一列）。Expo 只能用 development build 或 prebuild，不能在 Expo Go 中使用。

**尚未验证：**本轮中原生桥接代码尚未编译，也未在设备上运行（构建环境中没有 Android SDK 和 Xcode）。App Attest 需要付费的 Apple Developer 团队。StrongBox 仍未在实体设备上测试。在完成这些验证之前，React Native 和 Flutter 两列属于设计，依据是原生 SDK 测试和下文的桥接测试，而非设备上的运行结果。

## 2. 原生封装层（React Native 与 Flutter）

| ID | 规则 |
|---|---|
| BK-B1 | 私钥只存在于原生代码中。JS/Dart API 没有任何返回密钥材料、对调用方所选字节的签名或 DPoP proof 的操作。 |
| BK-B2 | 受保护的请求只能经由封装层的 `fetch`，它运行在原生 SDK 上（iOS 为 `PossessioClient`，Android 为 `Possessio` + OkHttp）。所有 `BK-C*` 和 `BK-M*` 规则都在原生侧执行：每次发送新 proof、按源保存 nonce、最多重试一次、不跟随重定向、证书固定、类型化的 TLS 错误。 |
| BK-B3 | 允许的源固定在应用启动时交给模块的原生 `PossessioBridge` 配置中。对其他任何源的请求，封装层在签名之前以 `originNotAllowed` 拒绝。JS/Dart 无法添加源。 |
| BK-B4 | 如果缺少原生模块（Expo Go、链接失败、不支持的平台），每次调用都以 `nativeModuleMissing` 失败。封装层绝不回退到框架的 HTTP 栈，也不回退到 JS/Dart 中的密钥。 |
| BK-B5 | 通过桥返回 JS/Dart 的内容：状态码、响应头、响应体、`jkt`、`protection`、`x5t#S256`、证书日期、CSR、证明材料和 WebAuthn 响应。绝不返回请求的 `DPoP` 或 `Authorization` 头。 |
| BK-B6 | 调用方设置的 `DPoP` 头会被丢弃；调用方设置的 `Authorization` 也会被丢弃，令牌放在 `accessToken` 字段中，由原生侧构造 `DPoP <token>` 或 `Bearer <token>`（BK-C7）并计算 `ath`。 |
| BK-B7 | 请求体和响应体以 base64 穿过桥，默认每个方向最多 8 MiB。不支持流，因此每个请求体都可重发，BK-C6 永不适用。 |
| BK-B8 | 证明与会话绑定：`clientDataHash` = ASCII 字符串 `possessio-attest-v1.<challenge>.<jkt>.<spki>` 的 SHA-256，其中 `challenge` 是服务器挑战的 base64url，`jkt` 是 DPoP 密钥指纹，`spki` 是已安装 mTLS 密钥的 base64url(SHA-256(SPKI))，没有时为 `-`（向量 `attestBinding`）。`attest` 在 iOS 上把它用作 App Attest 的 `clientDataHash`，在 Android 上用作一把专用于证明的新密钥的 Key Attestation 挑战。在 Android 上带挑战调用 `createMtlsKey` 时，新密钥自身的 Key Attestation 使用 `spki` = `-`，因为密钥尚不存在；其 SPKI 在证明的叶证书中。Secure Enclave 密钥没有自己的证明，因此在 iOS 上应用在安装证书后调用 `attest`。 |
| BK-B9 | Passkey：封装层把服务器的 WebAuthn 选项（JSON）交给平台 API，并返回平台的响应（JSON）。应用必须发布关联文件（`apple-app-site-association` 中的 `webcredentials`、`assetlinks.json`）。Passkey 绝不是设备证明（BK-W3）。 |
| BK-B10 | 各封装层的错误码相同：`nativeModuleMissing`、`notConfigured`、`originNotAllowed`、`invalidUrl`、`noSession`、`keyLost`、`pinning`（带 `host`）、`deviceClockSuspect`、`network`、`bodyTooLarge`、`attestationUnavailable`、`passkeyCancelled`、`passkeyFailed`、`unsupported`。任何错误都不携带令牌、proof、密钥或请求体。 |
| BK-B11 | `startSession` 创建新的 DPoP 密钥（删除之前的，BK-K4），并返回用于 `dpop_jkt` 的 `jkt`（BK-W1）。`endSession` 删除密钥和 nonce。 |
| BK-B12 | 通过封装层进行 mTLS 注册：`createMtlsKey` 在原生侧创建密钥并返回 CSR（BK-M4）和证明；`installCertificate` 保存签发的证书链并重置连接（BK-M1）。私钥永远不离开 Keychain 或 Keystore。 |
| BK-B13 | 桥协议（操作名、字段、错误码）在 React Native 和 Flutter 中相同，两侧都用 [`contract/bridge-cases.json`](contract/bridge-cases.json) 中的用例测试。 |

### 2.1 服务器端验证证明

验证器是 `go/attest`：App Attest（`apple-appattest`）和 Key Attestation（`android-key`），严格的 CBOR 和 DER，证书链只到配置的根且按发送顺序校验，Apple 和 Google 的根按 DER 的 SHA-256 固定。BK-B8 的 `clientDataHash` 绑定了会话的 `jkt` 和 mTLS 的 SPKI，验证器总是重新计算它。注册服务（`go/enroll`）通过实现了 `InstalledKeyAttestationVerifier` 的 `enroll.PlatformAttestation` 使用它。对于在进程内调用它的 Keycloak 和 JVM 网关，JVM 集成库 `possessio-server` 带有同样的验证器（包 `dev.possessio.server.attest`）。网关中的 passkey 服务器验证的是 WebAuthn，格式不同。

| ID | 规则 |
|---|---|
| BK-B14 | 证明挑战为 32 个随机字节（base64url），由服务器为某个会话（`jkt`）签发，只能使用一次，有效期最长 5 分钟（默认 2 分钟）。第一次验证尝试无论成功与否都会消耗它。未知、过期、重复使用或属于其他会话的挑战，在解析证据之前就被拒绝。 |
| BK-B15 | 服务器从不采用客户端提供的 `clientDataHash`，而是按 BK-B8 用自己签发的挑战、会话的 `jkt` 和它已知的 mTLS 密钥 SPKI（没有时为 `-`）重新计算（向量 `attestBinding`）。 |
| BK-B16 | App Attest（`apple-appattest`）仅在以下全部成立时接受：证明对象是严格的 CBOR（定长、映射中无重复键、无多余字节、最大 64 KiB）；`fmt` 为 `apple-appattest`；`x5c`（先叶子，后中间证书）链接到固定的 Apple App Attestation Root CA，且每张证书在验证时有效；叶子证书扩展 `1.2.840.113635.100.8.2` 中的 nonce 等于 SHA-256(`authData` ‖ `clientDataHash`)；`rpIdHash` 等于配置中的 SHA-256(`<teamId>.<bundleId>`)；计数器为 0；`aaguid` 为 `appattest` 加七个零字节，或者仅在配置启用开发环境时（默认关闭）为 `appattestdevelop`；凭据 id 等于叶子公钥（未压缩 X9.62 点）的 SHA-256，并等于应用发送的 `keyId`；`authData` 中的 COSE 密钥就是叶子密钥；AT 标志（0x40）已置位；ED 标志（0x80）置位时，COSE 密钥之后恰好跟随一个使用文本键的严格 CBOR 映射并结束 `authData`（当前 iOS 版本会加入一个，例如 `apple_bundle_version_01`），未置 ED 时 COSE 密钥之后不得有任何内容；扩展不参与任何判定。收据不经验证返回给调用方。 |
| BK-B17 | Android Key Attestation（`android-key`）仅在以下条件成立时接受：链（叶子在前）逐个签名验证到某个已配置的根，且每张证书在验证时有效；叶子带有扩展 `1.3.6.1.4.1.11129.2.1.17`；其 `attestationChallenge` 等于 `clientDataHash`；`attestationSecurityLevel` 为 TrustedEnvironment 或 StrongBox，除非配置启用了软件证明（仅限模拟器和测试，默认关闭）。结果报告安全级别、被证明的公钥，以及存在时的 `verifiedBootState` 和 `deviceLocked`。库不获取吊销状态列表，由部署方检查。 |
| BK-B18 | 根证书只来自配置。证据中的根证书从不作为信任锚。生产环境使用 Apple 根和 Google 的硬件证明根；模拟器的链终止于其他根，除非有意配置该根，否则被拒绝。本库内置官方根证书，以 DER 的 SHA-256 固定，并拒绝加载不一致的副本：Apple App Attestation Root CA `1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932`；Google 硬件证明根 `cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc`（RSA，序列号 f92009e853b6b045，2022–2042）和 `6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0`（Key Attestation CA1，EC P-384，2025–2035）。它们仍须显式传入配置；没有隐式默认值。修改该列表须经评审，同时修改 spec 和代码。**待办：**Apple App Attestation Root CA 的固定值尚未经独立来源确认（仅核对了从 apple.com/certificateauthority 下载的副本）；在记录该核对之前，不得视为已验证。 |
| BK-B19 | 拒绝只带一个原因（`challenge`、`malformed`、`format`、`chain`、`nonce`、`rpId`、`counter`、`environment`、`keyId`、`securityLevel`），从不携带证据。库从不把失败的验证变成"无证明也接受"；是否在没有证明的情况下继续，是服务器的策略。 |

## 3. Web（`@possessio/web`）

| ID | 规则 |
|---|---|
| BK-B20 | DPoP 密钥为 WebCrypto ECDSA P-256，以 `extractable: false` 生成，并作为 `CryptoKey` 保存在 IndexedDB 中。其 `protection` 为 `browser`；SDK 绝不把它报告为硬件。 |
| BK-B21 | Proof 严格遵循 BK-J 和 BK-P，并用相同的向量测试（`thumbprints`、`rfc7638`、`htu`、`htuInvalid`、`ath`、`proof`）。WebCrypto 已直接返回 R ‖ S，因此 `der` 向量不适用。 |
| BK-B22 | 客户端遵循 BK-C1 至 BK-C7：每次发送新 proof、按源保存 nonce、最多重试一次、启用 DPoP 时使用 `redirect: "manual"`，不可重发的请求体（`ReadableStream`）会关闭重试。跨源 API 必须在 CORS 中允许 `DPoP` 和 `Authorization` 请求头，并暴露 `DPoP-Nonce`、`WWW-Authenticate` 和 `Date`；否则浏览器会隐藏它们，nonce 和时钟规则无法工作。 |
| BK-B23 | Web 上没有 mTLS。Web 的 `jkt` 把令牌绑定到浏览器会话；它绝不会被登记为设备（BK-S5）。服务器以保证级别 `browser` 记录该会话。 |
| BK-B24 | DBSC 由浏览器完成。SDK 不在页面中添加任何东西；服务器端是 `possessio-dbsc` 和 gate（`BK-D*`）。 |
| BK-B25 | 每个登录会话一把密钥：`startSession` 替换密钥，`endSession` 删除密钥。用户或浏览器清除存储（例如 Safari 在数天无交互后删除脚本存储）意味着密钥丢失、需要重新登录，绝不会悄悄用旧令牌配一把新密钥。 |
| BK-B26 | 客户端拒绝 `allowedOrigins` 之外的源。在浏览器中，这防范的是失误和"混淆代理"式调用，而不是页面中运行的脚本（ST-104）。 |
| BK-B27 | Passkey 辅助函数把服务器的 WebAuthn 选项 JSON 转换为浏览器类型，并把响应转换回 JSON；浏览器支持时使用 `parseCreationOptionsFromJSON` 和 `toJSON`。 |
| BK-B28 | Web 上没有证明：SDK 不提供证明调用，服务器也不向浏览器索取。 |
| BK-B29 | 错误沿用 BK-B10 中适用的错误码（`originNotAllowed`、`invalidUrl`、`noSession`、`keyLost`、`network`、`passkeyCancelled`、`passkeyFailed`、`unsupported`）。 |

## 4. 威胁

格式与 [suite/threat-model.md](suite/threat-model.md) 相同。TB1 为客户端边界。

| ID | TB | STRIDE | 威胁 | 缓解 | 规则 | P×I | 风险 |
|---|---|---|---|---|---|---|---|
| ST-98 | TB1 | S, E | 被攻破的 JS/Dart bundle（OTA 更新、恶意包）把封装层当作对其他源的签名预言机 | 源在原生侧固定；没有裸签名或导出 proof 的调用；proof 在原生发送内部生成 | BK-B1, BK-B3 | 3×4 | 高 |
| ST-99 | TB1 | S, E | 应用通过框架的栈（`fetch`、`dio`、`Image`）发送受保护的调用，请求不带 mTLS 也不带 DPoP | 服务器拒绝（BK-S1）；封装层对受保护的源没有 bearer 回退；文档列出不适用的栈 | BK-B2, BK-S1 | 4×2 | 中 |
| ST-100 | TB1 | I | 令牌或 proof 通过 JS/Dart 调试工具（网络检查器、日志、崩溃报告）泄露 | Proof 从不穿过桥；不返回请求头；错误不携带机密 | BK-B5, BK-B10 | 3×3 | 中 |
| ST-101 | TB1 | S | 为会话密钥以外的密钥生成证明材料，并与被盗密钥一起重放 | `clientDataHash` 绑定挑战、`jkt` 和 mTLS SPKI；服务器重新计算 | BK-B8 | 2×4 | 中 |
| ST-102 | TB1 | E | 缺少原生模块时，封装层悄悄回退到 JS/Dart 密钥或框架的 HTTP 栈 | 每次调用都以 `nativeModuleMissing` 失败；包中没有 JS/Dart 的密钥实现 | BK-B4 | 2×4 | 中 |
| ST-103 | TB1 | T | 有人"为了让 mTLS 工作"加入导出密钥的代码，喂给 `dart:io` 的 `SecurityContext` 或 JS 的 TLS 库 | 没有导出 API；硬件密钥本来也无法导出；此类改动违反 BK-B1，在评审中拒绝 | BK-B1 | 2×4 | 中 |
| ST-104 | TB1 | S, E | Web：注入页面的脚本（XSS、被攻破的第三方脚本）在页面打开期间使用不可导出的密钥 | CSP 和 Trusted Types；短生命周期令牌；敏感操作需 step-up（BK-W4）；残余风险：不可导出只防复制，不防就地使用 | BK-B20, BK-B26 | 3×4 | 高 |
| ST-105 | TB1 | S | Web：恶意软件把浏览器配置连同 WebCrypto 密钥复制到另一台计算机 | Web 的 `jkt` 绝不是设备（BK-B23）；在浏览器使用 TPM 时，DBSC 保持 cookie 会话绑定；保证级别 `browser` | BK-B23, BK-D9 | 2×4 | 中 |
| ST-106 | TB1 | E | Web：利用不支持 DBSC 的浏览器维持被盗的 cookie 会话 | 基于行为的检测，`enforce` 模式下返回 `unsupported_browser` | BK-D40 | 3×3 | 中 |
| ST-107 | TB1 | T, I | 在 root 或越狱设备上，插桩工具（Frida 等）挂钩桥以读取令牌或发起请求 | 与原生 SDK 相同的残余风险：密钥留在硬件中，证明会标记设备，令牌有效期短 | BK-B8, BK-K2 | 2×3 | 中 |
| ST-108 | TB1 | D | Web：浏览器清除 IndexedDB，应用用旧令牌悄悄创建新密钥 | 密钥丢失即重新登录；绑定旧 `jkt` 的令牌失败关闭 | BK-B25 | 3×2 | 中 |
| ST-109 | TB1 | I | 通过桥复制的大响应体耗尽低端设备的内存 | 默认每个方向 8 MiB 上限，错误 `bodyTooLarge` | BK-B7 | 2×2 | 低 |
| ST-210 | TB7 | S | 从一个会话截获的证明对象在另一个会话中重放，或重放两次 | 绑定会话的一次性挑战；服务器用会话的 `jkt` 和 SPKI 重新计算 `clientDataHash` | BK-B14, BK-B15 | 3×4 | 高 |
| ST-211 | TB7 | S | 其他应用（其他 team 或 bundle id）产生的证据被冒充为我们的 | 将 `rpIdHash` 与配置的应用 id 比较 | BK-B16 | 2×4 | 中 |
| ST-212 | TB7 | E | 开发环境的 App Attest 对象在生产环境被接受 | 除非配置启用（默认关闭），否则拒绝 `appattestdevelop` | BK-B16 | 3×3 | 中 |
| ST-213 | TB7 | S | 以自制根结尾的伪造链，或放在 `x5c` 中的根证书，通过了验证 | 根固定在配置中；忽略证据中的根 | BK-B18 | 2×5 | 高 |
| ST-214 | TB7 | D, T | 构造的 CBOR 或 DER 耗尽解析器，或被两个解析器以不同方式读取 | 严格解码器：定长、无重复键、无多余字节、大小和深度限制 | BK-B16 | 2×3 | 中 |
| ST-215 | TB7 | S | 模拟器或纯软件的 Key Attestation 被当作硬件接受 | 校验安全级别；仅通过配置允许软件；模拟器的根不是 Google 的 | BK-B17, BK-B18 | 3×4 | 高 |
| ST-216 | TB7 | S | 某设备型号泄露的证明密钥（已被 Google 吊销）仍在签发看似有效的链 | 部署方检查 Google 的吊销状态列表；库在文档中说明自己不检查 | BK-B17 | 2×4 | 中（残余） |

## 5. 测试

- React Native 与 Flutter：原生桥核心（`kotlin/bridge`、`swift/Sources/PossessioBridge`）用 `spec/vectors` 测试（thumbprint、`htu`、`htuInvalid`、`ath`、`attestBinding`），Kotlin 核心生成的 proof 由 JVM 集成的验证器检查。JS 和 Dart 层用 `contract/bridge-cases.json` 测试，该文件由 `bun tools/contract/bridge.ts` 生成。
- Web：`web/` 直接用 `spec/vectors` 测试（`bun test`），`bun run test:browser` 在真实 Chromium 中检查 IndexedDB 中的密钥在刷新后仍在、无法导出，且签出的 proof 能通过验证。
- 服务器端证明：`go/attest` 和 JVM 集成库用 `spec/vectors/attestation.json` 测试。该文件由 `bun tools/vectors/generate.ts` 借助 OpenSSL 生成：测试根下的一条合成 App Attest 链和一条合成 Key Attestation 链（测试时注入以替代 Apple 和 Google 的根），以及每项检查一个反例。设备和模拟器的真实对象只在本地检查，从不提交。

## 6. 验收标准

1. 任何公开的 JS、Dart 或 Web API 都不返回私钥、裸签名或 DPoP proof（BK-B1）。
2. 封装层向未在原生侧配置的源发出的请求在签名前被拒绝（BK-B3）。
3. 缺少原生模块时，每次调用都失败，且不发出任何请求（BK-B4）。
4. 通过桥生成的 proof 在 JVM 集成的验证器中以向量的 `jkt` 验证通过（BK-B2）。
5. 所有平台上的 `clientDataHash` 都与 `attestBinding` 向量一致（BK-B8）。
6. Web SDK 通过 `thumbprints`、`rfc7638`、`htu`、`htuInvalid` 和 `ath` 向量，且其密钥无法导出（BK-B20, BK-B21）。
7. 启用 DPoP 时，Web 客户端绝不跟随重定向，且最多重试一次（BK-B22）。
8. 服务器拒绝挑战未知、过期、重复使用或属于其他会话的证明证据，并自行重新计算 `clientDataHash`（BK-B14、BK-B15）。
9. `attestation.json` 中的每个反例都以预期原因被拒绝；有效的 App Attest 和 Key Attestation 用例只有在配置了对应根时才通过（BK-B16 至 BK-B19）。
