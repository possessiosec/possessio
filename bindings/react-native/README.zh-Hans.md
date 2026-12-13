# @possessio/react-native

[English](README.md) · [Português (Brasil)](README.pt-BR.md) · [Español](README.es.md) · **简体中文**

Possessio 原生 SDK 之上的薄封装层。密钥在 Swift 或 Kotlin 中创建和使用；JavaScript 只负责发送请求和读取响应。规则见 [`spec/bindings.zh-Hans.md` §2](../../spec/bindings.zh-Hans.md)（`BK-B1..B13`）。

## 能保证什么

- 密钥保存在 Secure Enclave、StrongBox 或 TEE 中，不可导出。JS 只能看到 `jkt` 和 `protection`，看不到密钥或 proof。
- mTLS 和 DPoP **只能通过 `Possessio.fetch`**。全局 `fetch`、`XMLHttpRequest`、`<Image>`、`WebSocket` 和 WebView 不会出示证书，也不会签 proof。
- App Attest（iOS）和 Key Attestation（Android），与会话绑定（`BK-B8`）。
- 通过 AuthenticationServices 和 Credential Manager 使用 passkey。

Expo 只能用 development build 或 prebuild。缺少原生模块时，每次调用都以 `nativeModuleMissing` 失败，不会回退到 `fetch`。

## 原生配置（允许的源在这里设置）

iOS，在 `AppDelegate` 中：

```swift
import PossessioBridge
PossessioModule.configure(PossessioBridge(configuration: try PossessioBridgeConfiguration(
    allowedOrigins: ["https://api.example.com"],
    sessionKeys: KeychainSessionKeys(service: "com.example.app.dpop"),
    mtlsNamespace: "com.example.app.mtls",
    attestor: AppAttestAttestor())))
```

Android，在 `MainApplication.onCreate` 中：

```kotlin
PossessioModule.bridge = PossessioAndroid.bridge(this, listOf("https://api.example.com"), "com.example.app") { currentActivity() }
```

在桥只存在于本地 Maven 仓库期间，应用的 Gradle 需要在 `allprojects.repositories` 中加入 `mavenLocal()`，并使用 `compileSdk` 37（`okhttp-android` 要求）。要连接使用自有根证书的测试服务器，只在应用的 **debug** 构建中使用 `network_security_config`，绝不放进 SDK。

## 用法

```ts
import { Possessio } from "@possessio/react-native";

const { jkt } = await Possessio.startSession();   // 登录时：把 jkt 作为 dpop_jkt 发送
const res = await Possessio.fetch("https://api.example.com/v1/accounts", { accessToken });
const body = await res.json();
```

## 状态

JS 层通过了桥契约用例（`bun test`）。iOS 模块已在模拟器和 iPhone 上运行；Android 模块已在 API 35 和 API 28 模拟器上运行（模拟器没有 StrongBox，因此 `protection` 为 `software`）。iOS pod 通过 `POSSESSIO_SWIFT_PACKAGE_URL` 引入 Swift 包，Android 使用 Maven 上的 `possessio-android-bridge`（发布前为本地仓库）。
