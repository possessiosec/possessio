# @possessio/web

[English](README.md) · [Português (Brasil)](README.pt-BR.md) · [Español](README.es.md) · **简体中文**

面向浏览器的 DPoP（RFC 9449），使用 JavaScript 无法导出的 WebCrypto 密钥。规则见 [`spec/bindings.zh-Hans.md` §3](../spec/bindings.zh-Hans.md)（`BK-B20..B29`）。

## 能保证什么，不能保证什么

| | |
|---|---|
| 每个请求一个 DPoP proof、按源保存 nonce、最多重试一次、不跟随重定向 | 是，与其他 SDK 和服务器使用相同向量 |
| 页面脚本无法读取的密钥（`extractable: false`，保存在 IndexedDB） | 是 |
| 硬件中的密钥 | **否。** 浏览器把它保存在用户配置中，通常为软件形式。`protection` 为 `browser`。 |
| 使用设备密钥的 mTLS | **否。** 网页做不到。 |
| 应用或设备证明 | **否。** |
| 会话与计算机绑定 | 通过 **DBSC**，由浏览器自身完成；服务器端是 `possessio-dbsc` 和 gate。 |
| Passkey | 基于 WebAuthn 的辅助函数（`passkeyRegister`、`passkeyAuthenticate`）。 |

Web 的 `jkt` 把令牌绑定到浏览器会话；它绝不登记设备。

## 用法

```ts
import { PossessioWebClient, WebSession } from "@possessio/web";

const session = new WebSession();                 // IndexedDB
const { jkt } = await session.startSession();     // 登录时：把 jkt 作为 dpop_jkt 发送
const api = new PossessioWebClient({ allowedOrigins: ["https://api.example.com"], session });

const res = await api.fetch("https://api.example.com/v1/accounts", { accessToken });
await session.endSession();                       // 退出登录时
```

跨源 API 必须在 CORS 中允许 `DPoP` 和 `Authorization` 请求头，并暴露 `DPoP-Nonce`、`WWW-Authenticate` 和 `Date`。

如果浏览器清除了存储，`fetch` 会以 `keyLost` 失败：请引导用户重新登录。绝不要用新密钥继续使用旧令牌。

## 测试

`bun test` 运行 `spec/vectors` 中的向量。`bun run test:browser` 在真实 Chromium（Playwright）中检查密钥在刷新后仍在、无法导出，且签出的 proof 能通过验证。
