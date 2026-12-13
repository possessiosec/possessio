# 概念

[English](../concepts.md) · [Português (Brasil)](../pt-BR/concepts.md) · [Español](../es/concepts.md) · **简体中文**

> 本文译自英文版。如有出入，以[英文版](../concepts.md)为准。

## 问题所在：bearer 令牌谁拿到都能用

普通的 OAuth 访问令牌是 bearer 令牌。任何人只要拿到它，无论来自日志、代理、备份、设备上的恶意软件还是被攻破的中间环节，都能在它过期前从任何机器上重放。刷新令牌会让这个窗口更长。

发送方约束（sender-constrained）令牌堵住了这个漏洞。授权服务器在令牌中记录合法客户端持有的是哪把密钥。资源服务器随后会拒绝该令牌，除非请求同时证明自己持有这把密钥。被盗的令牌在另一台设备上无法使用，用 `curl` 也不行。

Possessio 实现了这两种标准化方式，并允许分别独立开启。

## 第 1 层：DPoP（RFC 9449）

设备持有一对 EC P-256 密钥，在有硬件时于硬件中生成（Apple 平台上为 Secure Enclave，Android 上为 StrongBox 或 TEE）。私钥无法导出。

对于**每个 HTTP 请求**，客户端都会签名一个简短的 JWT，即 *DPoP 证明*，并放在 `DPoP` 请求头中发送：

```text
Header  {"alg":"ES256","jwk":{"crv":"P-256","kty":"EC","x":"…","y":"…"},"typ":"dpop+jwt"}
Claims  {"ath":"…","htm":"GET","htu":"https://api.example.com/v1/accounts","iat":1764220800,"jti":"…","nonce":"…"}
```

| 声明 | 含义 |
|---|---|
| `jti` | 唯一 ID，每次发送（包括重试）都是新的 |
| `htm` | HTTP 方法，大写 |
| `htu` | 目标 URL，不含查询串和片段，经过规范化（见下文） |
| `iat` | 签发时间（秒），按服务器时钟校正 |
| `ath` | `base64url(SHA-256(访问令牌))`，发送令牌时存在 |
| `nonce` | 服务器为该源发送的最后一个 `DPoP-Nonce`（如有） |

**JWK 指纹**（`jkt`，[RFC 7638](https://www.rfc-editor.org/rfc/rfc7638)）是公钥规范 JSON 的 `base64url(SHA-256)`。当客户端带着证明请求令牌时，授权服务器会在令牌中写入 `cnf.jkt`。此后：

- 请求发送 `Authorization: DPoP <token>`（而不是 `Bearer`）以及一个新证明；
- 资源服务器验证证明的签名，检查 `htm`/`htu` 与请求一致、`iat` 足够新、`jti` 之前未出现过、`ath` 与令牌一致，并且证明密钥的 `jkt` 等于令牌的 `cnf.jkt`。

DPoP 是纯 HTTP 机制。它能原样穿过负载均衡器、WAF 和 API 网关，因此是部署成本最低的一层。

### `htu` 规范化

客户端和服务器必须计算出相同的 `htu`，否则每个请求都会失败。Possessio 在所有地方使用同一条规则（规范中的 `BK-P5`）：协议和主机小写，去掉默认端口（https 为 443，http 为 80），路径保持发送时的原样（不解码，不合并斜杠），空路径变为 `/`，不含查询串和片段。

服务器必须与客户端使用的**公开** URL 比较，而不是与经过代理改写后的内部 URL 比较。参见[服务器要求](server-requirements.md#2-资源服务器或网关)。

### Nonce

服务器可以要求证明中包含由服务器选择的 nonce，从而限制预先计算的证明的有效时间。服务器返回 `401` 和 `WWW-Authenticate: DPoP error="use_dpop_nonce"`（令牌端点则返回 `400 {"error":"use_dpop_nonce"}`），并附带 `DPoP-Nonce` 头。客户端按源（协议 + 主机 + 端口）保存 nonce，并用新证明重试一次。Possessio 会自动完成这一切，并根据任何带 `DPoP-Nonce` 的响应更新已保存的 nonce。

### 时钟校正

设备时钟经常不准。Possessio 读取每个响应的 `Date` 头并维护一个偏移量，使 `iat` 以服务器时间计算。如果服务器以 `invalid_dpop_proof` 拒绝了证明，而 `Date` 头使偏移量变化至少达到阈值（默认 5 秒），客户端会重试一次。

## 第 2 层：基于 mTLS 的证书绑定令牌（RFC 8705）

设备持有第二对密钥（同样位于硬件中），以及由你的设备 CA 签发的短期 X.509 证书。该证书在 TLS 握手中作为客户端证书出示。

将设备与会话绑定的推荐方式在服务器端：设备登记信息记录设备证书和已登记的 DPoP `jkt`，资源服务器在每个请求中同时检查两者（`DeviceBinding.check`）。另外，当令牌通过双向认证连接签发时，授权服务器也可以在令牌中写入 `cnf.x5t#S256 = base64url(SHA-256(DER 证书))`，由资源服务器将其与握手中看到的证书比较。

mTLS 带来了 DPoP 单独无法提供的能力：边缘可以在解析任何 HTTP 之前拒绝未知设备，吊销证书就能在 TLS 层切断一台设备。代价是需要多得多的基础设施：PKI、注册服务，以及能够终止并转发客户端证书的边缘。参见[服务器要求](server-requirements.md)。

## 相互独立的两层，同一套 API

| DPoP | mTLS | 线上表现 | 令牌携带 |
|---|---|---|---|
| 关 | 关 | `Authorization: Bearer`（传统模式） | 无 |
| 开 | 关 | `Authorization: DPoP` + `DPoP` 头 | `cnf.jkt` |
| 关 | 开 | `Authorization: Bearer` + 客户端证书 | `cnf.x5t#S256` |
| 开 | 开 | 两者都有 | `cnf.jkt`；也可选携带 `cnf.x5t#S256`。通过服务器端登记信息绑定设备（推荐） |

**推荐默认配置：** 强制使用 DPoP，在服务器端登记信息中通过已登记的 `jkt` 绑定设备，`cnf.x5t#S256` 作为可选的额外一层。参见[服务器要求](server-requirements.md#推荐模式强制-dpop在服务器上绑定设备)。

同一个客户端对象可以配置可选的 DPoP 部分和可选的 mTLS 部分。你可以先上线 DPoP，之后再加 mTLS，而无需修改调用点。参见[上线方案](rollout.md)。

## 每一层证明什么

DPoP 证明的是对某把密钥的持有。它不能证明应用是正版的、用户本人在场，也不能证明用户确实想执行这项操作。每个问题都有各自的机制：

| 问题 | 由谁回答 | 它回答不了什么 |
|---|---|---|
| **持有**：请求是否由已登记设备的密钥发出？ | 与令牌和设备登记表绑定的 DPoP 证明（以及经 mTLS 出示的设备证书） | 设备是否已被攻击者控制 |
| **完整性**：是否是真实设备上的正版应用？ | 登记时的平台证明（App Attest、Android Key Attestation 和 Play Integrity），由服务器验证。证明密钥不是 DPoP 密钥 | 应用在登记之后做了什么 |
| **在场**：用户此刻是否在场？ | 带用户验证的通行密钥（step-up） | 用户是否读懂了自己批准的内容 |
| **意图**：这是否就是用户批准的那项操作？ | 与操作哈希（方法、路径和声明的字段）绑定的 step-up，由服务器根据即将执行的请求计算 | 未纳入操作哈希的字段 |

**DPoP 不签名请求体。** 证明覆盖方法、URL、时间、唯一标识和访问令牌的哈希，不覆盖请求体。在请求体承载关键决定的路由上（金额、收款账户、新手机号），请把这些字段声明进操作哈希，让 step-up 覆盖它们（[passkey-and-dbsc.md](../../spec/passkey-and-dbsc.md)，BK-W4、BK-W9）。对整条消息的签名（HTTP Message Signatures，RFC 9421，配合 Content-Digest，RFC 9530）目前不属于 Possessio。

**被攻破的应用会成为签名预言机。** 在已 root 或越狱的设备上，或应用被插桩时，攻击者无法复制硬件密钥，但可以让它签名。此时持有只能证明设备，不能证明是本人，也不能证明意图。因此敏感操作需要上述 step-up，并且在登记时检查证明。

## 密钥及其生命周期

| 密钥 | 创建时机 | 销毁时机 | 存放位置 |
|---|---|---|---|
| DPoP 密钥 | 每次登录开始时 | 登出时，或开始新登录时 | Secure Enclave，或 StrongBox/TEE |
| mTLS 密钥 | 每一代证书（注册以及每次续期） | 下一代安装之后、吊销时或更换用户时 | Secure Enclave，或 StrongBox/TEE |

两把密钥从不共用（`BK-K4`）。密钥每次使用时不要求用户认证（`BK-K3`）：生物识别属于应用的登录流程，而不是每一次签名。

每把密钥都通过 `KeyProtection` 报告它实际所在的位置（Apple 上为 `secureEnclave`/`software`，Android 上为 `STRONGBOX`/`TRUSTED_ENVIRONMENT`/`SOFTWARE`）。请把它发送到遥测，并决定如何对待只有软件密钥的设备。

## 一个请求的样子

```mermaid
sequenceDiagram
    participant App as 应用
    participant Lib as Possessio
    participant Edge as 边缘 (TLS)
    participant API as 资源服务器
    App->>Lib: data(for: request, accessToken)
    Lib->>Lib: proof = sign(htm, htu, iat, jti, ath, nonce)
    Lib->>Edge: TLS 握手（启用 mTLS 时带客户端证书）
    Lib->>Edge: Authorization: DPoP token, DPoP: proof
    Edge->>API: 请求 + 转发的客户端证书
    API->>API: 验证证明，检查 cnf.jkt 和设备登记信息（如有还检查 cnf.x5t#S256）
    API-->>Lib: 401 use_dpop_nonce + DPoP-Nonce（有时）
    Lib->>Lib: 保存 nonce，生成新证明（最多重试一次）
    Lib->>Edge: 重试
    API-->>Lib: 200
    Lib-->>App: (data, response)
```

## 库在客户端提供的保证

- 每次发送（包括重试）都得到新的证明和 `jti`（`BK-C1`）。
- 每次调用最多自动重试一次，且仅限 `use_dpop_nonce` 或时钟校正（`BK-C3`）。
- 库从不重试 `invalid_token`；刷新令牌是应用的职责（`BK-C4`）。
- 启用 DPoP 时不跟随重定向，因为证明是为原始 URL 签名的（`BK-C5`）。
- 不可重放的请求体（流、one-shot 请求体）会禁用重试（`BK-C6`）。
- 调用方设置的 `DPoP` 头总是被替换（`BK-C7`）。
- 每次握手都读取 mTLS 身份，因此调用 `resetConnections()` 后会使用续期后的证书（`BK-M1`）。

## 由应用和服务器负责的部分

- 登录、令牌存储和刷新。遇到 `invalid_token` 时采用 single-flight 刷新。
- 应用与设备证明（App Attest、Play Integrity、Android Key Attestation）。库提供证明链和 CSR；验证它们是服务器的职责。
- 设备 PKI 和证书签发。
- 生产环境中的分布式重放缓存。

## 术语表

| 术语 | 含义 |
|---|---|
| 证明（proof） | 放在 `DPoP` 头中发送的已签名 `dpop+jwt` |
| `jkt` | DPoP 公钥的 JWK SHA-256 指纹 |
| `cnf` | 令牌中的确认声明，指明所绑定的密钥或证书 |
| `x5t#S256` | 客户端证书的 SHA-256 指纹，base64url 编码 |
| `ath` | 访问令牌的哈希，把证明绑定到某一个令牌 |
| XFCC | `x-forwarded-client-cert`，许多边缘用来转发客户端证书的请求头 |
| 代（generation） | 一对 mTLS 密钥与证书；续期会创建新的一代 |
| 防降级 | 绑定令牌绝不会被当作普通 bearer 令牌放行 |
| 注册（enrollment） | 在完成设备证明后，签发设备的第一张证书 |
