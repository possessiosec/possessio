# Possessio 规范

[English](README.md) · [Português (Brasil)](README.pt-BR.md) · [Español](README.es.md) · **简体中文**

> 本文译自英文版。如有出入，以[英文版](README.md)为准。

客户端（Swift、Kotlin）和服务器（Go，以及 JVM 集成库）以完全相同方式执行的规则。只要可行，每条规则都在
[`vectors/vectors.json`](vectors/vectors.json) 中有对应的测试向量。依据：RFC 9449、RFC 8705、RFC 7638、RFC 7515、RFC 2986。

## 1. 密钥

- **BK-K1** EC P-256，ES256。DPoP 和 mTLS 密钥不支持其他算法（DBSC 模块对浏览器密钥另外接受 RS256，见 BK-D6）。
- **BK-K2** 不可导出，并在有硬件时存放于硬件中（Secure Enclave；StrongBox，其次 TEE）。实际获得的保护级别会公开（`KeyProtection`）。
- **BK-K3** 每次使用密钥时不要求用户认证。
- **BK-K4** 每个登录会话一把 DPoP 密钥。每一代证书一把 mTLS 密钥。两者互不复用。

## 2. JWK 与指纹

- **BK-J1** 头部中的 `jwk` 仅包含 `kty`、`crv`、`x`、`y`。
- **BK-J2** `x` 和 `y` 始终为 32 字节，保留前导零（向量 `leadingZeroX`、`leadingZeroY`）。
- **BK-J3** `jkt` = base64url(SHA-256(`{"crv":"P-256","kty":"EC","x":"…","y":"…"}`))，RFC 7638（向量 `thumbprints`、`rfc7638`）。

## 3. 证明

- **BK-P1** 头部 `typ` = `dpop+jwt`，`alg` = `ES256`。
- **BK-P2** 声明：`jti`（每次发送新的 UUID v4）、`htm`（大写）、`htu`、`iat`（秒，经校正的时钟）、有访问令牌时带 `ath`、服务器发送过 nonce 时带 `nonce`。
- **BK-P3** 64 字节的 JOSE R ‖ S 签名；DER 需转换（向量 `der`）。
- **BK-P4** `ath` = base64url(SHA-256(ASCII 编码的令牌))（向量 `ath`）。
- **BK-P5** `htu`：协议和主机小写；省略默认端口（443/80）；带前导零（`:0443`、`:08443`）或超出 1–65535 的端口被拒绝，绝不规范化；路径保持发送时的原样，不解码、不规范化斜杠；空路径变为 `/`；不含查询串和片段；以点结尾的主机（`api.example.com.`）被拒绝，绝不规范化（向量 `htu` 和 `htuInvalid`）。

## 4. HTTP 客户端

- **BK-C1** 每次发送（包括重试）都携带新的证明。
- **BK-C2** nonce 按源（协议 + 主机 + 端口）保存，任何带 `DPoP-Nonce` 的响应都会更新它。
- **BK-C3** 每次调用最多重试一次：`use_dpop_nonce`（401 带 `WWW-Authenticate: DPoP error=…`，或 400 带 JSON 正文），或者响应的 `Date` 使时钟偏移超过阈值（默认 5 秒）时的 `invalid_dpop_proof`。
- **BK-C4** 库不会重试 `invalid_token` 及其他错误。
- **BK-C5** 启用 DPoP 时不跟随重定向。
- **BK-C6** 不可重放的请求体（流、one-shot）会禁用重试。
- **BK-C7** 启用 DPoP 时为 `Authorization: DPoP <token>`；未启用时为 `Bearer`。调用方设置的 `DPoP` 头总是被替换。
- **BK-C8** 按主机进行 SPKI 固定，每个主机至少 2 个 pin（当前密钥和一把离线备用密钥）。失败时产生带主机名的类型化错误（`PossessioError.pinning`、`PinningFailureException`），与网络错误区分开。
- **BK-C9** 公开服务器时钟偏移。由证书日期导致的 TLS 失败会转为类型化的设备时钟错误（`deviceClockSuspect`、`DeviceClockException`）；应用不会因此删除身份或要求重新登录。分类是显式进行的，用证书链日期对照设备时钟，并且优先于"证书不受信任"：使用自定义固定时，iOS 只返回 `-999 cancelled`，Android 只返回 "trust anchor not found"。

## 5. mTLS

- **BK-M1** 每次握手都读取身份；替换身份并调用 `resetConnections` 后，下一个连接使用新证书。
- **BK-M2** 没有身份时，握手在不带证书的情况下继续；要求 mTLS 的服务器会拒绝。
- **BK-M3** `x5t#S256` = base64url(SHA-256(DER 证书))；从十六进制哈希（XFCC）计算时转换方式相同（向量 `certificate`）。
- **BK-M4** PKCS#10 CSR：subject 为空（或仅有 CN）、P-256 SPKI、属性为空、`ecdsa-with-SHA256`；可通过 `openssl req -verify`。
- **BK-M5** 证书续期：仅从 `renewAfter` 开始；失败之间采用带上限和抖动的指数退避；遵守 429/503 的 `Retry-After`；等待绝不超过 `notAfter`；证书过期后需要重新注册。

## 6. 服务器端验证

按以下顺序执行，括号中为拒绝原因：

1. 恰好一个 DPoP 头，最大 8 KiB（`MISSING`、`MULTIPLE`、`MALFORMED`）；
2. 由三段 base64url 组成的 JWT，头部和载荷为严格 JSON（无重复成员，`\u` 转义必须正好四个十六进制数字），不含 `crit`（`MALFORMED`）；
3. `typ` 和 `alg`（`TYP`、`ALG`）；
4. 公开的 P-256 `jwk`，不含 `d`，32 字节，规范 base64url（无填充，尾比特为零），点在曲线上（`JWK`）；签名（`SIGNATURE`）；
5. `htm` 和 `htu`，比较两个按 BK-P5 规范化后的 URL（`HTM`、`HTU`）；
6. 整数 `iat` 位于 [当前时间 − 最大有效期, 当前时间 + 容差] 之内（`IAT`）；
7. 要求 nonce 时，或存在 nonce 且配置了验证器时，nonce 有效（`NONCE`，响应 `use_dpop_nonce`）；
8. `jti` 长度为 8 到 128 个字符（`MALFORMED`）；
9. `ath` 与收到的令牌一致（`ATH`），且 `jkt` 等于 `cnf.jkt`（`JKT_MISMATCH`），在记录 `jti` 之前检查；
10. 在时间窗口内，该 `jkt` 下的 `jti` 未出现过（`JTI`）。

- **BK-S1** 防降级：`cnf.jkt` 要求使用 DPoP 方案并提供同一密钥的证明；`cnf.x5t#S256` 要求同一证书。在上线的每个阶段都适用。
- **BK-S2** 响应：401 `WWW-Authenticate: DPoP error="invalid_dpop_proof"|"use_dpop_nonce"|"invalid_token", algs="ES384 ES256"`；令牌端点返回 400 `{"error":"…"}`。
- **BK-S3** 期望的 `htu` 是公开 URL，根据配置或受信任边缘设置的请求头重建。
- **BK-S4** 日志记录 `jkt` 和原因；绝不记录证明或令牌。
- **BK-S5** 服务器端设备绑定（推荐模式）：在强制 DPoP 的前提下，证明的 `jkt` 必须已登记到同一 `sub` 的某台有效设备；出示的证书必须是已登记的证书。令牌中的 `cnf.x5t#S256` 是可选的额外一层，存在时仍受 BK-S1 约束。
- **BK-S6** 无状态 nonce 格式为 `<kid>.<窗口>.<HMAC>`；当前密钥负责签发，旧密钥仍可验证，因此轮换不会影响手中已有 nonce 的客户端。
- **BK-S7** 使用含多把密钥的 JWKS 验证访问令牌；未知 `kid` 会触发有频率限制的重新获取；获取失败时保留已知密钥；没有密钥时绝不接受。
- **BK-S8** 每个服务器实现都必须以相同的拒绝原因通过 [`contract/`](contract/README.zh-Hans.md) 中的用例。
