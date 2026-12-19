# API 参考：JVM 集成（`possessio-server`）

[English](../../api/jvm.md) · [Português (Brasil)](../../pt-BR/api/jvm.md) · [Español](../../es/api/jvm.md) · **简体中文**

> 本文译自英文版。如有出入，以[英文版](../../api/jvm.md)为准。

包 `dev.possessio.server`。JVM 17，无依赖。异常只携带原因，从不包含证明或令牌。

## `DPoPProofValidator`

按照 [`spec/README.zh-Hans.md` 第 6 节](../../../spec/README.zh-Hans.md#6-服务器端验证)的顺序验证 DPoP 证明。仅支持 ES256。线程安全。

| 成员 | 说明 |
|---|---|
| `static builder()` | |
| `validate(DPoPRequest) throws DPoPValidationException → ValidatedProof` | 执行所有检查；只有全部通过时才把 `(jkt, jti)` 记录到重放缓存 |
| `static ath(String accessToken)` | `base64url(SHA-256(token))` |
| `MAX_PROOF_LENGTH = 8192` | 可接受的最大请求头长度 |

### `DPoPProofValidator.Builder`

| 方法 | 默认值 | 说明 |
|---|---|---|
| `clock(Clock)` | `Clock.systemUTC()` | |
| `maxAge(Duration)` | 300 秒 | 可接受的最早 `iat`。强制 nonce 时通常 60 秒就够 |
| `clockSkew(Duration)` | 60 秒 | 对未来 `iat` 的容差 |
| `replayCache(ReplayCache)` | `InMemoryReplayCache` | 多节点时使用共享缓存 |
| `nonceVerifier(NonceVerifier)` | 无 | 存在 nonce 时进行检查 |
| `requireNonce(boolean)` | `false` | 每个证明都必须携带有效 nonce。需要配置验证器 |

### 检查顺序

| # | 检查 | 失败原因 |
|---|---|---|
| 1 | 恰好一个 `DPoP` 头，不含逗号，最大 8 KiB | `MISSING`、`MULTIPLE`、`MALFORMED` |
| 2 | 三段 base64url，头部和载荷为严格 JSON，不含 `crit` | `MALFORMED` |
| 3 | `typ` = `dpop+jwt`，`alg` = `ES256` | `TYP`、`ALG` |
| 4 | 公开的 P-256 `jwk`，不含 `d`，坐标为 32 字节，点在曲线上；签名有效 | `JWK`、`SIGNATURE` |
| 5 | `htm` 等于请求方法；`htu` 在规范化后等于期望的公开 URL | `HTM`、`HTU` |
| 6 | 整数 `iat` 位于 `[now − maxAge, now + clockSkew]` 内 | `IAT` |
| 7 | 要求 nonce 时，或存在 nonce 且配置了验证器时，nonce 有效 | `NONCE` |
| 8 | `jti` 长度为 8 到 128 个字符 | `MALFORMED` |
| 9 | `ath` 与令牌一致；`jkt` 与 `cnf.jkt` 一致 | `ATH`、`JKT_MISMATCH` |
| 10 | `(jkt, jti)` 在 `maxAge + clockSkew` 内未出现过 | `JTI` |

## `DPoPRequest`（record）

`DPoPRequest(List<String> dpopHeaders, String method, String htu, String accessToken, String expectedJkt)`

| 字段 | 说明 |
|---|---|
| `dpopHeaders` | 收到的**所有** `DPoP` 头的值，用于检测重复 |
| `method` | HTTP 方法 |
| `htu` | 调用的公开 URL（参见 `PublicHtu`） |
| `accessToken` | 来自 `Authorization: DPoP` 的令牌；在令牌端点上为 `null` |
| `expectedJkt` | 令牌的 `cnf.jkt`，或 `null` |

## `ValidatedProof`（record）

`jkt`、`jti`、`issuedAt`、`nonce`。可以记录 `jkt`；绝不记录证明或令牌。

## `DPoPValidationException`

| 成员 | 说明 |
|---|---|
| `reason()` | `MISSING`、`MULTIPLE`、`MALFORMED`、`TYP`、`ALG`、`JWK`、`SIGNATURE`、`HTM`、`HTU`、`IAT`、`NONCE`、`JTI`、`ATH`、`JKT_MISMATCH`。用于拒绝指标 |
| `errorCode()` | `NONCE` 对应 `use_dpop_nonce`，`MISSING` 对应 `invalid_token`，其余为 `invalid_dpop_proof` |
| `useDPoPNonce()` | `NONCE` 时为 `true`：发送新的 `DPoP-Nonce` |
| `wwwAuthenticate()` | `DPoP error="…", algs="ES384 ES256"`，用于 401 响应 |
| `tokenEndpointBody()` | `{"error":"…"}`，用于令牌端点的 400 响应 |

## `TokenBinding`

| 成员 | 说明 |
|---|---|
| `parseAuthorization(String header) → Authorization(scheme, token)` | 缺少方案或令牌时抛出 `IllegalArgumentException` |
| `check(Map<String,Object> cnf, String scheme, String proofJkt, String presentedX5t) throws TokenBindingException → Result` | 防降级（`BK-S1`）：`cnf.jkt` 要求 `DPoP` 方案和该密钥的证明；`cnf.x5t#S256` 要求相同的证书 |
| `Result` | `BEARER`、`DPOP`、`MTLS`、`DPOP_AND_MTLS` |

### `TokenBindingException`

`reason()`：`DOWNGRADE`（绑定令牌以 Bearer 发送）、`MISSING_PROOF`、`JKT_MISMATCH`、`MISSING_CERTIFICATE`、`CERTIFICATE_MISMATCH`。响应 401 `invalid_token`。

## `DeviceBinding` 与 `DeviceRecord`

服务器端设备绑定（`BK-S5`），即推荐模式：强制 DPoP，`cnf.x5t#S256` 可选。

| 成员 | 说明 |
|---|---|
| `record DeviceRecord(String deviceId, String subject, Set<String> registeredJkts, Optional<String> certificateX5t, boolean active)` | 登记条目，只能由注册服务写入 |
| `static DeviceRecord check(Optional<DeviceRecord> device, String tokenSubject, String proofJkt, String presentedX5t) throws DeviceBindingException` | 同一 subject 的有效设备，且证明密钥已为其登记；出示的证书必须等于 `certificateX5t` |

`DeviceBindingException.reason()`：`UNKNOWN_DEVICE`、`REVOKED`、`USER_MISMATCH`、`KEY_NOT_REGISTERED`（没有证明，或密钥未登记）、`CERTIFICATE_MISMATCH`。

## `PublicHtu`

| 成员 | 说明 |
|---|---|
| `normalize(String url)` | 与客户端相同的规则（`BK-P5`） |
| `from(String scheme, String hostPort, String rawPath)` | 根据边缘的可信值（例如 `X-Forwarded-Proto`、`X-Forwarded-Host`）和原始请求路径构造公开的 `htu`。拒绝 `@` 和格式错误的主机；丢弃查询串和片段 |

## Nonce

| 类型 | 说明 |
|---|---|
| `NonceVerifier` | `boolean isValid(String nonce)` |
| `NonceKey(String kid, byte[] secret)` | HMAC 密钥，其标识随 nonce 一起传递。`kid`：1 到 16 个 `[A-Za-z0-9_-]` 字符；密钥至少 32 字节，所有节点相同 |
| `StatelessNonceService(List<NonceKey> keys, Duration window, Clock clock)` | nonce 格式为 `<kid>.<窗口>.<HMAC>`。第一把密钥负责签发（`current()`、`currentKid()`），所有密钥都可验证；接受当前窗口和上一个窗口。`StatelessNonceService(byte[] secret, …)` 仍然可用，kid 为 `k0` |

**轮换 HMAC 密钥**（`BK-S6`）而不影响已持有 nonce 的客户端：先在所有节点部署 `[新, 旧]`，等待至少两个窗口，再部署 `[新]`。

## 访问令牌与 JWKS

| 类型 | 说明 |
|---|---|
| `JwksSource` | `String fetch() throws IOException`：你的 HTTP 客户端，设置较短的超时 |
| `JwksKeyResolver(JwksSource, Duration minRefetchInterval, [Duration refreshInterval, [Duration maxStaleness,]] Clock)` | `resolve(kid, alg)`、`invalidate()`。每个集合可含多把密钥（RS256 ≥ 2048 位、ES256），忽略 `use=enc`；没有密钥绝不接受（`BK-S7`）。每次成功获取都会替换整个集合，并且每隔 `refreshInterval`（默认 5 分钟）重新获取一次：IdP 移除的密钥会在该时间内停止验证。未知 `kid` 在每个 `minRefetchInterval` 内最多触发一次额外获取。获取失败时保留已知密钥，并且每个 `minRefetchInterval` 最多重试一次；超过 `maxStaleness`（默认 1 小时）没有成功获取时，拒绝所有密钥（失败即关闭）。`invalidate()` 在下一次调用时强制获取，例如收到 IdP 轮换通知时 |

| `AccessTokenVerifier.builder().keys(r).issuer(…).audience(…).clock(…).clockSkew(…)` | `verify(jwt)` → `VerifiedToken`（`claims()`、`subject()`、`cnf()`）：签名、`exp`、`nbf`、`iss`、`aud` |
| `TokenVerificationException.reason()` | `MALFORMED`、`ALG`、`UNKNOWN_KEY`、`SIGNATURE`、`EXPIRED`、`NOT_YET_VALID`、`ISSUER`、`AUDIENCE`。响应 401 `invalid_token` |

## 契约测试套件

`dev.possessio.server.contract`：`ContractSuite.run(json, Adapter)`、`Adapter`、`PossessioAdapter`、`ContractAdapterMain`（JSON lines 命令行）。用例和协议见 [`spec/contract/`](../../../spec/contract/README.zh-Hans.md)。封装 Possessio 的网关插件必须通过相同的用例（`BK-S8`）。

## 重放缓存

| 类型 | 说明 |
|---|---|
| `ReplayCache` | `boolean firstSeen(String jkt, String jti, Duration ttl)`：记录该对，如果是新的则返回 `true`。**必须是原子的**（例如 Redis 的 `SET NX PX`） |
| `InMemoryReplayCache()` / `(Clock)` | 单节点和测试使用。条目超过 100 000 时清理过期条目 |

## 证书

| 类型 | 成员 |
|---|---|
| `CertificateBinding` | `x5tS256(byte[] der)`、`x5tS256FromHex(String hex)` |
| `Xfcc` | `parse(String header) → List<Element>`，Envoy 风格 `By=…;Hash=…;Cert="…";Chain="…";Subject="…";URI=…;DNS=…`，每一跳一个元素 |
| `Xfcc.Element` | `by`、`hash`、`cert`、`chain`、`subject`、`uris`、`dns`；`x5tS256()`、`certificateDer()`、`uriWithPrefix(String)` |

## 工具类

| 类型 | 成员 |
|---|---|
| `Jwk` | `thumbprint(Map<String,Object>)`（适用于 EC、RSA、OKP 的 RFC 7638）、`p256PublicKey(Object)`（严格导入） |
| `Json` | `parseObject(String)`：严格解析器，拒绝重复成员、过深嵌套和多余数据 |
