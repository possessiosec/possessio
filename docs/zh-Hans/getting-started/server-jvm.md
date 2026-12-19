# 快速入门：JVM 集成

[English](../../getting-started/server-jvm.md) · [Português (Brasil)](../../pt-BR/getting-started/server-jvm.md) · [Español](../../es/getting-started/server-jvm.md) · **简体中文**

> 本文译自英文版。如有出入，以[英文版](../../getting-started/server-jvm.md)为准。

`possessio-server` 可在任何运行于 JVM 17+ 的服务、servlet 过滤器、网关插件或 sidecar 中验证 DPoP 证明和令牌绑定。它除 JDK 外没有任何依赖，并且可以安全地并发使用。

下面的步骤**不**解析或验证访问令牌本身。你现有的 JWT 库或令牌内省会提供令牌的 `cnf` 声明；Possessio 负责检查请求是否证明了 `cnf` 所声明的内容。（如需根据 IdP 的 JWKS 验证令牌，请参见 [API 参考](../api/jvm.md#访问令牌与-jwks)中的 `AccessTokenVerifier`。）

## 1. 添加依赖

```kotlin
implementation("dev.possessio:possessio-server:0.1.0")
```

```xml
<dependency>
  <groupId>dev.possessio</groupId>
  <artifactId>possessio-server</artifactId>
  <version>0.1.0</version>
</dependency>
```

## 2. 只创建一次验证器

```java
byte[] nonceSecret = loadSecret("dpop-nonce-secret");            // 32 字节以上的随机值，所有节点相同
StatelessNonceService nonces = new StatelessNonceService(nonceSecret, Duration.ofMinutes(5), Clock.systemUTC());

DPoPProofValidator validator = DPoPProofValidator.builder()
    .replayCache(redisReplayCache)          // 在各节点间共享；见下文
    .nonceVerifier(nonces)
    .requireNonce(true)                     // 可选；见 "Nonce"
    .maxAge(Duration.ofSeconds(60))         // 默认 300 秒
    .clockSkew(Duration.ofSeconds(60))      // 默认 60 秒
    .build();
```

## 3. 验证每个请求

```java
// 1. 令牌：用你自己的库验证签名/有效期，然后读取 cnf。
TokenBinding.Authorization auth = TokenBinding.parseAuthorization(request.getHeader("Authorization"));
Map<String, Object> cnf = verifiedClaims(auth.token()).cnf();     // 可能为 null
String cnfJkt = cnf == null ? null : (String) cnf.get("jkt");

// 2. 公开的 htu，来自受信任的边缘，绝不使用内部 URL。
String htu = PublicHtu.from(trustedForwardedProto, trustedForwardedHost, request.getRequestURI());

// 3. 证明（仅当客户端使用 DPoP 方案或令牌绑定到 DPoP 时）。
ValidatedProof proof = null;
List<String> dpop = Collections.list(request.getHeaders("DPoP"));
if (!dpop.isEmpty() || cnfJkt != null || "dpop".equalsIgnoreCase(auth.scheme())) {
    proof = validator.validate(new DPoPRequest(dpop, request.getMethod(), htu, auth.token(), cnfJkt));
}

// 4. 在边缘出示的证书（mTLS），如有。
String presentedX5t = trustedClientCertificateThumbprint(request);  // 见下文，或为 null

// 5. 防降级：请求必须证明令牌所绑定的内容。
TokenBinding.Result binding = TokenBinding.check(cnf, auth.scheme(),
    proof == null ? null : proof.jkt(), presentedX5t);

// 6. 设备绑定（推荐模式）：证明密钥已登记到该用户的某台有效设备；
//    出示的证书必须是已登记的证书。
DeviceRecord device = DeviceBinding.check(registry.findByJkt(proof == null ? null : proof.jkt()),
    verifiedClaims(auth.token()).subject(), proof == null ? null : proof.jkt(), presentedX5t);
```

`TokenBinding.check` 返回 `BEARER`、`DPOP`、`MTLS` 或 `DPOP_AND_MTLS`。可以用它按路由执行策略，例如"此路由要求 `DPOP` 或更强"。

`DeviceBinding.check` 是推荐模式（强制 DPoP，`cnf.x5t#S256` 可选）中的服务器端设备绑定。登记信息的查询由你实现：按 `jkt`（或证书指纹、设备 ID）建立索引，短时间缓存，吊销时使缓存失效，不可用时拒绝。失败（`UNKNOWN_DEVICE`、`REVOKED`、`USER_MISMATCH`、`KEY_NOT_REGISTERED`、`CERTIFICATE_MISMATCH`）应以 401 或 403 响应，绝不转发给后端。

## 4. 正确地返回错误

```java
} catch (DPoPValidationException e) {
    if (e.useDPoPNonce()) response.setHeader("DPoP-Nonce", nonces.current());
    response.setStatus(401);
    response.setHeader("WWW-Authenticate", e.wwwAuthenticate());   // DPoP error="…", algs="ES384 ES256"
    log.info("dpop_reject reason={}", e.reason());                  // 绝不记录证明或令牌
} catch (TokenBindingException e) {
    response.setStatus(401);
    response.setHeader("WWW-Authenticate", "DPoP error=\"invalid_token\", algs=\"ES256\"");
    log.info("binding_reject reason={}", e.reason());
}
```

在令牌端点上，返回 `400` 和 `e.tokenEndpointBody()`（`{"error":"…"}`），而不是 `WWW-Authenticate`。

在成功的响应中也发送当前 nonce（`DPoP-Nonce: nonces.current()`），让客户端在旧窗口过期前拿到下一个窗口。

## 5. 转发的客户端证书（mTLS）

当边缘终止 TLS 时，它会通过请求头转发客户端证书。对于 Envoy 风格的 `x-forwarded-client-cert`：

```java
List<Xfcc.Element> hops = Xfcc.parse(request.getHeader("x-forwarded-client-cert"));
Xfcc.Element client = hops.get(0);           // 由受信任边缘添加的元素
String presentedX5t = client.hash() != null
    ? client.x5tS256()                        // 来自 Hash 字段（SHA-256 十六进制）
    : CertificateBinding.x5tS256(client.certificateDer().orElseThrow());
Optional<String> deviceId = client.uriWithPrefix("urn:example:device:");
```

如果边缘通过其他请求头转发证书（PEM 或 base64 DER），请先解码，再调用 `CertificateBinding.x5tS256(der)`。

**只**接受来自受信任边缘的该请求头，并确保边缘删除客户端发送的任何副本。参见[服务器要求](../server-requirements.md#5-边缘与-tls-终止)。

## 6. 生产环境中的重放缓存

`InMemoryReplayCache` 适用于单节点和测试。多节点时，请基于共享存储实现 `ReplayCache`。该操作必须是原子的：

```java
ReplayCache redisReplayCache = (jkt, jti, ttl) ->
    "OK".equals(redis.set("dpop:" + jkt + ":" + jti, "1", SetParams.setParams().nx().px(ttl.toMillis())));
```

验证器只有在其他所有检查都通过后才写入 `(jkt, jti)` 对，因此无效证明无法填满缓存，也不会"消耗"合法的 `jti`。它传入的 TTL 为 `maxAge + clockSkew`，这已足够：更早的证明会在 `iat` 检查上失败。

决定缓存不可用时的处理方式。放行会让 DPoP 变成多了几步的 bearer 令牌；请拒绝，或只在低风险路由上降级。

## 7. Nonce

- **不强制**（`requireNonce(false)`，默认）：如果配置了验证器，则检查证明中的 nonce；不带 nonce 的证明只依靠 `iat` 和 `jti` 通过。
- **强制**：每个证明都必须携带有效 nonce。客户端通过 `use_dpop_nonce` 获得 nonce，库会重试一次。更短的窗口和 `maxAge` 会降低预先计算的证明的价值。

`StatelessNonceService` 根据时间窗口的 HMAC 派生 nonce。不保存任何数据；接受当前窗口和上一个窗口。所有节点都需要相同的密钥。

下一步：[API 参考（JVM 集成）](../api/jvm.md)和[服务器要求](../server-requirements.md)。
