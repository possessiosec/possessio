# 现状与路线图

[English](../roadmap.md) · [Português (Brasil)](../pt-BR/roadmap.md) · [Español](../es/roadmap.md) · **简体中文**

> 本文译自英文版。如有出入，以[英文版](../roadmap.md)为准。

本页区分 Possessio **已交付**的内容和**仅有规范**的内容。凡是不在"已实现"一节中的组件，都还没有代码，无论其他页面如何描述它。

> 本译文中的组件表和里程碑表落后于[英文版](../roadmap.md)：要了解哪些功能已经存在、哪些默认启用，请查看英文版。

## 已实现（0.1.0，预发布）

### 库

| 领域 | 已有内容 | 位置 |
|---|---|---|
| Apple 客户端 | Secure Enclave 密钥、DPoP 证明、nonce 与时钟处理、Keychain 中的 mTLS 身份、CSR、`URLSession` 客户端、SPKI 固定、显式的证书日期分类、续期策略、`ReinstallGuard` | `swift/` |
| JVM 与 Android 客户端 | Kotlin 核心、OkHttp 集成（DPoP 拦截器、mTLS `KeyManager`、固定、`DateAwareTrustManager`）、Android Keystore 密钥（先 StrongBox，后 TEE）、续期策略 | `kotlin/` |
| 服务器 | DPoP 证明验证器、防降级（`TokenBinding`）、服务器端设备绑定（`DeviceBinding`）、基于多密钥 JWKS 的访问令牌验证、带 `kid` 的无状态 nonce、XFCC 解析器、`x5t#S256`、路由模式和上下文断言签名器 | `go/server/` (JVM 集成: `java/server/`) |
| 契约套件 | 与语言无关的用例：验证器（62，另有 118 个检查顺序用例）、网关（131）、欺骗（155）、原生桥（15）和控制平面同步（81）、重新注册（33）和虚拟补丁（84），附带运行器 | [`spec/contract/`](../../spec/contract/README.zh-Hans.md) |
| 共享向量 | 由独立实现（WebCrypto + OpenSSL）生成，所有语言共用 | [`spec/vectors/`](../../spec/vectors/vectors.json) |
| 形式化验证 | 库的 Lean 4 模型（43 条定理）和套件的模型（228 条）：模式、上下文断言、设备登记、签名策略、更新、passkey、DBSC、主机传感器、fence、guard 和欺骗；共 269 条定理，没有 `sorry` | [`formal/`](../../formal/README.zh-Hans.md) |

### 采用套件

| 组件 | 已有内容 | 位置 | 尚未完成 |
|---|---|---|---|
| `possessio-gate` | 位于旧版 API 或 Web 应用前的决策服务：BK-E21 顺序、带负责人和有效期的路由模式、防降级、失败即关闭、基于 gRPC 的 Envoy `ext_authz`、HTTP 检查 API、Redis 重放缓存、PostgreSQL 只读侧；参考 Envoy 配置和 A 型实验环境；基于设备登记和 DBSC 会话的防降级、生产配置下基于 mTLS 的 `ext_authz` 与 HTTP 检查监听器、基于 mTLS 的 Redis 和 PostgreSQL、哈希链决策日志、证明模块与决策扩展；通过网关契约以及由形式化模型判定的设备绑定矩阵 | `go/gate/`, `go/cmd/possessio-gate/`、[`deploy/`](../../deploy/) | 运行中重新加载配置、无状态 nonce、step-up 模块、供 Keycloak 使用的 `/v1/device-binding`、SNTP、D 型部署 |
| `possessio-context` | 后端的 `Possessio-Context` 断言验证器 | `go/pcontext/`, `java/context/` (JVM 集成) | — |
| `possessio-pki` | 由中间 CA 签发、不含 IDP 的 CRL，CRL 检查，设备证书配置，两个重叠的中间 CA，带到期告警的清单，step-ca 客户端；已在真实 step-ca 上测试 | `go/pki/` | EJBCA |
| `possessio-enroll` | 设备登记的唯一写入者：绑定 `jkt` 的挑战、CSR、可插拔的证明、续期、暂停、吊销、只追加的审计 | `go/enroll/`、`go/cmd/possessio-enroll/` | Redis 挑战存储（服务目前只能单实例运行）、Play Integrity、来自真实设备的证明证据 |
| `possessio-keycloak` | 证书只能来自边缘的签名断言、`/token` 上的设备绑定客户端策略、未知密钥只得到 `enroll` 范围、签名的吊销 webhook | `java/keycloak/` | Passkey 认证器 |
| `possessio` CLI | `init --profile lab`、`doctor` 被动检查 | `java/cli/` | 发现、nginx 与 Kong 适配器、签名渠道、`upgrade`、离线镜像 |
| `possessio-updater` | 持续更新的决策核心：候选版本准入、带指标门禁的金丝雀、观察期、回滚到 N、N-1 或 N-2 | `java/updater/` | 真实执行器（位于端口之后） |
| `possessio-passkey` | 客户端（Swift、Kotlin）与服务器（网关与 JVM 集成）规则：PKCE、`dpop_jkt`、授权码兑换、操作哈希、一次性挑战、隔离期 | `swift/`、`kotlin/passkey/`、`java/passkey/`、`go/passkey/` | WebAuthn 验证仍由 IdP 完成；网关的升级认证 |
| `possessio-dbsc` | 在服务器端终结 DBSC：一次性注册挑战、只用已注册密钥刷新、短期 `__Host-` cookie | `go/dbsc/` | 网关侧（BK-D10..D42）；草案版本尚未固定 |
| `possessio-guard` | 正向契约、拒绝歧义输入并转发原始字节、只做限制的虚拟补丁、与发布版本绑定、以提案形式学习并自动晋升收紧型提案 | `go/guard/`, `deploy/container/guard.sh`, `java/guard/` | 已安装的网关加载签名契约，默认处于观察模式；其中的虚拟补丁待完成；CEL、multipart、YAML、流程与预算 |
| `possessio-deceive` | 在网关上根据高置信度信号转移、按就绪度切换模式、使用带种子合成数据的隔离区、金丝雀、阶段和成本熔断；默认关闭。被转移的会话可转为 guard 补丁工厂的发现（仅限重复出现的形态，已去除凭据） | `go/deceive/` | 网络隔离清单 |
| `possessio-sensor` | 面向旧版服务器的只读主机传感器：FIM、带脱敏的日志读取、文件 → 路由映射、带记录回退的主机侧指标、签名并链接的信封、签名更新、绕过检测；三种构建层级，最低支持 CentOS 6 | `go/sensor/` | Windows 和真实主机上的 `nft` |
| `possessio-fence` | 可选的特权组件：签名命令、应用前模拟、拒绝锁住网关、确认窗口、按健康状况回滚、规则漂移后重新应用、本地 `clear`；已在真实 `iptables` 1.4.7 上测试 | `go/sensor/cmd/possessio-fence/` | 真实主机上的 `netsh` 和 `nft` |
| 控制平面同步 | 网关通过 mTLS 拉取签名包（组织取自网关证书），按固定的根和本地底线校验（放宽需双方签名，防降级不可关闭），无需重启即应用策略，在磁盘保存最后一个有效包，`nextUpdate` 之后 `enforce` 路由失败关闭并告警；`possessio sync sign`、`verify` 和 `doctor` 检查；包经由 updater 的金丝雀发布 | `go/cpsync/`、`java/cli/`、`java/updater/` | 将注册表增量、CRL 和设备 CA 应用到 Envoy（SDS），控制平面服务器本身 |
| 网关适配器 | 一个只翻译、从不决策的核心；Envoy `ext_authz`（gRPC 和 HTTP）、供 callout 使用的 `/v1/check`、供 nginx 使用的 `/v1/auth-request`、Kong 插件和 HTTP callout；边缘配置由 `possessio edge render` 生成 | `go/adapter/`、`deploy/adapters/`、`java/cli/` | 其他商业网关 |
| 断言密钥 | 接口之后的断言签名密钥：文件（仅限实验室）、AWS KMS、Vault Transit；挂载文件中的机密 | `go/keys/` | PKCS#11（需要 cgo，已拒绝） |
| `possessio-waf` | 作为 Envoy `ext_proc` 服务器、位于网关之前的 Coraza 与 OWASP 核心规则集；从 `monitor` 到 `enforce` 的就绪评估器 | `go/waf/`、`go/cmd/possessio-waf/`、`deploy/waf/` | — |
| 遥测与审计 | 单一版本化事件、允许列表与假名、非阻塞总线、syslog 导出（JSON、CEF、LEEF）、采集器、带签名检查点的哈希链审计记录 | `go/telemetry/`、`go/audit/`、`go/cmd/possessio-telemetry/` | — |
| 质询与风险评分 | 绑定到 DPoP 密钥或对端地址的原生工作量证明质询、短期通行证、来自配置或运行时层的态势；基于边缘信号的风险评分 | `go/challenge/` | 相关决策（S-0032、S-0033）仍记录为提议 |
| `possessio-egress` | 位于网关之后、作为 `ext_proc` 服务器的按账户输出防护：受保护响应中的金丝雀和所有者字段 | `go/egress/`、`go/cmd/possessio-egress/` | 安装中为可选组件，默认关闭；启用后先处于观察模式。发现结果会送往 SIEM |
| 学习路径信号 | 从已放行流量中学习每个操作的前驱；网关仅在 `monitor` 下运行它 | `go/flow/`、`go/cmd/possessio-flow/` | 用于决策 |
| 七层 DoS 限制 | 渲染进 Envoy 配置的 `normal` 和 `paranoia` 配置、漂移检查、态势运行时层、负载实验室 | `go/l7/`、`go/cmd/possessio-l7/` | 高成本路由的共享上限；测量仅来自实验室 |
| 通行密钥重新注册 | 态势、注册与通行密钥端点、会话绑定、关联、自有的 WebAuthn 校验器；已接入网关 | `go/reonboard/` | 决策 S-0018 仍记录为提议 |
| 控制台 | 作为独立进程、读取采集器日志的管理控制台：通行密钥登录、传感器、fence 命令、审计、操作员、SIEM 目的地、态势、拓扑图、代理注册 | `go/console/`、`go/cmd/possessio-console/` | 网关、WAF、防护与参数页面；决策 S-0041 仍记录为提议 |
| 容器交付与加固 | 套件镜像、准备并加固主机的安装器、seccomp 与 AppArmor 配置、按摘要签名的镜像、默认不含 Keycloak 的 Compose 生产配置 | `deploy/container/`、`deploy/hardening/` | 真实主机上的 Podman 与 SELinux、真实硬件上的 amd64 |
| 合规性 | 与测试关联的标准要求目录 | `go/conformance/` | 决策 S-0039 仍记录为提议 |

### SDK 封装层

| 平台 | 已有内容 | 位置 |
|---|---|---|
| React Native | 基于原生桥的 JS 包；密钥和证明永远不会进入 JavaScript | `bindings/react-native/`、`kotlin/bridge/`、`kotlin/android-bridge/`、`swift/Sources/PossessioBridge/` |
| Flutter | 基于同一原生桥的 Dart 包 | `bindings/flutter/` |
| Web | 在浏览器中使用不可导出的 WebCrypto 密钥做 DPoP；没有运行时依赖 | `web/` |

上表每一行都有测试，可用 `swift test`、`./gradlew test`、`go test ./...`（在 `go/`、`go/sensor` 和 `go/passkey` 中）、`bun test`、`flutter test` 或 `bun formal/check.ts` 运行。

## 已有规范，尚未实现

| 条目 | 规范 |
|---|---|
| 其他商业网关适配器（M7） | [edge.md](../../spec/suite/edge.md)、[adapters.md](../../spec/suite/adapters.md) |
| 攻击成本、输出上限、页面插入、主机遏制（S-0034 至 S-0037） | [attack-cost.md](../../spec/suite/attack-cost.md)、[output-ceilings.md](../../spec/suite/output-ceilings.md)、[page-insertion.md](../../spec/suite/page-insertion.md)、[host-containment.md](../../spec/suite/host-containment.md) |
| Guard 的流程与预算（M11） | [guard.md](../../spec/suite/guard.md) |
| Keycloak 的 passkey 认证器和网关的升级认证（BK-I30..I33、BK-W12） | [idp.md](../../spec/suite/idp.md)、[passkey-and-dbsc.md](../../spec/passkey-and-dbsc.md) |

## 已计划，尚无规范

以下条目依赖尚不存在的部分。和其他内容一样，每一项在写任何代码之前都要先有规范、威胁和测试。

| 条目 | 依赖 |
|---|---|
| 受保护应用的组件清单（SBOM），即客户自己的后端和应用，采用 CycloneDX 或 SPDX 格式，与已知漏洞比对，使 guard 能为受影响的路由提出虚拟补丁 | 控制平面的中央服务器和托管控制台，二者属于商业服务（[S-0008](../../spec/suite/adr/S-0008-open-core-boundary.md)）。由此产生的任何补丁仍是开放代码中的 guard 提议，适用同样的人工签名规则 |
| 欺骗反情报：隔离区为每个攻击者保持一个前后一致的世界，在隔离区内保留其所做的更改，按照从应用学到的格式和语言作答，并在有人试探其是否为仿制品时通知团队和 SIEM。独立检测器从外部衡量仿制品能否被识别（[示意图](visual-tour.md#欺骗反情报)） | 安装程序加载网关处的引流功能。隔离区的限制不变：不反击，不提供会让攻击者的代理执行任何操作的内容，不含真实数据 |

## 里程碑

带需求 ID 和标准的完整表格见 [spec/suite/roadmap.md](../../spec/suite/roadmap.md)。

| # | 范围 | 状态 |
|---|---|---|
| M0 | 契约扩展到模式、防降级、上下文断言、头部剥离和超时；断言签名器；上下文验证器 | 已实现 |
| M1 | 以 Envoy 为参考代理的 `possessio-gate`；Redis 和 PostgreSQL；`init --profile lab`；`doctor` 被动检查；加固镜像 | 网关已实现并通过网关契约；已实现 KMS 签名；运行中重新加载配置、SNTP 和 D 型部署待完成 |
| M2 | `possessio-enroll`、设备登记与审计；基于 step-ca 的 `possessio-pki` | 已实现，含 HTTP 服务、PostgreSQL 登记以及 App Attest 和 Key Attestation 验证器；尚缺真实设备的证明证据 |
| M3 | `possessio-keycloak` 扩展 | 已实现；passkey 认证器已有规范 |
| M4 | 向导与发现；nginx 和 Kong；更多布局；`doctor --probe`；签名渠道、锁文件、`upgrade`、镜像 | CLI 核心已实现；其余已有规范 |
| M5 | `possessio-passkey` | 模块规则已实现（Swift、Kotlin、网关与 JVM 集成） |
| M6 | 位于旧版 Web 应用前的 `possessio-dbsc` | 服务器模块已实现；网关侧已有规范 |
| M7 | 商业 API 网关适配器；开放的控制平面同步 | 控制平面同步已实现（网关、CLI 和 updater）；Envoy、nginx、Kong 和 HTTP callout 适配器已实现；其他商业适配器已有规范 |
| M8 | `possessio-updater` | 决策核心已实现 |
| M9 | `possessio-deceive`（可选） | 已用 Go 实现，默认关闭 |
| M10 | `possessio-guard` 契约与虚拟补丁（可选） | 已实现；CEL、multipart 和 YAML 待完成 |
| M11 | Guard 的流程与预算 | 已有规范 |
| M12 | `possessio-sensor`（可选） | 已实现 |
| M13 | `possessio-fence`（可选） | 已实现 |
| M15 | 遥测、审计记录与通过 syslog 导出到 SIEM（S-0019 提议中） | 已在 `feat/telemetry` 实现，尚未合并 |

```mermaid
flowchart LR
    M0 --> M1
    M1 --> M2
    M1 --> M3
    M2 --> M4
    M3 --> M4
    M3 --> M5
    M4 --> M6
    M5 --> M6
    M4 --> M7
    M4 --> M8
    M4 --> M9
    M7 --> M10
    M10 --> M11
    M10 --> M12
    M12 --> M13
    M6 --> R["套件 1.0"]
    M7 --> R
    M8 --> R
```

套件路线图中的工作量和日期只是相对估算，并非承诺。

## 适用于所有计划内容的原则

- **只有一个实现。** 每项安全决策都由通过开放契约的 `possessio-server` 代码做出。适配器只负责转换，从不做决策。
- **默认拒绝。** 默认是 `enforce`；`monitor` 需要按路由显式开启，并且会过期。
- **处处防降级。** 已绑定的令牌或会话在任何模式或阶段都不会在没有证明的情况下被接受。
- **后端不需要改动。** 它收到的是同样的请求，外加一个可验证的上下文断言。
- **封装而不是重新发明。** 使用 Envoy、nginx、Kong、Keycloak、step-ca 和 EJBCA，不引入新的密码学。
- **安全从不收费。** 全部代码开源（服务端 AGPL-3.0，客户端 SDK Apache-2.0）；付费的是服务，许可证过期或缺失绝不会削弱防护（ADR [S-0049](../../spec/suite/adr/S-0049-agpl-and-activation.md)）。

## 已有规范的条目如何变为已实现

1. 先写契约用例和测试向量，再写会失败的测试，然后写代码（参见[贡献指南](../../CONTRIBUTING.zh-Hans.md)）。
2. 它所覆盖的威胁（[套件威胁模型](../../spec/suite/threat-model.md)中的 `ST-nn`）每项都有一个测试。
3. 如果该规则在形式化模型中，同步更新模型和证明。
4. 本页将该条目移到"已实现"一节，四种语言一起更新。
