# 贡献指南

[English](CONTRIBUTING.md) · [Português (Brasil)](CONTRIBUTING.pt-BR.md) · [Español](CONTRIBUTING.es.md) · **简体中文**

> 本文译自英文版。如有出入，以[英文版](CONTRIBUTING.md)为准。

感谢你的帮助。Possessio 是对安全敏感的代码，分布在三种语言中，因此流程比一般项目更严格。简而言之：规范优先、测试优先、三种实现同步推进，不包含任何特定公司的内容。

## 原则

1. **规范优先。** 行为变更从 [`spec/README.md`](spec/README.md) 开始；如果可行，同时在 `spec/vectors/` 中新增测试向量。
2. **测试优先（TDD）。** 先写测试，看它失败，再实现。提交历史中可以看到成对的 `test:` / `feat:` 提交。
3. **各实现同步推进。** 格式规则（`htu`、`ath`、`jkt`、CSR）在同一次变更中于 Swift、Kotlin、服务器端（`go/`）和 JVM 集成中一起修改，并基于同一个测试向量。
4. **代码、示例、测试或提交中不得包含任何特定公司或客户的信息**：不得出现主机名、名称、标识符、URN 或网络拓扑。请使用 `example.com` 和 `urn:example:`。
5. **`core`、`server` 和 Swift 包中不引入运行时依赖**，除非该决定记录在 CHANGELOG 中。
6. **形式化模型保持同步。** 如果 `formal/` 覆盖的规则发生变化，请同时更新模型和证明；`bun formal/check.ts` 必须通过。
7. **多语言文档。** 英文为源版本，并以英文为准。修改英文页面时，须在同一次变更中更新其 pt-BR 版本。西班牙语（`*.es.md`、`docs/es/`）和简体中文（`*.zh-Hans.md`、`docs/zh-Hans/`）版本尽可能在同一次变更中更新；否则请在 CHANGELOG 中记录待更新的页面。

## 贡献的许可 (DCO)

服务端采用 AGPL-3.0-only，客户端 SDK（`swift/`、`Package.swift`、`kotlin/`、`web/`、`bindings/`）采用 Apache 2.0，版权归 Under Protection Consultoria em Informática LTDA（"Under Protection"）所有；见 [LICENSING.md](LICENSING.md)。所有贡献均以其所修改的文件或目录的许可证接受（入站即出站；Apache 2.0 第 5 条），并需要遵守 [Developer Certificate of Origin 1.1](https://developercertificate.org/)：在提交上签名即表示你有权依据该许可证提交这段代码。

```bash
git commit -s   # 添加 "Signed-off-by: 姓名 <email>"
```

不接受没有 `Signed-off-by` 的提交。第三方代码只接受同时与 Apache 2.0 和 AGPL-3.0 兼容的许可证（Apache 2.0、MIT、BSD、ISC 等），并在许可证要求时记录到 `NOTICE` 中。新文件以如下文件头开始（客户端 SDK 路径中使用 `Apache-2.0` 代替 `AGPL-3.0-only`）：

```
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
```

使用对应语言的注释语法（Swift、Kotlin、Go 和 JVM 集成用 `//`，Lean 用 `--`）。

## 仓库结构

| 路径 | 内容 |
|---|---|
| `spec/` | 规范、共享测试向量和服务器契约测试（唯一可信来源） |
| `swift/` | Swift 包 `Possessio` 的源码和测试（清单文件在根目录 `Package.swift`） |
| `kotlin/core`、`kotlin/okhttp`、`kotlin/android` | Kotlin 模块 |
| `go/` | 服务器端：验证器、网关和套件模块（[`go/README.md`](go/README.md)） |
| `java/` | JVM 集成：验证库、`possessio-context`、Keycloak，以及 CLI、updater 和 guard 编写工具 |
| `formal/` | Lean 4 模型与证明 |
| `tools/vectors/`、`tools/contract/` | 测试向量和契约生成器（WebCrypto + OpenSSL，独立于各个库） |
| `docs/` | 文档（翻译位于 `docs/pt-BR/`、`docs/es/`、`docs/zh-Hans/`）；`docs/brand/` 存放标志 |

## 环境

- Xcode 26+（Swift 6，语言模式 6，严格并发）
- Go（版本见 `tools/ci/versions.env`），用于服务器端
- JDK 17，用于 Android 客户端和 JVM 集成
- Android SDK（可选：没有它时 Android 模块不参与构建）
- Bun（测试向量、契约和形式化检查）
- 通过 `elan` 安装的 Lean 4（仅在修改 `formal/` 时需要）

```bash
swift test
./gradlew test
./gradlew :possessio-android:assembleRelease
./gradlew :possessio-android:connectedDebugAndroidTest   # 模拟器或真机
bun formal/check.ts
```

## 测试向量

`bun tools/vectors/generate.ts` 会在保留密钥的情况下重新生成 `spec/vectors/vectors.json`；`--rotate` 会生成新密钥。测试向量来自 WebCrypto 和 OpenSSL，绝不来自这些库本身。切勿手动编辑 `vectors.json`。

## 提交与版本

- [Conventional Commits](https://www.conventionalcommits.org/)（`feat:`、`fix:`、`test:`、`docs:`、`chore:`），作用域为 `swift`、`jvm`、`server`、`android`、`spec`、`formal`。
- [语义化版本](https://semver.org/)。所有可见变更都记录在 `CHANGELOG.md` 的 *Unreleased* 部分。1.0 之前，次版本可能破坏 API。
- 社区行为准则遵循 [Contributor Covenant 2.1](https://www.contributor-covenant.org/version/2/1/code_of_conduct/)。

## 安全问题

请勿为漏洞提交公开的 issue 或 pull request。请按照 [SECURITY.zh-Hans.md](SECURITY.zh-Hans.md) 处理。

## 发布

CI 只有一个入口 `tools/ci/ci.sh`（[docs/ci.md](docs/ci.md)，[S-0020](spec/suite/adr/S-0020-ci-merge-gate.md)）：git 钩子、本地合并队列和 `.github/workflows/` 运行相同的 lane。先运行一次 `tools/ci/ci.sh hooks install`，每个分支最后运行 `tools/ci/ci.sh merge-check <分支>`。`main` 只接受来自队列的合并。在仓库配置远程地址之前，forge 上的工作流不会运行。

**Maven Central**（插件 `com.vanniktech.maven.publish`）：

1. 在 Central Portal 中验证 `GROUP`（位于 `gradle.properties`）的命名空间。`dev.possessio` 需要拥有 `possessio.dev` 域名（2026-11-27 时尚无 DNS；请向注册商确认）。`io.github.possessio` 不可用：GitHub 上的 `Possessio` 账号属于他人。替代方案：`io.github.<你的用户名>`。
2. 在 `POM_URL` 和 `POM_SCM_*` 中填写真实的仓库地址。
3. 凭据和签名密钥放在**仓库之外**，即 `~/.gradle/gradle.properties` 或环境变量中：`mavenCentralUsername`、`mavenCentralPassword`、`signingInMemoryKey`、`signingInMemoryKeyPassword`（或 `ORG_GRADLE_PROJECT_*`）。
4. 将 `VERSION_NAME` 去掉 `-SNAPSHOT`，然后执行 `./gradlew publishToMavenCentral`。

**Swift Package Manager**：在与 Maven 发布相同的提交上打 `vX.Y.Z` 标签。

## Pull request 检查清单

- [ ] 规范已更新（如果规则可测试，也新增了测试向量）。
- [ ] 测试先写，现在全部通过：`swift test`、`./gradlew test`。
- [ ] 如果有 SDK，Android 模块能够编译。
- [ ] 如果变更涉及已建模的规则，`bun formal/check.ts` 通过。
- [ ] CHANGELOG 的 *Unreleased* 中有对应条目。
- [ ] 文档已以英文和 pt-BR 更新（es 和 zh-Hans 也已更新，或已登记为待更新）。
- [ ] diff 和提交信息中没有任何公司或客户数据。
- [ ] 新文件带有许可证文件头；提交已签名。
