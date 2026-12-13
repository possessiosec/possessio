# 验证器契约

[English](README.md) · [Português (Brasil)](README.pt-BR.md) · [Español](README.es.md) · **简体中文**

> 本文译自英文版。如有出入，以[英文版](README.md)为准。

`validator-cases.json` 规定了任何服务器端实现的预期行为：
DPoP 证明验证器（[`../README.zh-Hans.md`](../README.zh-Hans.md) 第 6 节）、防降级规则（BK-S1）和
设备绑定（BK-S5）。只有通过全部用例、且拒绝原因相同，实现才算符合契约。

证明由 `tools/contract/generate.ts`（WebCrypto）签名，时钟固定为
`config.now`。使用 `bun tools/contract/generate.ts` 重新生成；切勿手动编辑该 JSON。

## 用例类型

| `kind` | 输入 | 接受时的结果（`value`） |
|---|---|---|
| `validator` | `config`（`now`、`maxAge`、`skew`、`requireNonce`、有效的 `nonces`）和 `steps[].request`（`dpop` = 该请求头的所有值、`method`、公开 `htu`、`accessToken`、`expectedJkt`） | `jkt` |
| `binding` | `input`（`cnf`、`scheme`、`proofJkt`、`presentedX5t`） | `BEARER`、`DPOP`、`MTLS` 或 `DPOP_AND_MTLS` |
| `device` | `input`（`device` 或 `null`、`subject`、`proofJkt`、`presentedX5t`） | `deviceId` |

同一个 `validator` 用例中的各步骤共享同一个验证器（同一个重放缓存）；每个用例
都从干净状态开始。拒绝使用规范中的原因名称：`MISSING`、`MULTIPLE`、`MALFORMED`、
`TYP`、`ALG`、`JWK`、`SIGNATURE`、`HTM`、`HTU`、`IAT`、`NONCE`、`JTI`、`ATH`、`JKT_MISMATCH`；
`DOWNGRADE`、`MISSING_PROOF`、`MISSING_CERTIFICATE`、`CERTIFICATE_MISMATCH`；`UNKNOWN_DEVICE`、`REVOKED`、
`USER_MISMATCH`、`KEY_NOT_REGISTERED`。

## 如何运行

**JVM**（例如运行于 JVM 的网关插件）：在你的代码之上实现 `dev.possessio.server.contract.Adapter`，
然后调用 `ContractSuite.run(json, adapter)`；`report.failures()` 必须为空。
`PossessioAdapter` 是参考实现。

**任意语言**：编写一个命令行适配器，从 stdin 每行读取一个 JSON 用例，
并在 stdout 上为每个用例输出一行：

```json
{"id":"replay","outcomes":[{"ok":true,"value":"<jkt>","reason":null},{"ok":false,"value":null,"reason":"JTI"}]}
```

然后运行与语言无关的运行器：

```bash
bun tools/contract/run.ts -- <适配器命令>
# 参考实现，即 Possessio 本身：
bun tools/contract/run.ts -- java -cp java/server/build/libs/possessio-server.jar dev.possessio.server.contract.ContractAdapterMain
# 只运行一种用例：
CONTRACT_KINDS=validator bun tools/contract/run.ts -- <命令>
```

全部一致时运行器以 0 退出，存在差异时以 1 退出（逐个列出用例），适配器失败时以 2 退出。
