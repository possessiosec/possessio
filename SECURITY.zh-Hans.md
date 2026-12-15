# 安全策略

[English](SECURITY.md) · [Português (Brasil)](SECURITY.pt-BR.md) · [Español](SECURITY.es.md) · **简体中文**

> 本文译自英文版。如有出入，以[英文版](SECURITY.md)为准。

## 支持的版本

| 版本 | 支持 |
|---|---|
| 0.x | 在最新的次版本上提供安全修复 |

1.0 之前，API 可能在次版本之间发生变化。

## 如何报告

请勿为漏洞提交公开 issue。请以私密方式提交报告：

<!-- security-contact:start (swap this block if the channel changes) -->
**安全联系方式：** [在 GitHub 上私密报告漏洞](https://github.com/possessiosec/possessio/security/advisories/new)（GitHub Security Advisories）。
<!-- security-contact:end -->

请包括：

- 受影响的版本和平台；
- 复现步骤或概念验证；
- 预期影响。

我们会在 5 个工作日内首次答复。协调披露：修复后共同商定披露日期，最长不超过 90 天。

## 范围与保证

Possessio 实现了 DPoP（RFC 9449）和证书绑定令牌（RFC 8705）的客户端部分及服务器端验证。它**不能**替代：

- 应用与设备证明；
- 针对应用逆向工程和 hooking 的防护；
- 签发设备证书的 PKI；
- 授权服务器的会话与刷新策略。

在已 root 或越狱的设备上，软件密钥可能被提取。请在遥测中记录 `KeyProtection`，并为没有硬件密钥的设备制定策略。

## 保护你的设计规则

- 仅支持 ES256。验证器拒绝 `none`、`HS*`、`crit`、含私钥成员的 JWK 以及不在曲线上的点。
- 服务器端使用严格 JSON：拒绝重复成员、过深嵌套以及对象之后的多余数据。
- 证明绝不重复使用：每次发送（包括重试）都生成新的 `jti`。无效证明不会"消耗"该 `jti`。
- 每次调用最多重试一次（`use_dpop_nonce` 或时钟错误）。
- 启用 DPoP 时不跟随重定向：证明是为原始 URL 签名的。
- 防降级：带 `cnf.jkt` 的令牌绝不能以 Bearer 方式通过；带 `cnf.x5t#S256` 的令牌没有对应证书绝不能通过。
- 错误和日志绝不包含证明、令牌或密钥。

另见[安全与威胁模型](docs/zh-Hans/security.md)。
