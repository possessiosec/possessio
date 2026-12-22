# 遥测、审计轨迹与 SIEM 导出

[English](../telemetry.md) · [Português (Brasil)](../pt-BR/telemetry.md) · [Español](../es/telemetry.md) · **简体中文**

> 本文译自英文版。如有出入，以[英文版](../telemetry.md)为准。

`possessio-telemetry` 采集套件记录的内容（gate 决策、guard 事件、欺骗审计、Coraza WAF 匹配、传感器和 fence 的结果、Tetragon 运行时告警、控制平面 bundle 变更），将其转换为不含机密的统一事件格式，保存防篡改的审计轨迹，并通过 syslog 发送到你的 SIEM。规则见 [spec/suite/telemetry.md](../../spec/suite/telemetry.md)；决策见 [S-0019](../../spec/suite/adr/S-0019-telemetry-and-siem-export.md)。

## 会发送什么，绝不发送什么

每个事件都遵循模式 [`possessio.telemetry/1`](../../spec/suite/telemetry-event.v1.schema.json)：id、时间、租户、来源、类型、严重程度、结果、带类型的原因（`proof.MISSING`、`waf.INTERRUPTED`、`tetragon.egress`），以及按类型声明的一小组属性。未声明的内容会被丢弃并计数。

绝不发送：令牌、DPoP 证明、密钥、cookie、`Authorization`、请求或响应正文、查询字符串、原始路径、证书、进程参数、环境变量、Coraza 匹配到的数据。设备 id、密钥指纹、证书指纹、主体和客户端地址以假名（`p1:…`）形式发出，即使用你的租户密钥计算的 HMAC：SOC 可以据此关联事件，没有密钥的人则无法还原。

gate 从不等待 SIEM。如果 SIEM 变慢或宕机，事件会在每个目标各自的有界队列和磁盘 spool 中等待；丢失的事件会被计数并上报（`telemetry.dropped`），审计事件仍保留在本地轨迹中。

## 默认安装：一开始就启用

安装程序会随其余组件一起启动 `possessio-telemetry`：创建它的密钥和证书，以只读方式读取 gate、WAF 和传感器收集器的日志，并把签名的审计轨迹保存在 `/srv/possessio/telemetry`。**在你添加目标之前，没有任何数据离开服务器。** 更早的安装在下次更新时会自动获得同样的配置，无需执行任何命令。

指向你的 SIEM：

1. 在防火墙中允许保护服务器访问 SIEM 的地址和端口（[出站规则](../network-egress.md)）。
2. 如果 SIEM 的证书来自私有 CA，把该 CA（PEM）放入安装程序留下的空文件，然后只重启遥测服务：

```bash
sudo install -m 0400 -o 65532 -g 65532 siem-ca.pem /etc/possessio/secrets/siem-ca
```

```bash
sudo docker restart $(sudo docker ps -q --filter label=possessio.component=telemetry)
```

   如果 SIEM 要求客户端证书，对 `siem-client-cert` 和 `siem-client-key` 执行同样的操作。
3. 在控制台打开 **SIEM**，选择**添加目标**，填写传输方式（除非 SIEM 不支持 TLS，否则用 `tls`）、主机、端口和格式。使用私有 CA 时，在 CA 引用一栏填写 `secret:siem-ca`；客户端证书填写 `secret:siem-client-cert` 和 `secret:siem-client-key`。公共 CA 的证书不需要这些。
4. 使用**验证**（连接并完成握手）和**发送测试**，然后在 SIEM 中查找 `telemetry.test` 事件。

须知：

- 要限制目标可使用的主机，请在 `/etc/possessio/telemetry.json` 中填写 `allowed_hosts`（例如 `[".siem.example.com"]`）并重启遥测服务。它默认为空：由操作员在控制台中选择。
- 要关闭它，请在 `/etc/possessio/host.env` 中加入 `POSSESSIO_TELEMETRY=off`，并运行 `sudo /opt/possessio/current/deploy/hardening/compose/start.sh`。没有它，保护仍照常工作，SIEM 页面会显示未连接。删除该行即可重新启用；密钥、目标和轨迹都会保留。
- 如果无法创建密钥或证书（例如内部证书来自 SPIRE 而非安装程序的 CA），组件栈会在没有遥测的情况下启动，`start.sh` 会说明缺少什么。
- 重启后，遥测会从每个日志上次停止的位置继续读取，即使文件在此期间已轮转。只有崩溃才可能重复最后几秒的事件。
- 安装在服务器上的 Tetragon 的告警也会发送到 SIEM，服务名取自二进制文件名。只有 Possessio 策略的事件以及由其服务启动的程序的事件会复制给遥测；服务器上其他进程的命令行留在原处。
- 控制台与遥测之间的证书与其他服务的证书一起自动续期（见[内部证书](self-install.md#内部证书)）。

检查默认安装的审计轨迹：

```bash
sudo sh -c 'docker run --rm --network none --user 65532:65532 --entrypoint /possessio-telemetry \
  -v /srv/possessio/telemetry/audit:/audit:ro -v /etc/possessio/telemetry/audit.pub.pem:/audit.pub.pem:ro \
  "$(docker inspect -f "{{.Config.Image}}" "$(docker ps -q --filter label=possessio.component=telemetry)")" \
  verify-audit -dir /audit -id telemetry -key "$(sed -n "s/.*\"key_id\": \"\([^\"]*\)\".*/\1/p" /etc/possessio/telemetry.json)=/audit.pub.pem"'
```

## 在默认安装之外部署

1. 让 gate 把决策日志写入服务可读取的文件：`POSSESSIO_DECISION_LOG_FILE=/var/log/possessio/gate-decisions.log`（默认为 stdout）。
2. 保持 Tetragon 的 JSON 导出在默认路径 `/var/run/cilium/tetragon/tetragon.log`；BK-H31 的策略位于 `deploy/hardening/tetragon/`，pod 带有标签 `possessio.component`。
3. 将 `possessio-waf serve`（S-0021）的标准输出和参考收集器的输出写入文件。其他 Coraza 过滤器也可以改为写入其 JSON 审计日志（输入项 `coraza`）。
4. 编写本地配置。机密以引用方式给出：生产环境使用 `secret:<name>`（容器中的文件 `/run/secrets/<name>`，不得对组或其他用户可读）、`vault:<path>#<field>` 和 `kms:<id>`，仅在 `"lab": true` 时才可使用 `file:<absolute path>`。

```json
{
  "tenant": "acme",
  "host": "telemetry-1.example.com",
  "lab": false,
  "pseudonym_key_ref": "vault:secret/data/possessio/telemetry#pseudonym_key",
  "audit": { "dir": "/var/lib/possessio-telemetry/audit", "id": "tel-1", "key_id": "audit-2027",
             "signing_key_ref": "kms:possessio-audit-2027", "retention_days": 400 },
  "store": "/var/lib/possessio-telemetry/siem.json",
  "spool_dir": "/var/lib/possessio-telemetry/spool",
  "panel": { "listen": "10.0.10.5:8443", "cert_ref": "vault:secret/data/possessio/telemetry#tls_cert",
             "key_ref": "vault:secret/data/possessio/telemetry#tls_key",
             "client_ca_ref": "vault:secret/data/possessio/telemetry#panel_ca",
             "allowed_hosts": [".siem.example.com"] },
  "inputs": { "gate_log": "/var/log/possessio/gate-decisions.log", "waf": "/var/log/possessio/waf.log",
              "collector": "/var/log/possessio/collector.jsonl", "tetragon": "/var/run/cilium/tetragon/tetragon.log" }
}
```

5. 运行 `possessio-telemetry run -config /etc/possessio/telemetry.json`。面板 API 仅在管理地址上监听，并使用 mTLS；操作员即客户端证书的主体。

Vault 和 KMS 解析器由部署环境接入（在本版本中它们是接口）。在实验环境中，`possessio-telemetry gen-audit-key -out audit.key > audit.pub` 会生成 Ed25519 检查点密钥。

## 在面板中配置 SIEM 目标

```bash
curl --cert operator.pem --key operator.key --cacert panel-ca.pem \
  -H 'Content-Type: application/json' -X POST https://10.0.10.5:8443/v1/siem/destinations \
  -d '{"id":"splunk","enabled":true,"transport":"tls","host":"sc4s.siem.example.com","port":6514,"format":"json","ca_ref":"vault:secret/data/possessio/siem#ca"}'
```

- `GET /v1/siem/destinations` 列出所有目标及其告警；`GET`、`PUT` 和 `DELETE /v1/siem/destinations/{id}` 需要带有 `If-Match`，其值为 `ETag` 中返回的版本。
- `POST …/{id}/validate` 检查配置，对于 TCP 和 TLS，还会实际连接并完成握手。`POST …/{id}/test` 仅向该目标发送一条 `telemetry.test` 事件。两者都限制为每个操作员每秒一次调用，并受 `allowed_hosts` 约束。
- 默认使用 TLS。`tcp` 和 `udp` 需要 `"allow_plaintext": true`；面板会显示 `plaintext_transport`，并且每小时重复发出一条警告事件。
- 移除最后一个接收审计事件的目标时，会显示 `audit_export_off`。
- 每次变更都是一条审计事件，包含操作员、被修改的字段以及变更前后的摘要（digest），并且会在变更生效**之前**发送到仍然有效的目标。变更只需要面板的凭据（维护者的决定）；持有该凭据的人可以转移日志，这就是风险 ST-154。

对每个目标，你可以选择 `format`（`json`、`cef`、`leef`）、`facility`（默认 20，即 `local4`）、`min_severity`、`sources`（为空表示除 `deceive` 外的全部来源；欺骗事件只会发送到列出了 `deceive` 的目标）、`types`（前缀，例如 `waf.`）、`server_name`、`ca_ref`（固定的 CA）、`client_cert_ref` 和 `client_key_ref`（mTLS）、`max_message`、`queue_size`、`spool_bytes`。

## 审计轨迹

审计类事件（面板变更、欺骗模式变更、fence 命令、绕过发现、Tetragon kprobe 告警、断裂的链）在导出之前会先追加到本地轨迹。每一行都链接前一行的哈希，格式与 gate 决策日志相同；每 1000 行或每 5 分钟会写入一个 Ed25519 检查点，并作为 `audit.checkpoint` 发送到 SIEM。

```bash
possessio-telemetry verify-audit -dir /var/lib/possessio-telemetry/audit -id tel-1 -key audit-2027=audit.pub
```

它会报告第一条断裂的行。最后一个本地检查点之后的截断，可通过与你的 SIEM 所持有的最新 `audit.checkpoint` 比对来发现。当 `telemetry.heartbeat`（每分钟一次）或 `audit.checkpoint`（有活动时至少每 5 分钟一次）停止到达时，请在 SIEM 中触发告警。

## SIEM 示例

以下仅作为起点。均未在运行中的产品实例上测试过；试点之前，请与你的 SIEM 团队确认字段映射。

### Splunk（TLS 上的 JSON）

使用 Splunk Connect for Syslog（SC4S），或带有 TLS TCP 输入的 heavy forwarder 接收，并将 MSG 按 JSON 解析。

```ini
# inputs.conf on a heavy forwarder
[tcp-ssl:6514]
sourcetype = possessio:telemetry
[SSL]
serverCert = /opt/splunk/etc/auth/siem.pem
requireClientCert = false
# props.conf
[possessio:telemetry]
KV_MODE = json
TIME_PREFIX = "ts":"
TIME_FORMAT = %Y-%m-%dT%H:%M:%S.%3NZ
```

目标：`{"id":"splunk","transport":"tls","host":"hf.siem.example.com","port":6514,"format":"json"}`。

### IBM QRadar（LEEF 2.0）

创建类型为 *Universal LEEF* 的日志源，协议选择 *TLS Syslog*，端口 6514。事件 id 为 `type`，类别为 `cat` 属性，时间为 `devTime`，并使用声明的 `devTimeFormat`。

如果途中有 rsyslog 转发 LEEF，请在其上设置 `global(parser.escapeControlCharacterTab="off")`：默认情况下 rsyslog 会把作为分隔符的制表符存为 `#011`（集成测试中观察到）。

目标：`{"id":"qradar","transport":"tls","host":"qradar.siem.example.com","port":6514,"format":"leef"}`。

### Micro Focus ArcSight（CEF）

使用带 TLS 的 SmartConnector *Syslog Daemon*（TLS 上的原始 TCP）。头部：vendor 为 `Possessio`，product 为 `Possessio <source>`，签名 id 为事件类型，名称为原因，严重程度为 0 到 10。属性以厂商键的形式到达，例如 `possessioRoute`。

目标：`{"id":"arcsight","transport":"tls","host":"arcsight.siem.example.com","port":6514,"format":"cef"}`。

### Elastic（JSON）

使用 Elastic Agent 或 Filebeat 的 TLS syslog 输入，然后将消息按 JSON 解码。

```yaml
filebeat.inputs:
  - type: syslog
    format: rfc5424
    protocol.tcp:
      host: "0.0.0.0:6514"
      ssl.enabled: true
      ssl.certificate: /etc/filebeat/siem.pem
      ssl.key: /etc/filebeat/siem.key
    processors:
      - decode_json_fields: { fields: ["message"], target: "possessio" }
```

### Microsoft Sentinel

Sentinel 通过 Linux 转发器上的 Azure Monitor Agent 接收 syslog。在该转发器上运行带 TLS 监听的 rsyslog（`imtcp` 搭配 `gtls`，按八位字节计数分帧），然后要么将 `format: cef` 发送到 *Common Event Format via AMA* 连接器，要么将 `format: json` 通过数据收集规则发送到自定义表。

```text
module(load="imtcp" StreamDriver.Name="gtls" StreamDriver.Mode="1" StreamDriver.Authmode="anon")
global(DefaultNetstreamDriverCAFile="/etc/rsyslog.d/ca.pem" DefaultNetstreamDriverCertFile="/etc/rsyslog.d/fwd.pem"
       DefaultNetstreamDriverKeyFile="/etc/rsyslog.d/fwd.key")
input(type="imtcp" port="6514")
```

目标：`{"id":"sentinel","transport":"tls","host":"fwd.siem.example.com","port":6514,"format":"cef"}`。

## 故障排查

- `GET /v1/health` 显示丢弃计数器，以及每个目标已发送、已进入 spool 和排队中的数量，还有它是否已连接。
- 使用 TLS 时 `validate` 返回 `failed`：将 `server_name` 与 SIEM 证书比对，并检查 `ca_ref`。
- 没有 Tetragon 事件：pod 缺少 `possessio.component` 标签，或策略名称不是以 `possessio-` 开头。
- 来自 `gate` 的 `audit.chain_broken`：gate 决策日志中有一行被编辑或删除；请先于其他一切进行调查。
