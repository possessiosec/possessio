<!-- Copyright 2026 Under Protection · SPDX-License-Identifier: AGPL-3.0-only -->
# 自行安装

[English](../self-install.md) · [Português (Brasil)](../pt-BR/self-install.md) · [Español](../es/self-install.md) · **简体中文**

本指南面向在**没有供应商协助**的情况下自行安装防护机的团队。它说明应申请什么样的虚拟机、需要准备什么、命令的执行顺序、如何从观察模式开始再切换到拦截、如何回退，以及安装中途停止时该怎么办。完整的技术参考见 [deploy/container/README.md](../../deploy/container/README.md)。

## 1. 机器

防护运行在**一台全新的专用虚拟机上，位于 Web 服务器之前**。切勿把它装在应用服务器本身上，也不要复用可能已被入侵的服务器。

### 推荐的操作系统

| 选项 | 适用场景 |
|---|---|
| **Ubuntu Server 24.04 LTS，amd64**（推荐） | 默认选择。出厂启用 AppArmor，内核较新，带 eBPF 和 BTF。 |
| RHEL 9、Rocky Linux 9 或 AlmaLinux 9，amd64 | 团队已在运维 Red Hat 系列时。SELinux 必须处于 `enforcing`。 |
| Ubuntu 22.04/26.04、Debian 12/13、RHEL/Rocky/Alma/Oracle 8 至 10、CentOS Stream 9/10、Amazon Linux 2023、openSUSE Leap 16.0、SLES 15 SP7 和 16 | 在厂商仍提供支持期间可用。除 Amazon Linux、openSUSE 和 SLES 外，其余系统都会自动安装 Docker；在这三者上，安装程序会说明需要先安装的发行版软件包。衍生发行版（Linux Mint、Pop!_OS、EuroLinux 等）在其上游系统位于列表中时按上游系统处理，并给出提示。其他系统会被拒绝，也没有强制安装的选项。 |

请使用云厂商或虚拟化平台提供的官方最小镜像，不要附带控制面板或额外代理。CPU 为 `amd64` 或 `arm64`；`armv7` 和 `i386` 会被拒绝。

### 规格

| | 最低（低于此值安装程序会拒绝） | 生产环境 |
|---|---|---|
| vCPU | 3（启用主动欺骗时为 4） | **4** |
| 内存 | 8 GB | **16 GB** |
| 磁盘 | 80 GB SSD | **120 GB SSD** |
| 网络 | 1 个只能由 CDN 访问的公网 IP，或位于负载均衡器之后 | 同左，固定 IPv4 |

磁盘之所以大：安装程序要为四个版本的镜像预留空间（当前版本、前两个版本和更新金丝雀），为审计轨迹（最少保留 400 天）、事务、WAF 日志、抓包、数据库和收集器设置配额，并保留最后一块余量，保证磁盘永远不会写满。内存按每个服务的上限、金丝雀运行期间的副本以及系统的 2 GB 累加。可选的 Keycloak 还需要额外 4 GiB。`install.sh check` 会显示精确数字以及还差多少。

## 2. 需要准备的内容

1. **Docker Engine 20.10 或更高版本，以及 Compose 插件 2.20 或更高版本。** 如果虚拟机上没有 Docker，安装程序会在 Ubuntu 22.04、24.04 和 26.04，Debian 12 和 13，以及 Enterprise Linux 8、9 和 10（RHEL、Rocky、AlmaLinux、Oracle Linux、CentOS Stream 及其衍生发行版）上，从 Docker 官方仓库（`download.docker.com`）安装 Docker Engine 和 Compose 插件，安装前会用固定的指纹校验仓库签名密钥；它从不执行下载来的脚本。在 Amazon Linux 和 SUSE 上，请先安装发行版自带的 Docker 软件包，安装程序会说明是哪个。已有的 Docker 不会被升级或替换：版本过旧时安装程序会停止并说明需要升级什么；服务处于停止状态时，安装程序会启动它一次。之后安装程序会加固 Docker 的 `daemon.json`。Podman 和 rootless Docker 会被拒绝。要关闭自动安装（例如在隔离网络中使用自己的镜像源），设置 `POSSESSIO_DOCKER_INSTALL=no`。
2. **受保护的基础环境，必需：** 在安装 Possessio 之前，必须已安装并运行 Tetragon（临时基础）或 Shirudo（完整基础）。两者都没有时安装程序会停止，且没有跳过的选项。在 Ubuntu 24.04 上，Tetragon 来自其发布页面的官方软件包（带 `install.sh` 的 tarball）。请确认代理正在运行（`systemctl is-active tetragon`）：之前遗留的 `/etc/tetragon` 目录不算数。安装程序会自行以观察模式启动本套件在 Tetragon 中的策略。编写本指南时 Tetragon v1.8.0 是最新版本；下面的 SHA-256 来自该版本的发布页面。本指南尚未说明如何获取 Shirudo。

   ```bash
   V=1.8.0; A=amd64   # 或 arm64
   curl -fsSL --proto =https -O https://github.com/cilium/tetragon/releases/download/v$V/tetragon-v$V-$A.tar.gz
   case $A in amd64) S=e88691c5f05a2a61aba58974a080603050b924c7f13ecc06f3d05172feb05f59 ;;
              arm64) S=f894ff7fc0fe1d7c778bee183fd6710b4b70fc3269ce06994e8637c485c1f2af ;; esac
   echo "$S  tetragon-v$V-$A.tar.gz" | sha256sum -c
   tar -xzf tetragon-v$V-$A.tar.gz && (cd tetragon-v$V-$A && sudo ./install.sh)
   systemctl is-active tetragon   # 应输出 active
   ```
3. **出站网络**：虚拟机需要能访问系统软件仓库、`download.docker.com`、Possessio 发布地址、Possessio 镜像仓库、`cgr.dev`（Redis、PostgreSQL）、`registry-1.docker.io`（Envoy）、`quay.io`（仅可选的 Keycloak 需要）、`github.com`（cosign 和 Tetragon），以及用于校验签名的 Sigstore 公共服务（`fulcio.sigstore.dev`、`rekor.sigstore.dev`、`tuf-repo-cdn.sigstore.dev`）。此版本尚不支持无互联网安装。
4. **入站网络**：边缘在 **8443** 端口监听（把 CDN 回源指向 8443；Cloudflare 支持该端口），旧服务器上的传感器连接 **9443**。安装程序会启用虚拟机防火墙，只放行 SSH、8443 和 9443。请在云防火墙中把 8443 限制为 CDN 的地址段，把 SSH 限制为管理网络。
   向导询问时**请填写真实的 SSH 端口**（它会建议 `sshd` 当前监听的端口）：防火墙会拒绝其他一切，端口填错就会失去访问。
   **应用就在这台服务器上？** 防火墙同样会丢弃容器发给它的流量，边缘会返回 502。向导和 `apps.sh apply` 会发现这种情况，只为该端口、只对容器网络放行，并说明应用了哪条规则（`ufw` 或 `firewalld`）。在 `/etc/possessio/host.env` 中设置 `POSSESSIO_HOST_FW=off` 时只显示规则；随时可用 `sudo deploy/container/apps.sh host-fw /etc/possessio/apps.env` 查看。目标为 `127.0.0.1` 指向容器自身：请使用本服务器在容器网络上的地址。
   **请使用具有 sudo 权限和 SSH 密钥的用户登录**，不要用 root：加固会关闭 root 的 SSH 登录。如果之后没有任何具有 sudo 的账户能登录（只要机器上有任何账户配置了密钥，就必须使用该账户自己的密钥，因为那时密码登录也会被关闭），向导会在改动任何内容之前停止并说明原因。
5. **时钟同步**（chrony 或 systemd-timesyncd）。
6. **应用服务器信息**：每个应用的内部地址和端口，以及其平台（IIS/ASP.NET 使用 `iis-aspnet`）。上线后，应用服务器必须**只**接受来自防护虚拟机的 HTTP。
7. 公网域名的 **DNS 和证书**，或在前面放置 CDN（默认支持 Cloudflare）。
8. 一个**管理员邮箱**，用于接收注册控制台 passkey 的一次性链接。

## 3. 安装

使用 sudo 在终端中运行（向导是交互式的，会显示每一步的进度）。

```bash
# 1. 下载入口命令及其签名，并在运行之前校验
curl -fsSL --proto =https -O https://<release>/possessio-install.sh -O https://<release>/possessio-install.sh.sigstore.json
# cosign 固定为 v2.6.5 及其 SHA-256（arm64：cosign-linux-arm64，426193b4c5da4d4d643e822f48fe0cc8a476ca1782a272704831f5a0cef716d7）
curl -fsSL --proto =https -o cosign https://github.com/sigstore/cosign/releases/download/v2.6.5/cosign-linux-amd64
echo 'c3b4f5410e608af03a5eb0aaac84a4313d8da131248e08ff1759ac70c79d1644  cosign' | sha256sum -c && chmod +x cosign
./cosign verify-blob --bundle possessio-install.sh.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/possessiosec/possessio/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com possessio-install.sh
less possessio-install.sh   # 有意写得很短：以 root 运行前请先阅读

# 2. 安装（在解压任何内容之前校验安装包签名）
sudo sh possessio-install.sh --version <版本> --release-url https://<release> \
     --identity '<发布页面上公布的 CI 身份>' \
     --issuer https://token.actions.githubusercontent.com
```

向导依次执行：检查主机和安装包 → 更新系统 → **必要时重启**（退出码 3：重启后运行同一条命令，会从中断处继续）→ 缺少时安装 Docker Engine → 加固系统 → 询问要保护什么 → 准备 Docker → 生成 PKI、密钥和配置 → 校验每个镜像并启动 → 显示摘要以及第一位管理员的 passkey 链接。

切勿运行 `curl ... | sh`：那样没有任何东西会校验脚本本身。

**无互联网：** 此版本尚不支持。发布页面尚未提供公钥和包含镜像的安装包。

**企业没有 Vault：** 向导提供本地 Vault（`vault-local.sh`）。它适用于小型环境：解封密钥保存在虚拟机磁盘上，因此虚拟机上的 root 用户可以拿到网关的断言密钥。更大的生产环境请使用企业的 Vault 或 KMS。

### 应答文件（无人值守安装）

没有终端，或使用 `--answers 文件`（在 `--` 之后传给向导：`sudo sh possessio-install.sh ... -- --answers answers.env`）时，向导不会提问：每个问题取文件中的值，缺少该键时取默认值。文件只作为数据读取，绝不执行：每行一个 `KEY=value`，不加引号，不加 `export`；空行和以 `#` 开头的行会被忽略，未知的键会被忽略并给出警告。环境中已设置的变量优先于文件。第 5 步之后，向导把实际使用的应答保存到 `/var/lib/possessio-install/answers.env`（不含风险确认），可在另一台机器上复用。

在改动主机之前，向导会检查文件：`POSSESSIO_TLS`、`POSSESSIO_KMS`、`POSSESSIO_IDP` 或 `POSSESSIO_EDGE_CLIENT_IP` 的值不在选项内时给出警告；使用本地 Vault（默认 `POSSESSIO_KMS=local`）时，如果缺少 `POSSESSIO_ACCEPT_SOFTWARE_KEY=DE_ACORDO` 或 `POSSESSIO_RISK_BY`（且本机没有记录过同一份确认），安装立即停止，退出码 2。

当 `POSSESSIO_ENROLL_DEVICES=on` 时，还会对下方设备注册的应答运行 `devices.sh check`（签发者和 JWKS 必须是 https、Team ID 格式、至少一个平台），任何一项无效都会在改动主机之前停止，退出码 2；`on` 和 `off` 以外的值会被拒绝。

| 键 | 可接受的值 | 默认值 |
|---|---|---|
| `POSSESSIO_SSH_PORT` | `sshd` 将监听的端口；防火墙会关闭其他所有端口 | `sshd` 当前监听的端口（`sshd -T`），否则 22 |
| `POSSESSIO_AUTO_REBOOT` | `yes` 允许向导在更新需要时自行重启（等同于 `--reboot`） | 空：以退出码 3 停止并等待你 |
| `POSSESSIO_APPS` | 经过此边缘的应用数量，`1` 到 `128` | `1` |
| `POSSESSIO_APP_<n>_NAME` | 短名称，`[a-z][a-z0-9-]{0,30}` | `app<n>` |
| `POSSESSIO_APP_<n>_HOST` | 客户端使用的公共 DNS 名称 | `app<n>.example.com` |
| `POSSESSIO_APP_<n>_UPSTREAM` | 内部目标，`http[s]://host[:port]` | `http://10.0.0.10:80` |
| `POSSESSIO_APP_<n>_PREFIX` | 网关保护的路径，以 `/` 开头 | `/` |
| `POSSESSIO_APP_<n>_WEBSOCKET` | 应用使用 WebSocket（socket.io、SignalR）时填 `on`；握手经过 WAF 和网关，握手之后的消息不经过 | `off` |
| `POSSESSIO_APP_<n>_EXTRA_METHODS` | 应用在 `GET`、`HEAD`、`POST`、`OPTIONS` 之外使用的方法：`PUT`、`PATCH`、`DELETE`，用逗号分隔 | 空 |
| `POSSESSIO_EDGE_CLIENT_IP` | `direct`（客户端直连此边缘）、`cloudflare`（只有 Cloudflare 的地址段连接；客户端地址取自 `X-Forwarded-For`）、`proxies`（其他代理或负载均衡器） | `direct` |
| `POSSESSIO_EDGE_PROXY_CIDRS` | 使用 `proxies` 时：代理的 IPv4 地址段，逗号分隔 | 空 |
| `POSSESSIO_EDGE_PROXY_HOPS` | 使用 `proxies` 时：从右数 `X-Forwarded-For` 的跳数，`1` 到 `3` | `1` |
| `POSSESSIO_EDGE_PROVIDER` | 使用 `proxies` 时：若这些代理之前是 Cloudflare（隧道、负载均衡器），填 `cloudflare` | 空 |
| `POSSESSIO_TLS` | `files`（你的 PEM 证书链和私钥）或 `selfsigned`（仅测试，客户端会告警） | `selfsigned` |
| `POSSESSIO_TLS_CERT`、`POSSESSIO_TLS_KEY` | 使用 `files` 时：PEM 证书链和私钥的绝对路径 | `/root/edge.crt`、`/root/edge.key` |
| `POSSESSIO_MODE_OWNER` | 监控期负责人的电子邮件 | `seguranca@example.com` |
| `POSSESSIO_MODE_DAYS` | 需要做出决定之前处于监控模式的天数，`1` 到 `30` | `14` |
| `POSSESSIO_KMS` | `cloud`（云 KMS 或 HSM，推荐）、`local`（本地 Vault：虚拟 KMS，密钥以软件形式保存在本机）、`vault`（企业 Vault；需手动配置，向导会停止并说明怎么做） | `local` |
| `POSSESSIO_KMS_REF` | 使用 `cloud` 时：密钥引用，`awskms:...`、`gcpkms:...`、`azurekv:...` 或 `ocikms:...` | 无（必填） |
| `POSSESSIO_ACCEPT_SOFTWARE_KEY` | 使用 `local` 且没有终端时：必须正好是 `DE_ACORDO`（风险确认；不会保存到可复用的应答中） | 无（必填） |
| `POSSESSIO_RISK_BY` | 使用 `local` 且没有终端时：接受风险的人，`[A-Za-z0-9._@+-]{1,128}`；写入审计记录 | 无（必填） |
| `POSSESSIO_IDP` | `none`（由网关校验 passkey）或 `keycloak`（大约多 2 GiB） | `none` |
| `POSSESSIO_DECEIVE_LANGS` | `auto`，或 `en pt es zh fr ru id de ja tr vi it pl` 的逗号分隔列表 | `auto` |
| `POSSESSIO_SIGNER_ISSUER`、`POSSESSIO_SIGNER_IDENTITY` | 签名镜像的 CI 的 OIDC 颁发者和身份正则；入口命令已经传入 | 来自入口命令 |
| `POSSESSIO_TRUST_POLICY` | 自定义镜像信任策略的路径 | 安装包中的 `trust-policy.txt` |
| `POSSESSIO_ACCEPT_NO_LSM` | 任意非空值表示接受 Docker 未应用 AppArmor 或 SELinux 的主机（记录在 `host.env` 中） | 空：拒绝 |
| `POSSESSIO_COLLECTOR_URL` | 旧服务器看到的采集器地址，`https://...` | 本机 IP 的 9443 端口 |
| `POSSESSIO_OPENAI_KEY_FILE` | 只包含 OpenAI API 密钥的文件路径，用于启用可选的 AI 顾问；密钥本身绝不写入应答文件（安装后请删除该文件；该路径不会保存到可复用的应答中） | 空：顾问关闭 |
| `POSSESSIO_ENROLL_DEVICES` | `off` 或 `on`：设备注册（密钥绑定在设备上的移动应用）；见下文“设备注册” | `off` |
| `POSSESSIO_ENROLL_DEVICES_HOST` | `on` 时：注册服务的公网 DNS 名称，不能与任何应用或诱饵子域相同 | 无（必填） |
| `POSSESSIO_ENROLL_TOKEN_ISSUER` | `on` 时：您的身份提供方令牌的 `iss`，`https://...` | 无（必填） |
| `POSSESSIO_ENROLL_TOKEN_AUDIENCE` | `on` 时：令牌必须携带的 `aud` | 无（必填） |
| `POSSESSIO_ENROLL_JWKS_URI` | `on` 时：您的身份提供方的 JWKS，`https://...` | 无（必填） |
| `POSSESSIO_ENROLL_APPATTEST_TEAM_ID`、`POSSESSIO_ENROLL_APPATTEST_BUNDLE_ID` | `on` 且有 iOS 应用时：Apple Team ID（`[A-Z0-9]{10}`）和应用的 bundle id，两者都填或都不填 | 空：无 iOS |
| `POSSESSIO_ENROLL_ANDROID_KEY` | `on` 时：`true` 接受 Android Key Attestation | `false` |
| `POSSESSIO_ENROLL_STEP_UP_VALUES` | `on` 时：算作加强验证的 `acr` 值，逗号分隔；为空时拒绝每个用户的第一台设备 | 空 |

完整示例，自签名证书加本地 Vault：

```bash
# answers.env
POSSESSIO_SSH_PORT=22
POSSESSIO_AUTO_REBOOT=yes
POSSESSIO_APPS=1
POSSESSIO_APP_1_NAME=portal
POSSESSIO_APP_1_HOST=portal.example.com
POSSESSIO_APP_1_UPSTREAM=http://10.0.0.10:80
POSSESSIO_APP_1_PREFIX=/
POSSESSIO_EDGE_CLIENT_IP=direct
POSSESSIO_TLS=selfsigned
POSSESSIO_MODE_OWNER=security@example.com
POSSESSIO_MODE_DAYS=14
POSSESSIO_KMS=local
POSSESSIO_ACCEPT_SOFTWARE_KEY=DE_ACORDO
POSSESSIO_RISK_BY=jane.admin
POSSESSIO_IDP=none
POSSESSIO_DECEIVE_LANGS=auto
```

```bash
sudo sh possessio-install.sh --version <version> --release-url https://<release> \
     --identity '<CI identity published on the release page>' \
     --issuer https://token.actions.githubusercontent.com -- --answers answers.env
```

## 4. 观察与拦截

一切从**观察模式**开始，始终拒绝的内容除外（格式错误的请求、流量限制、IIS/ASP.NET 平台的拒绝规则）。流量限制：单个客户端地址可一次发送 200 个请求，之后每秒 100 个；超出时边缘返回 429，观察模式下同样如此。控制台的 "Traffic limits" 页面显示被拒绝的数量。

| 部分 | 何时开始拦截 |
|---|---|
| WAF（Coraza + OWASP CRS） | 自动切换：72 小时后，且至少有 10,000 个请求、来自 50 个来源、误报率不超过 0.1%。 |
| 按路由学习的规则 | 自动切换，且只用于收紧：14 天后（最少 7 天），1,000 个样本、50 个用户、覆盖应用的两个周期。如果拒绝数激增会自动回退。放宽总是需要人工操作。 |
| 任何处于观察模式的路由 | 观察模式有负责人，最长 30 天到期。到期后切换为拦截，并在到期前 7 天和 1 天发出提醒。 |
| 浏览器签名（与浏览器绑定的 cookie） | 由运维人员在确认用户浏览器已注册密钥后决定。 |

**立即拦截。** 无需等待：运行 `sudo /opt/possessio/current/deploy/container/apps.sh promote <应用>` 可让某个应用进入拦截模式，运行 `sudo /opt/possessio/current/deploy/container/waf-promote.sh now` 可让 WAF 进入拦截模式。两者都会先显示观察期间本应拒绝的请求，然后再询问。"Protected applications" 和 "WAF" 界面上有按钮，可生成同样的命令。

**SIEM。** 遥测从首次启动起就已启用，在你于控制台添加目标之前不会发送任何数据（[操作方法](telemetry.md)）。

**设备历史。** 控制台的 "Device history" 页面从首次启动起即可使用：以假名显示每台设备在过去 24 小时内的操作，保存在页面自身会校验的签名链中。要关闭它，请在 `/etc/possessio/host.env` 中加入 `POSSESSIO_HISTORY=off`，并运行 `sudo /opt/possessio/current/deploy/hardening/compose/start.sh`。每天超过约 45,000 个请求时，最早的记录会提前移除；如何提高上限见 [device-history.md §8.1](../../spec/suite/device-history.md#81-default-installation)。

**浏览器策略（CSP）。** 控制台的 "Browser policy (CSP)" 页面从观察模式开始：边缘只添加两个仅报告的响应头（`Content-Security-Policy-Report-Only` 和 `Reporting-Endpoints`，浏览器报告发往同一主机的 `/__possessio/csp-report`），学习每个应用加载的内容，不拦截任何请求。之后每条路由会自动开始拦截（默认 `POSSESSIO_CSP_PROMOTE=attack`）：在干净窗口之后（学习 14 天，最后 7 天无变化），以及边缘处于攻击状态时立即生效。如需手动批准，请在 `/etc/possessio/host.env` 中设置 `POSSESSIO_CSP_PROMOTE=off`：路由会显示为 "ready"，等待您用 `/opt/possessio/current/deploy/container/csp.sh` 审阅并批准，步骤见 [csp.md §12](../../spec/suite/csp.md#12-default-installation-bk-cp55-bk-cp57-bk-cp73-bk-cp74)；`csp.sh rollback` 可撤销自动生成的版本，之后该路由等待您处理。设置 `POSSESSIO_CSP=off` 则全部关闭。修改后请运行 `sudo /opt/possessio/current/deploy/hardening/compose/start.sh`。

**按应用的契约。** "Contracts (guard)" 页面初始没有任何契约。契约列出应用每条路由接受的内容；将其粘贴到该页面，控制台会进行检查，并给出在本服务器上运行的命令：`sudo /opt/possessio/current/deploy/container/guard.sh apply 文件`。契约使用安装时生成的密钥签名（`guard-operator.key`，位于密钥目录和配置备份中），未经该签名而被修改的文件会被拒绝。在运行 `sudo /opt/possessio/current/deploy/container/guard.sh promote 应用` 之前，契约只记录它会拒绝的请求；`demote 应用` 和 `undo` 可恢复，无需重启。在 `/etc/possessio/host.env` 中设置 `POSSESSIO_GUARD=off` 并运行 `sudo /opt/possessio/current/deploy/hardening/compose/start.sh` 即可关闭。限制：[guard.md §17](../../spec/suite/guard.md#17-installed-gate-the-signed-local-file)。

**输出防护（可选）。** 默认关闭。它读取您选定路由的响应，并在某个响应把一个客户的数据交给另一个客户时进行记录。它能识别您在账户中放置的诱饵记录，以及您在 JSON 响应中声明的所有者字段；其他数据会直接通过，不留记录。"Egress guard" 页面给出示例文件和步骤：`sudo /opt/possessio/current/deploy/container/egress.sh apply 应用 文件`、`canary 客户`、`owners 应用 文件` 和 `on`。在运行 `sudo /opt/possessio/current/deploy/container/egress.sh promote 应用` 之前，它不会拦截任何内容；该命令会显示将被拦截的内容，并要求至少已读取 1000 个响应；`demote 应用` 可恢复。在拦截模式下，受保护路由上超过 64 KiB 的页面会被拒绝。`sudo /opt/possessio/current/deploy/container/egress.sh off` 可将其关闭。对受保护的应用，请求延迟的中位数增加不到 1 毫秒；其他应用不受影响。发现结果也会发送到您登记的 SIEM 目标。它需要额外 192 MiB 内存。限制：[output-content.md §10](../../spec/suite/output-content.md#10-in-the-installation)。

**运维。** Start、Storage 和 Updates 页面的数据来自 `possessio-ops`，它作为 systemd 服务在服务器上运行，只做测量，不删除任何内容。若要在安装之后启用自动更新，请运行 `sudo /opt/possessio/current/deploy/container/units.sh auto-update`。在 `/etc/possessio/host.env` 中设置 `POSSESSIO_OPS=off` 并重新运行 `start.sh`，会停止该代理，同时也停止负责切换版本的守护程序。详见 [operations.md §12](../../spec/suite/operations.md#12-default-installation-bk-op55-to-bk-op59)。

**主动欺骗。** 在 "Attacker blocking" 中设置诱饵域名后，对您应用中 `.env`、`.git`、备份和数据库转储的探测也会被送往一个隔离的服务，该服务以虚假文件缓慢应答，在观察模式下同样生效。只有真实页面不会使用的文件名才会被转移：`/static/.env.js` 或 `/datasets/data.zip` 仍由您的应用处理。它最多使用 512 MiB 内存。"Active deception" 页面显示哪些请求会被送往该服务，并准备相应的更改；在 `apps.env` 中设置 `POSSESSIO_EDGE_SECRET_FILES=off` 可将其关闭，设为 `notfound` 则不启动该服务而直接返回 404。已设置诱饵域名的安装会在下次运行 `apps.sh apply` 时获得此功能。SQL 注入和强行登录不会被转移：由 WAF 和流量限制处理。详见 [edge-secret-files.md](../../spec/suite/edge-secret-files.md)。

**WAF 正向模型（默认关闭）。** 除了拒绝看起来像攻击的请求，WAF 还可以学习每个站点的每条路由接受什么，并拒绝从未见过的请求（[positive-model.md](../../spec/suite/positive-model.md)）。要开启它，在 `/etc/possessio/host.env` 中加入 `POSSESSIO_POSITIVE=learn`，然后运行 `sudo /opt/possessio/current/deploy/hardening/compose/start.sh`：密钥只创建一次（永不更换，换新密钥就意味着重新学习），WAF 记录每个请求的形态，在第一个模型之后也会继续记录；当有来自 50 个来源的 10,000 个放行请求时，`possessio-positive-promote` 定时器每小时生成一次模型，流量带来新内容时就替换它。学习期间不会拒绝任何请求。模型看起来正确后，改为 `POSSESSIO_POSITIVE=observe` 并再次运行 `start.sh`：WAF 停止记录形态，模型不再变化，并记录它本会拒绝的请求；同一个模型持续 72 小时、在来自 50 个来源的 10,000 个请求中假设拒绝不超过 0.1% 后，它会自动开始拦截。不等定时器直接切换：`sudo /opt/possessio/current/deploy/container/positive-promote.sh now --reason "原因"` 会显示数字并询问；低于这些下限时拒绝执行，`--force` 只能越过误拒上限，操作人和原因写入 `/var/lib/possessio-positive-eval/history.log`。要切回观察：`sudo /opt/possessio/current/deploy/container/positive-promote.sh demote --reason "原因"`，它会重新开始计时，并把自动升级推迟 7 天；`positive-promote.sh undo` 撤销最近一次 `now` 或 `demote`（前提是之后没有人改动过状态）。`POSSESSIO_POSITIVE=off` 加上 `start.sh` 会把模型从 WAF 中移除。

**远程支持。** 控制台的 "Remote support" 页面已就绪，且没有任何入口处于打开状态：桥接程序以 root 运行，因此只有在管理员于该页面生成链接并运行命令后才会安装（[操作方法](../remote-support.md)）。在 `host.env` 中设置 `POSSESSIO_REMOTE_SUPPORT=off` 可将其移除。

**发生安全事件时**，在启用浏览器签名拦截之前，请让应用的所有会话失效并轮换其密钥（IIS/ASP.NET 中为 `machineKey`）。在拦截模式下，第一个出示某个 cookie 的浏览器将拥有它。

## 5. 如何回退

- **让防护退出流量路径：** 把 DNS 或 CDN 回源重新指向旧服务器。所需时间等于 DNS 的 TTL；使用 Cloudflare 代理时只需几秒。
- **停止整套服务：** `sudo /opt/possessio/current/deploy/hardening/compose/start.sh --down`。
- **把某个应用切回观察模式：** `sudo /opt/possessio/current/deploy/container/apps.sh demote <应用>`（14 天；`--days N`，最多 30 天）。它会显示差异并保存旧版本。
- **把 WAF 切回观察模式：** `sudo /opt/possessio/current/deploy/container/waf-promote.sh demote`；自动切换会推迟 7 天。
- **原样撤销上一次 promote 或 demote：** `sudo /opt/possessio/current/deploy/container/apps.sh undo` 逐字节恢复 `apps.env`（每个应用的模式、负责人和期限），`sudo /opt/possessio/current/deploy/container/waf-promote.sh undo` 对 WAF 的模式和观察计时做同样的恢复。
- **把正向模型切回观察模式：** `sudo /opt/possessio/current/deploy/container/positive-promote.sh demote --reason "原因"`；自动切换会推迟 7 天。`sudo /opt/possessio/current/deploy/container/positive-promote.sh undo` 恢复上一次 `now` 或 `demote` 之前的确切状态，如果此后状态有变化则拒绝执行。
- 重装之前先保存虚拟机日志。

没有卸载命令。要从头开始，请新建一台虚拟机。

### 备份

服务器会自动备份配置、数据库（已注册设备）、本地 Vault、审计记录和日志：每小时检查一次，不停止任何服务；如果有改动，或距上次备份已满 24 小时，就在 `/srv/possessio/backup` 中写入加密副本。安装过程会创建密钥，向导在最后显示恢复密钥。如果当时没有保存，请把它移出服务器，没有它任何副本都无法打开：

```bash
sudo cat /root/possessio-recovery.key                                     # 保存到服务器之外的密码库
sudo /opt/possessio/current/deploy/container/backup.sh key-saved          # 粘贴密钥：核对后删除该文件
sudo /opt/possessio/current/deploy/container/backup.sh settings COPY_DIR=/mnt/backup   # 可选：另一块磁盘上的第二个目录
sudo /opt/possessio/current/deploy/container/backup.sh restore 密钥文件 副本文件      # 先显示改动，再询问
sudo /opt/possessio/current/deploy/container/backup.sh restore 密钥文件 副本文件 --with-data   # 在同一台服务器上同时恢复数据库和 Vault
sudo /opt/possessio/current/deploy/container/backup.sh logs 密钥文件 /root/audit audit   # 把已备份的审计记录合并到一个新目录
sudo /opt/possessio/current/deploy/container/backup.sh settings LOGS_DAYS=30 LOGS_MAX_MB=2048 AUDIT_DAYS=400   # 日志和审计记录的保留时间（默认值）；DATABASE、VAULT、AUDIT、LOGS 可设为 on 或 off
```

控制台的 Backup 页面显示每个部分的状态，并可下载副本。在同一台服务器上恢复时，会保留正在使用的数据库和 Vault，因为旧数据会撤销之后的设备注册和吊销；在新服务器上，它们会与配置一起恢复。请在另一块磁盘上设置第二个目录，或下载副本：磁盘丢失时，上面的副本也会丢失。

如果还想保留所有目录的完整映像，例如在重新运行向导之前，请复制机器的状态。先停止服务，以便 PostgreSQL 以一致的状态被复制：

```bash
sudo systemctl stop possessio-stack.service possessio-waf-log.service possessio-tetragon-log.service
sudo test -d /srv/possessio/vault && sudo docker stop possessio-vault   # 仅限本地 Vault
sudo sh -c 'umask 077; set --
  for d in /etc/possessio /srv/possessio /var/lib/possessio /var/lib/possessio-install; do
    [ -e "$d" ] && set -- "$@" "$d"
  done
  exec tar -czf possessio-backup-$(date -u +%Y%m%d).tar.gz "$@"'
sudo test -d /srv/possessio/vault && sudo /opt/possessio/current/deploy/container/vault-local.sh up   # 仅限本地 Vault：启动并解封
sudo systemctl start possessio-stack.service possessio-waf-log.service possessio-tetragon-log.service
sudo test -d /srv/possessio/vault && sudo /opt/possessio/current/deploy/container/vault-local.sh connect   # 仅限本地 Vault
```

| 路径 | 保存的内容 |
|---|---|
| `/etc/possessio` | 配置（`host.env`、`apps.env`、WAF、网关）、内部 PKI 和 CA、密钥 |
| `/srv/possessio` | 数据：PostgreSQL、网关决策日志（审计轨迹）、收集器、控制台、WAF 日志、设备历史、遥测（签名的审计轨迹和 SIEM 目标）；使用本地 Vault 时还包括其数据和解封密钥 |
| `/var/lib/possessio` | 更新和运维状态 |
| `/var/lib/possessio-install` | 向导保存的回答和安装状态 |

该命令只复制机器上存在的路径。

该归档包含密钥，使用本地 Vault 时还包含能解开网关断言密钥的密钥：请加密保存，并存放在虚拟机之外。要在同一版本的新虚拟机上恢复，安装相同的发布版本，停止服务，把归档解压到 `/`，再启动服务。跨版本恢复尚未测试。

## 6. 安装停止时

退出码：`0` 正常，`1` 有阻断项或某个操作失败，`2` 用法错误，`3` 需要重启机器。

| 消息 | 处理方法 |
|---|---|
| 系统不在列表中 / 内核低于 4.18 | 使用第 1 节中的系统。不能强制安装。 |
| 没有 Compose v2 / Compose 低于 2.20 / Docker Engine 低于 20.10 | 从 Docker 官方仓库升级 Docker Engine 和 `docker-compose-plugin`；安装程序不会替换已有的 Docker。 |
| Docker 密钥指纹不匹配 | 停下来：`download.docker.com` 提供的密钥不是 Docker 的。重试前检查网络路径（代理、DNS）。 |
| 存在会被 Docker 替换的发行版软件包（`containerd`、`runc`、`podman`、`docker.io`） | 在专用于防护的机器上，删除它们后重新运行；安装程序不会删除它们。 |
| rootless 运行时 / Podman | 使用以 root 运行守护进程的 Docker Engine。 |
| SELinux 为 permissive / 没有 LSM | RHEL 系列：`setenforce 1`，并在 `/etc/selinux/config` 中设置 `SELINUX=enforcing`。Ubuntu/Debian：确认 AppArmor 已启用（`aa-status`）。 |
| 缺少 N 个核心 / 内存 / 磁盘 | 按消息中的数量扩容虚拟机。若没有空间给主动欺骗，它会保持关闭，安装继续。 |
| 没有受保护的基础环境 | 安装 Tetragon（官方软件包）或 Shirudo，确认代理正在运行，然后重新运行同一条命令。 |
| 等待重启（退出码 3） | 重启后再次运行同一条命令。 |
| 没有 cosign / cosign 与固定版本不同 | 向导会安装固定版本并校验其 SHA-256。如果到 `github.com` 的出站被阻断，请放行。 |
| 镜像或安装包签名不匹配 | **停下来。** 不要强制。从官方页面重新下载并核对 CI 身份。问题仍在则提交工单。 |
| 时钟未同步 | 启用 chrony 或 systemd-timesyncd 后重新运行。 |

如需在不提供机器访问权限的情况下求助，请发送 `sudo deploy/container/install.sh check --json` 的输出。它描述主机（系统、内核、运行时、LSM、容量），不含密钥；发送前请自行检查。

### 设备注册（可选）

默认关闭。设置 `POSSESSIO_ENROLL_DEVICES=on`（向导第 5 步、应答文件，或之后运行 `sudo /opt/possessio/current/deploy/container/devices.sh setup --host ... --issuer https://... --audience ... --jwks https://... [--team-id ... --bundle-id ...] [--android yes]`）后，栈还会启动 `possessio-enroll`，它是设备登记库唯一的写入者：校验您的身份提供方令牌、DPoP 证明和平台证明，并签发边缘随后要求的设备证书。您的身份提供方和应用的信息都没有默认值：向导会询问，`devices.sh check` 负责校验。

- **文件中的设备 CA：** 本机的 P-384 CA，位于 `/etc/possessio/ca/devices/`；密钥只以 0400 机密的形式交给服务，如果它是链接、组或其他用户可读、或与证书不匹配，服务会拒绝。有效期 5 年，启动时若剩余不足 30 天，会用同一密钥延期。边缘不再把内部 CA 当作设备 CA，改为信任这个 CA；如果 `/etc/possessio/pki/envoy/device-ca.crt` 已经是您自己的设备 CA，则保持不变并给出警告。
- **网络：** 客户端只能经由边缘访问 `https://<POSSESSIO_ENROLL_DEVICES_HOST>/v1/`，经过 WAF 和速率限制，但不经过 gate。边缘会删除客户端发送的 `X-Possessio-Device-Cert`，写入它自己验证过的证书；服务只接受带有边缘内部证书的这一请求头。运维监听端口（吊销）只在容器内的回环地址上，从不发布。服务通过 mTLS 在一个边缘不在其中的内部网络上连接 PostgreSQL，使用 `possessio_enroll` 角色，其密码通过标准输入交给 `psql`，从不出现在命令行上。
- **公网证书：** 使用 `POSSESSIO_TLS=files` 时，您的证书也必须覆盖注册服务的名称。
- **尚未提供：** 设备证书没有吊销列表（CRL）；被吊销的设备之所以被拒绝，是因为 gate 读取登记库，而不是依据证书。下一阶段将以 step-ca 作为设备 CA。

`devices.sh status` 显示状态；`devices.sh off` 关闭（之后运行 `apps.sh apply` 移除路由）。

要处理某一台设备，请在“设备”页面复制其 id，然后在服务器上运行 `sudo devices.sh suspend ID`（在 `resume ID` 之前一直拒绝）或 `sudo devices.sh revoke ID`（不可恢复，执行前会询问）。每次更改都会连同您的服务器用户名记入登记库的审计记录；重复运行不会产生任何变化。gate 在每个请求时读取设备状态，因此从下一个请求起，已暂停或已吊销的设备在要求设备的路由上会被拒绝。revoke 不会结束用户在身份提供方的会话，也不影响不要求设备的路由：只有配置了 Shared Signals（`POSSESSIO_SSF_CONFIG`，发送 `session-revoked`）时才会结束；未配置时，请在身份提供方结束这些会话。

### 内部证书

组件栈的各服务使用由向导创建的内部 CA 的证书互相通信。每天 04:00 以及每次启动时，剩余不足 30 天的证书会用同一密钥续期 365 天，因此传感器仍能识别收集器。PostgreSQL 和本地 Vault 重新加载；Redis、收集器、Keycloak、网关和边缘会重启，边缘最后重启。大约每年一次，应用会中断几秒；重启 Redis 会结束已打开的应用会话。

新安装的 CA 有效期为 10 年。到期前 90 天起，控制台和 `install.sh check` 会发出警告。不足 30 天时，它会用同一密钥自动延期，以免组件栈停止。

```sh
sudo /opt/possessio/current/deploy/container/certs.sh check                   # 各证书的有效期
sudo /opt/possessio/current/deploy/container/certs.sh renew                   # 立即续期并应用
sudo /opt/possessio/current/deploy/container/certs.sh rotate-ca --yes         # 新的 CA（新密钥），并重新签发所有证书
```

请在维护窗口运行 `rotate-ca`：所有服务都会重启。如果某个服务没有恢复，之前的 CA 会自动还原；它保存在 `/etc/possessio/ca/old-<日期>`。通过控制台注册的传感器无需任何操作。如果 CA 的密钥已泄露，请使用 `rotate-ca --yes --drop-old`：收集器也会拒绝由旧 CA 手工签发证书的传感器。来自 SPIRE 或贵公司 CA 的证书不会被改动。

## 7. 已知限制

- **在一台 Ubuntu 24.04 amd64 虚拟机（4 vCPU、16 GB）上的演练：** `check` 识别了系统、内核、Docker、Compose 和内存，并列出每个阻断项及其原因；要求的磁盘为 73 GiB（因此最低为 80 GB）；`prepare --dry-run` 列出了更新、sysctl、auditd、chrony、ufw 和 Docker 加固。安装程序的离线测试通过。演练没有重启机器、没有加载 AppArmor，也没有启动镜像。
- 安装程序有针对模拟主机（`sh` 和 `dash`）的自动化测试，并在一台真实的 Ubuntu arm64 虚拟机上验证过。SELinux 和 `dnf` 主机只有模拟测试；在 amd64 上只运行了上面的 `check` 和 `prepare --dry-run` 演练。发布镜像的 keyless 校验尚未在真实主机上运行。首次安装前，请在一台与生产相同的一次性虚拟机上演练。
- 旧应用前的 passkey 登录和 DBSC 已有模块，但网关在默认安装中尚未挂载它。
