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

磁盘之所以大：安装程序要为四个版本的镜像预留空间（当前版本、前两个版本和更新金丝雀），为审计轨迹（最少保留 400 天）、事务、WAF 日志、抓包、数据库和收集器设置配额，并保留最后一块余量，保证磁盘永远不会写满。内存按每个服务的上限、金丝雀运行期间的副本以及系统的 2 GB 累加。可选的 Keycloak 还需要额外 2 GB。`install.sh check` 会显示精确数字以及还差多少。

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

| 键 | 可接受的值 | 默认值 |
|---|---|---|
| `POSSESSIO_SSH_PORT` | `sshd` 将监听的端口；防火墙会关闭其他所有端口 | `sshd` 当前监听的端口（`sshd -T`），否则 22 |
| `POSSESSIO_AUTO_REBOOT` | `yes` 允许向导在更新需要时自行重启（等同于 `--reboot`） | 空：以退出码 3 停止并等待你 |
| `POSSESSIO_APPS` | 经过此边缘的应用数量，`1` 到 `9` | `1` |
| `POSSESSIO_APP_<n>_NAME` | 短名称，`[a-z][a-z0-9-]{0,30}` | `app<n>` |
| `POSSESSIO_APP_<n>_HOST` | 客户端使用的公共 DNS 名称 | `app<n>.example.com` |
| `POSSESSIO_APP_<n>_UPSTREAM` | 内部目标，`http[s]://host[:port]` | `http://10.0.0.10:80` |
| `POSSESSIO_APP_<n>_PREFIX` | 网关保护的路径，以 `/` 开头 | `/` |
| `POSSESSIO_EDGE_CLIENT_IP` | `direct`（客户端直连此边缘）、`cloudflare`（只有 Cloudflare 的地址段连接；客户端地址取自 `X-Forwarded-For`）、`proxies`（其他代理或负载均衡器） | `direct` |
| `POSSESSIO_EDGE_PROXY_CIDRS` | 使用 `proxies` 时：代理的 IPv4 地址段，逗号分隔 | 空 |
| `POSSESSIO_EDGE_PROXY_HOPS` | 使用 `proxies` 时：从右数 `X-Forwarded-For` 的跳数，`1` 到 `3` | `1` |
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

一切从**观察模式**开始，始终拒绝的内容除外（格式错误的请求、流量限制、IIS/ASP.NET 平台的拒绝规则）。

| 部分 | 何时开始拦截 |
|---|---|
| WAF（Coraza + OWASP CRS） | 自动切换：72 小时后，且至少有 10,000 个请求、来自 50 个来源、误报率不超过 0.1%。 |
| 按路由学习的规则 | 自动切换，且只用于收紧：14 天后（最少 7 天），1,000 个样本、50 个用户、覆盖应用的两个周期。如果拒绝数激增会自动回退。放宽总是需要人工操作。 |
| 任何处于观察模式的路由 | 观察模式有负责人，最长 30 天到期。到期后切换为拦截，并在到期前 7 天和 1 天发出提醒。 |
| 浏览器签名（与浏览器绑定的 cookie） | 由运维人员在确认用户浏览器已注册密钥后决定。 |

**发生安全事件时**，在启用浏览器签名拦截之前，请让应用的所有会话失效并轮换其密钥（IIS/ASP.NET 中为 `machineKey`）。在拦截模式下，第一个出示某个 cookie 的浏览器将拥有它。

## 5. 如何回退

- **让防护退出流量路径：** 把 DNS 或 CDN 回源重新指向旧服务器。所需时间等于 DNS 的 TTL；使用 Cloudflare 代理时只需几秒。
- **停止整套服务：** `sudo /opt/possessio/current/deploy/hardening/compose/start.sh --down`。
- **把某个应用切回观察模式：** 编辑 `/etc/possessio/apps.env`（控制台会生成该文件），然后在虚拟机上运行 `sudo deploy/container/apps.sh apply`；它会显示差异并保存旧版本。
- 重装之前先保存虚拟机日志。

没有卸载命令。要从头开始，请新建一台虚拟机。

### 备份

在手动更新之前、重新运行向导之前以及定期地，复制机器的状态。先停止服务，以便 PostgreSQL 以一致的状态被复制：

```bash
sudo systemctl stop possessio-stack.service possessio-waf-log.service
sudo test -d /srv/possessio/vault && sudo docker stop possessio-vault   # 仅限本地 Vault
sudo sh -c 'umask 077; set --
  for d in /etc/possessio /srv/possessio /var/lib/possessio /var/lib/possessio-install; do
    [ -e "$d" ] && set -- "$@" "$d"
  done
  exec tar -czf possessio-backup-$(date -u +%Y%m%d).tar.gz "$@"'
sudo test -d /srv/possessio/vault && sudo /opt/possessio/current/deploy/container/vault-local.sh up   # 仅限本地 Vault：启动并解封
sudo systemctl start possessio-stack.service possessio-waf-log.service
sudo test -d /srv/possessio/vault && sudo /opt/possessio/current/deploy/container/vault-local.sh connect   # 仅限本地 Vault
```

| 路径 | 保存的内容 |
|---|---|
| `/etc/possessio` | 配置（`host.env`、`apps.env`、WAF、网关）、内部 PKI 和 CA、密钥 |
| `/srv/possessio` | 数据：PostgreSQL、网关决策日志（审计轨迹）、收集器、控制台、WAF 日志；使用本地 Vault 时还包括其数据和解封密钥 |
| `/var/lib/possessio` | 更新和运维状态；仅在以自动更新（`--auto-update`）安装时存在 |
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

## 7. 已知限制

- **在一台 Ubuntu 24.04 amd64 虚拟机（4 vCPU、16 GB）上的演练：** `check` 识别了系统、内核、Docker、Compose 和内存，并列出每个阻断项及其原因；要求的磁盘为 73 GiB（因此最低为 80 GB）；`prepare --dry-run` 列出了更新、sysctl、auditd、chrony、ufw 和 Docker 加固。安装程序的离线测试通过。演练没有重启机器、没有加载 AppArmor，也没有启动镜像。
- 安装程序有针对模拟主机（`sh` 和 `dash`）的自动化测试，并在一台真实的 Ubuntu arm64 虚拟机上验证过。SELinux 和 `dnf` 主机只有模拟测试；在 amd64 上只运行了上面的 `check` 和 `prepare --dry-run` 演练。发布镜像的 keyless 校验尚未在真实主机上运行。首次安装前，请在一台与生产相同的一次性虚拟机上演练。
- 旧应用前的 passkey 登录和 DBSC 已有模块，但网关在默认安装中尚未挂载它。
