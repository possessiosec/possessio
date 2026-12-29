# 图解导览

[English](../visual-tour.md) · [Português (Brasil)](../pt-BR/visual-tour.md) · [Español](../es/visual-tour.md) · **简体中文**

本页汇集 Possessio 的示意图、动画和实测结果。图中文字为英文。每个数字都来自一次实验室运行或对仓库的统计，正文会说明来源。虚线或点线框表示仅有规范或可选的部分；哪些已经交付，以[现状与路线图](roadmap.md)为准。

## 需要准备的机器

<img src="../visual/en/machine.svg" width="1000" alt="保护机器。最低配置（低于此安装程序会拒绝）：Ubuntu Server 24.04 LTS amd64，3 vCPU（启用主动欺骗时 4 个），8 GB 内存，80 GB SSD。生产推荐：4 vCPU，16 GB，120 GB SSD。">

| | 最低（低于此安装程序拒绝） | 生产推荐 |
|---|---|---|
| 系统 | Ubuntu Server 24.04 LTS，amd64 | Ubuntu Server 24.04 LTS，amd64 |
| vCPU | 3（启用主动欺骗时 4 个） | **4** |
| 内存 | 8 GB | **16 GB** |
| 磁盘 | 80 GB SSD | **120 GB SSD** |
| 网络 | 仅供 CDN 使用的公网 IP，或位于负载均衡器之后 | 同左，使用固定 IPv4 |

也可以使用启用 SELinux `enforcing` 的 RHEL、Rocky Linux 或 AlmaLinux 9（amd64）；完整的受支持系统列表见 [README](../../README.zh-Hans.md#安装)。磁盘需要容纳四个镜像版本（当前版本、两个旧版本和更新金丝雀）、审计配额以及一份防止写满的预留空间；`install.sh check` 会给出你这台机器的精确数字。遗留 Web 服务器只安装只读的传感器。

## 一个请求如何通过

<img src="../visual/en/request-flow.gif" width="900" alt="动画：设备、边缘、Envoy、WAF、gate 和遗留应用。每种攻击都停在拒绝它的那一层，确定的攻击被引导到欺骗区。">

每一层都先拒绝代价低的请求，代价高的检查只对通过的请求运行。现有边缘（CDN、F5 等）吸收流量；Envoy 施加低成本限制；WAF 拦截已知攻击；gate 检查设备持有和路由契约；传感器在遗留服务器上监视绕过 gate 的行为。

## 用通行密钥为遗留账号重新登记

<img src="../visual/en/reonboarding.gif" width="900" alt="动画：先创建与设备绑定的通行密钥，再走原有登录；Possessio 记录哪个通行密钥登录了哪个账号；攻击信号会暂停凭据；受攻击时要求通行密钥加 DBSC，且每台设备只能访问一个账号。">

先通行密钥，再走遗留系统原有的登录：由绑定关系决定谁能进入哪个账号。虚线框（把可疑设备引导到欺骗区而不是直接拒绝）目前只有规范，尚无代码。

## 套件地图

<img src="../visual/en/suite-map.svg" width="1240" alt="Possessio 全部模块的地图，每个方块标有模块名。">

## 护盾，逐层展开

<img src="../visual/en/shield.svg" width="1260" alt="护盾示意图：从来访者到遗留应用和运维。">

## 各组件运行在哪里

<img src="../visual/en/deployment.svg" width="1000" alt="保护机器上的容器，以及带传感器和可选 fence 的遗留 Web 服务器。">

## 模块视图

<img src="../visual/en/architecture.svg" width="1000" alt="简化的 C4 第 2 层视图。">

## 实测结果

每项测量的细节（机器、运行次数和局限）见[英文版](../visual-tour.md#measured-results)。

<img src="../visual/en/chart-tarpit.svg" width="520" alt="欺骗区的渐进式减速：每个攻击者请求从约 0.1 秒增加到 15 秒。">

<img src="../visual/en/chart-dos-cpu.svg" width="440" alt="单一来源洪泛时遗留系统的 CPU：50%、16%、6%。"> <img src="../visual/en/chart-dos-p99.svg" width="440" alt="合法用户的 p99：256 ms、96 ms、92 ms。">

<img src="../visual/en/chart-slowloris.svg" width="440" alt="被占住的慢速连接：600、0、0。"> <img src="../visual/en/chart-costly-route.svg" width="440" alt="高开销路由：每秒处理的合法请求（共 20 个）为 1.4、1.5、1.4。">

<img src="../visual/en/chart-gate-latency.svg" width="440" alt="gate 决策时间 p99：1.8 ms。"> <img src="../visual/en/chart-gate-memory.svg" width="440" alt="gate 内存：24 MB。">

<img src="../visual/en/chart-path-signal.svg" width="440" alt="路径信号：合法用户 0.15%，攻击 100%。">

<img src="../visual/en/chart-battery.svg" width="440" alt="攻击测试集：205 个用例，19 个真实缺陷，1 个设计缺陷。"> <img src="../visual/en/chart-poc-lab.svg" width="440" alt="概念验证实验室：143 次攻击，0 个缺口。">

<img src="../visual/en/chart-ai-threats.svg" width="900" alt="20 种 AI 威胁：按三个问题给出的定性评级。">

20 种 AI 威胁的评级是定性的，基于威胁模型、规范和代码得出，并非生产环境测量。

## 欺骗反情报

<img src="../visual/en/deception-counterintelligence.svg" width="1008" alt="隔离的欺骗区。已有：合成数据和诱饵凭据。计划中（虚线）：每个攻击者一个一致的世界、保留的状态、与应用相似的回答、隔离区被试探时通知团队和 SIEM，以及从外部衡量的独立检测器。">

谨慎的攻击者或 AI 代理会检查自己面对的是应用还是仿制品。计划是让隔离区通过这种检查并向团队报告。虚线框尚无代码；其依赖见[状态与路线图](roadmap.md)。
