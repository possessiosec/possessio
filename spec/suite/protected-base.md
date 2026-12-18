# Protected base on the edge and gate machine (`BK-PB`)

**English** · [Português (Brasil)](protected-base.pt-BR.md)

Decision: [S-0053](adr/S-0053-protected-base.md). Code: `deploy/container/install.sh` (`detect_base`, `apply_tetragon`),
`deploy/hardening/compose/start.sh`, `deploy/hardening/tetragon/standalone/`, `deploy/hardening/shirudo/`.
Legacy web server: `deploy/hardening/shirudo/possessio-legacy-web*`, `go/sensor/internal/osupdates/`.
Lab: `deploy/hardening/lab/protected-base/` (phases `upatch` and `legado`).

## 1. Why

Envoy, the WAF and the gate are the first code an attacker reaches. Every suite control (DPoP, mTLS, WAF, L7 limits,
challenge) runs inside or behind them, so an unknown exploit in the edge's HTTP/2 or TLS parsing that becomes code
execution is past all of them at once. Patching closes a known flaw; for the unknown one, the protection has to come
from below the process: the operating system must refuse what an exploited edge process does next. In practice that
is two things: opening a shell or running a dropped tool (exec), and calling out to the attacker (reverse shell,
second-stage download, exfiltration).

## 2. Two levels

| Level | What it is | When |
|---|---|---|
| Full | Shirudo with its chain confirmed by `shirudo status --check` and the suite's upatches `possessio-edge-exec` and `possessio-edge-egress` loaded | Host with a kernel carrying the signed BPF loader ABI, TPM 2.0 and UKI under Secure Boot (Shirudo's own requirements) |
| Provisional | Tetragon with the suite's standalone policies for exec and outbound connections of `envoy`, `possessio-gate` and `possessio-waf`, monitor first, then enforce (Sigkill) | Every other supported host, until Shirudo runs on distribution kernels |
| None | Refused | — |

The full base refuses the action (`EPERM`) before it happens; the provisional base kills the process at the hook,
which also stops the action but restarts the container, so a repeated exploit becomes a way to take the edge down.
Both are recorded. Lab results: [deploy/hardening/lab/protected-base](../../deploy/hardening/lab/protected-base/README.md).

## 3. Requirements

| ID | Rule |
|---|---|
| BK-PB01 | The protection machine (edge, WAF, gate) only receives Possessio on a protected base. `install.sh check` and `apply` block without one and offer no option to skip it. On the legacy server the base is the operator's choice (§6): the sensor stays without eBPF (S-0026) and works the same with or without Shirudo. |
| BK-PB02 | The full base counts only when the `shirudo` command answers `status --check` with success and `upatch list` shows `possessio-edge-exec` and `possessio-edge-egress`. |
| BK-PB03 | A Shirudo directory without the command, or a `status --check` that fails, does not count as a base. A failed check blocks (tampered chain or boot without init). |
| BK-PB04 | The suite ships the two upatches as BPF LSM sources (`deploy/hardening/shirudo/`). The operator builds and signs them with their own ML-DSA-87 key; the suite never signs for the operator. The edge process is recognised by its executable file (`mm->exe_file`), not by `comm`. |
| BK-PB05 | On a host with Shirudo the installer refuses `--tetragon` (Shirudo refuses unsigned BPF loads); containment comes only from the upatches. |
| BK-PB06 | On a provisional base, `apply` without `--tetragon` installs the policies in monitor the first time and keeps enforce once it is in place; enforce only after a monitor round (BK-CD27). `host.env` records `POSSESSIO_BASE` and `POSSESSIO_BASE_MODE`. |
| BK-PB07 | Outbound connections of `envoy`, `possessio-gate` and `possessio-waf` are allowed only to loopback, the Docker networks (172.16.0.0/12) and the host's destinations given with `--egress-allow` (IPv4 CIDRs, prefix /8 or longer; the backend and the KMS proxy). Anything else is an event in monitor and Sigkill or `EPERM` in enforce. |
| BK-PB08 | `start.sh` refuses a host prepared by the installer whose `host.env` has no protected base; a provisional base in monitor starts with a warning that post-exploitation is only recorded. The wizard summary shows the level. |
| BK-PB09 | The suite ships two more upatches for a legacy web server protected by Shirudo: `possessio-legacy-web-exec` (the web server and every process descending from it, up to eight levels, execute only the programs in a list fixed at build time; empty list = no exec) and `possessio-legacy-web-egress` (they connect only to loopback, the private networks and a list fixed at build time; the private networks can be removed). The web server is recognised by the executable file of the process or of an ancestor: `apache2`, `httpd`, `nginx`, `lighttpd`, `php-fpm*`, `php-cgi*`. The legacy host's own processes (database, the Possessio sensor, fence and heal) are not affected. |
| BK-PB10 | The legacy sensor reports Shirudo in its daily `os_updates` event, read from files only (BK-N271): present (its files or units), BPF LSM active (`/sys/kernel/security/lsm`), TPM (`/dev/tpmrm0`), signed loader options on the kernel command line, and `ready` = `yes` only with the three. It never runs `shirudo` and loads no BPF. The collector forwards it. |
| BK-PB11 | When the legacy host's release is out of support, unknown to the table, or ends support within a year, the report recommends the release to move to: `min_supported` (the oldest of the same family with more than a year of support), `recommend` and `recommend_eol` (the one with the longest support). A family with no stable release left points to a compatible one (CentOS to Rocky Linux; CentOS Stream is a preview, not a target). Nothing is recommended while the host has more than a year left. Shirudo needs a recent kernel, so an unsupported legacy host can only get the base after this upgrade. |
| BK-PB13 | With no Shirudo command and no Tetragon agent, `install.sh prepare` and step 4 of the wizard install Tetragon (`deploy/container/base-install.sh`) before the hardening: the release package of the pinned version from `github.com/cilium/tetragon`, its pinned SHA-256 checked before extracting, entries outside the package's own tree refused, files copied the way the package's `install.sh` does without running it, `tetragon.service` enabled and started, and the agent's socket awaited. A Tetragon unit that is installed but stopped is only started. `POSSESSIO_BASE_INSTALL=no` turns the installation off. |
| BK-PB14 | Before downloading, the installer checks Tetragon's minimum requirements: Linux on amd64 or arm64; kernel 5.4 or newer (4.18 on Enterprise Linux 8, which carries the backports); BTF at `/sys/kernel/btf/vmlinux`; `CONFIG_BPF`, `CONFIG_BPF_SYSCALL`, `CONFIG_BPF_EVENTS` and `CONFIG_KPROBES` when the kernel config is readable; lockdown not in `confidentiality`; not inside a container; systemd; `tar`, `sha256sum` and `curl` or `wget`; 400 MiB free in `/usr/local` and 200 MiB in the temporary directory. When any is missing it installs nothing, stops and lists each unmet requirement with what the host has and what to do, plus why Shirudo is not installed by script. `install.sh check` shows the same list. |
| BK-PB15 | The installer never installs Shirudo (it replaces the kernel and the boot chain). A `shirudo` command on the host means Tetragon is not installed; the full base is then checked by BK-PB02. |

## 4. Acceptance criteria

1. A host with neither Shirudo nor Tetragon is refused by `check` and `apply`, and `install.sh` has no option to skip
   the base (`install.test.sh`).
2. A Shirudo host with a failed `status --check`, or without the suite's upatches, is refused; with both, the base is
   full and no Tetragon policy is installed (`install.test.sh`).
3. On a provisional base the outbound policy carries loopback, the Docker networks and `--egress-allow`, and the
   monitor policies leave when enforce comes in (`install.test.sh`, `tetragon.test.sh`).
4. `start.sh` refuses a prepared host without a base (`start.test.sh`).
5. In the lab, a network exploit against an edge service that turns into command execution is stopped by the base:
   the shell is not opened and the reverse connection is not made, with the event recorded (`deploy/hardening/lab/protected-base`).
6. In the lab, a legacy PHP site with command injection and a planted web shell, under the legacy upatches: the
   legitimate function (ping through the shell) still works, the injected commands and interpreters return
   `Operation not permitted`, the web shell cannot reach the attacker, an allowed peer is still reachable and the web
   server stays up (lab phase `legado`).
7. The sensor recommends Rocky Linux 8 (oldest) and 10 (longest) for CentOS 6 and 7, Ubuntu 24.04 and 26.04 for
   Ubuntu 14.04 and 16.04, nothing for Ubuntu 24.04; it reports Shirudo `ready` only with BPF LSM, TPM and the signed
   loader options (`go/sensor/internal/osupdates/advise_test.go`).

## 5. Threats

| ID | Threat | Mitigation | Rules | Residual |
| --- | --- | --- | --- | --- |
| ST-620 | An unknown flaw in the edge's HTTP/2 or TLS handling gives the attacker code execution in Envoy, the gate or the WAF, and they open a shell | The base refuses (Shirudo) or kills (Tetragon) any exec by those processes | BK-PB01, BK-PB02, BK-PB06 | Medium: code that stays in memory, without exec, still runs with the process's rights; the container's seccomp, AppArmor and read-only filesystem (S-0028) limit it |
| ST-621 | The exploited edge process calls out to the attacker (reverse shell, second-stage download, exfiltration) | Outbound connections only to loopback, Docker networks and the host's destinations | BK-PB07 | Medium: a destination inside 172.16.0.0/12 or in `--egress-allow` is still reachable; on the provisional base the TCP handshake completes before the Sigkill (lab), so the attacker learns the exploit worked but gets no data |
| ST-622 | An attacker with root on the host unloads the provisional base (stops Tetragon) | Shirudo seals the BPF keyring at boot and refuses unsigned loads; the provisional base is marked as such everywhere | BK-PB02, BK-PB06 | High on the provisional base: root can stop Tetragon; Shirudo's own documentation says a kernel exploit or a trusted signed module still bypasses it |
| ST-623 | A fake Shirudo (a directory or a script) makes the host look protected | Only the exit code of `status --check` and the loaded upatch list count; a directory alone is a warning | BK-PB02, BK-PB03 | Low: a forged `shirudo` binary in `PATH` needs root, which ST-622 already covers |
| ST-624 | Shirudo breaks other eBPF tools on the host (Cilium, Falco, a standalone Tetragon) and the operator turns it off | The installer refuses Tetragon on a Shirudo host and says why | BK-PB05 | Medium: hosts that need unsigned eBPF tools cannot use the full base yet |
| ST-625 | A malicious upatch signed with a stolen key is loaded on the edge host | The suite never signs upatches; the key is the operator's, with the Shirudo signing and attestation flow | BK-PB04 | Medium: depends on the operator's key custody |
| ST-626 | An enforce policy with the backend or KMS proxy missing from `--egress-allow` kills the edge on legitimate traffic | Monitor first; enforce only after a monitor round; the monitor events show the missing destination | BK-PB06, BK-PB07 | Low |
| ST-627 | A web shell or command injection in the legacy web application runs commands, interpreters or download tools | With Shirudo on the legacy host, the web server and its descendants execute only the listed programs | BK-PB09 | Medium: shell builtins still run when the shell is listed (writing a file, for example; the sensor's file integrity watch sees the web root), and PHP code inside the server is not an exec |
| ST-628 | The compromised legacy web server calls out to the attacker (reverse shell from PHP, second-stage download) | Connections from the web server and its descendants only to loopback, private networks and the list | BK-PB09 | Medium: a private network is still reachable unless removed at build time; a public DNS resolver must be listed |
| ST-629 | The legacy host stays on an unsupported release, where Shirudo cannot run and known flaws are not fixed | The sensor raises `os_unsupported` and recommends the supported release to move to | BK-PB10, BK-PB11 | Medium: the upgrade is the operator's; the sensor never changes the host |

Denial of service against HTTP/2 (rapid reset, CONTINUATION flood) is not post-exploitation and stays with S-0029.

## 6. Legacy web server

The legacy server keeps its rule: Possessio does not change it and its sensor uses no eBPF. What changes is that
when the operator chooses to protect that server with Shirudo, the suite gives the upatches for the web server
(BK-PB09) and the sensor shows whether the host is ready for Shirudo and which release to move to when it is not
(BK-PB10, BK-PB11). Most legacy servers run releases older than Shirudo's requirements (recent kernel, TPM 2.0,
signed boot, systemd 256 or newer), so the usual path is: the sensor recommends the release, the operator upgrades,
then installs Shirudo with these upatches.

Where the legacy kernel runs eBPF (5.8 or newer with BTF) and Tetragon is installed, the legacy server does not have
to wait for Shirudo: [shirudo-legacy.md](shirudo-legacy.md) (`BK-SL`) learns the worker's profile in observation,
refuses outside it after the promotion rules, and locks the application port to the edge.

## 7. Implementation status

| ID | Status | Where | What is still missing |
|---|---|---|---|
| BK-PB01 | implemented | `install.sh` `detect_base` | — |
| BK-PB02 | implemented | `install.sh` `detect_base` | Not run against a real Shirudo yet (stub in the tests) |
| BK-PB03 | implemented | `install.sh` `detect_base` | — |
| BK-PB04 | partial | `deploy/hardening/shirudo/*.bpf.c`, README; lab phase `upatch` | Compiled and verified as a plain BPF LSM on Ubuntu 24.04 (kernel 6.8): exec and outbound refused with `EPERM`, allowed peer still reachable. Not yet built, signed and loaded with the Shirudo toolchain (needs its signed-loader kernel and TPM) |
| BK-PB05 | implemented | `install.sh` `detect_base` | — |
| BK-PB06 | implemented | `install.sh` (auto mode), `host.env` | — |
| BK-PB07 | implemented | `tetragon/generate.sh` (standalone egress), `install.sh` `apply_tetragon` (`--egress-allow`) | IPv6 destinations not filtered by the Tetragon policy |
| BK-PB08 | implemented | `start.sh`, `wizard.sh` | — |
| BK-PB09 | partial | `deploy/hardening/shirudo/possessio-legacy-web*`; lab phase `legado` | Verified as a plain BPF LSM on Ubuntu 24.04 (kernel 6.8) with an Apache and PHP container; not yet built and signed with the Shirudo toolchain |
| BK-PB10 | implemented | `osupdates.go` (`shirudo`), collector | Console view of the fields comes with the console branch |
| BK-PB11 | implemented | `osupdates.go` (`advise`), collector | The table is the sensor's end-of-support table (BK-N274) |
| BK-PB13 | implemented | `deploy/container/base-install.sh`, `install.sh prepare`, `wizard.sh` step 4 | Checked with dry-run and fake hosts in `install.test.sh`; not run against a real VM |
| BK-PB14 | implemented | `base-install.sh` (`unmet`), `install.sh` `detect_base` | — |
| BK-PB15 | implemented | `base-install.sh` | — |
