# Container delivery of the protection stack

**English** · [Português (Brasil)](container-delivery.pt-BR.md)

> Draft 0.2.0 · 2026-11-29 · reference implementation in [`deploy/container/`](../../deploy/container/README.md) (status in §7). Decision: [S-0040](adr/S-0040-container-delivery.md). Builds on [hardening.md](hardening.md) (S-0011) and [edge-exploit-hardening.md](edge-exploit-hardening.md) (S-0028). Where the two languages differ, English prevails.

## 1. Why

The protection stack (edge proxy, WAF, gate, identity provider, Redis, PostgreSQL) runs on its own machine in front of the web server, as a reverse proxy. Only `possessio-sensor` and, optionally, the fence go on the legacy server; they already ship as self-contained packages for every CPU and distribution (S-0026). The stack itself ships as signed container images plus one installer that reads the host and prepares it. A virtual appliance (`.ova`) and native packages for the stack are out of scope for now.

The hardening of S-0011 only protects when the host can enforce it: an AppArmor profile on a host without AppArmor, a SELinux label on a host in permissive mode, or a profile under a rootless runtime that ignores it all look applied and protect nothing. And a container is only as safe as the kernel and the packages under it. The installer therefore does three things in order: it brings the operating system up to date, it hardens it, and only then does it install the stack, refusing whenever the host cannot enforce what the stack needs.

## 2. Scope

| In | Out |
|---|---|
| Images of the suite for `linux/amd64` and `linux/arm64`; third-party images pinned by digest for both | `.ova`, native packages of the stack, 32-bit and `armv7` hosts (the sensor covers them) |
| `host-prepare.sh`: every pending update, reboot when needed, an operating system hardening baseline, on the protection machine only | Updating or changing the legacy server: there the sensor only reports what is pending (S-0040, variant A) |
| `install.sh`: detection of distribution, CPU, container runtime, Compose, LSM, seccomp, cgroups, eBPF, Tetragon, Falco and Shirudo; host preparation | Installing Docker, Podman, the kernel or the LSM itself |
| Compose production profile of S-0011, with the LSM chosen by the installer | Kubernetes (already in `deploy/hardening/k8s`) |
| Release bundle with checksums, signed in the release | Secret and certificate issuance (Vault Agent, SPIRE, step-ca, as in S-0011) |

## 3. Requirements (`BK-CD`)

### Images

| ID | Rule |
|---|---|
| BK-CD01 | Every suite image (gate, WAF, telemetry, console, collector, CLI, Keycloak, JVM services) is published as one multi-platform index with `linux/amd64` and `linux/arm64`, built without CPU emulation: Go cross-compiled on the build platform, JVM stages on the build platform (bytecode has no CPU), only the final `COPY` into the target-platform base. |
| BK-CD02 | Every base and third-party image in `images.lock` is a multi-platform index that contains both platforms; `build.sh` refuses to build otherwise. |
| BK-CD03 | The release records the index digest of each image in `release.env`; the production profile takes them only from there or from the operator, never a tag (BK-H21). |
| BK-CD04 | On an isolated network the images may be verified by a pinned public key instead of keyless (`key-offline` in the trust policy). The mode is explicit per registry prefix, the key file must exist, and no transparency log is consulted; it is meant for air-gapped sites and laboratories. |

### Host detection (`install.sh check`)

| ID | Rule |
|---|---|
| BK-CD10 | The host must be Linux. The CPU is read with `uname -m`: `x86_64` → `amd64`, `aarch64`/`arm64` → `arm64`. Any other CPU is refused, pointing to the sensor packages. CPU emulation registered in `binfmt_misc` (QEMU) is reported as a warning, because it lets a wrong-platform image run silently. |
| BK-CD11 | Only a closed list of distributions and versions is accepted on the protection machine, each until the end of its vendor's public support (Ubuntu 22.04, 24.04 and 26.04 LTS; Debian 12 and 13; RHEL, Rocky, AlmaLinux and Oracle Linux 8 to 10; CentOS Stream 9 and 10; Amazon Linux 2023; openSUSE Leap 16.0; SLES 15 SP7 and 16). Anything else, a listed version past its date, a non-LTS release, Fedora and Alpine (no systemd for the baseline, no LSM by default; it stays a sensor platform) is refused without any option to force it, and the message says why and lists what is accepted today. |
| BK-CD12 | The runtime is Docker Engine ≥ 20.10 in rootful mode, driven by Compose v2 ≥ 2.20 (Docker plugin or standalone `docker-compose`). `DOCKER_HOST` may only be a local `unix://` socket. A rootless runtime is refused on an AppArmor host (the profiles cannot be applied) and accepted with a warning on an enforcing SELinux host. Podman is detected and refused with the reason and what to install (BK-CD67). When no Docker is present, `install.sh prepare` and the wizard install Docker Engine and the Compose plugin from Docker's official repository on Ubuntu 24.04 and RHEL, Rocky and AlmaLinux 9 (amd64, arm64), trusting the repository key only after its fingerprint matches the pinned one (`9DC85822…0EBFCD88` for apt, `060A61C5…621E9F35` for rpm); no downloaded script runs. An existing Docker is only checked, never upgraded or replaced: below the minimum the installer stops and says what to upgrade. Distribution `containerd`, `runc`, `podman` or `docker.io`, which Docker's `containerd.io` would replace, stop the installation instead of being removed. `POSSESSIO_DOCKER_INSTALL=no` turns it off. |
| BK-CD13 | The LSM is decided from what the runtime reports it enforces (`docker info` / `podman info` security options), confirmed by the kernel: **apparmor** when the runtime lists AppArmor and the kernel has it enabled; **selinux** when the runtime lists SELinux and `/sys/fs/selinux/enforce` is `1`. Permissive SELinux, or SELinux in the kernel but not in the runtime (Docker without `selinux-enabled`), counts as **none**. **none** is refused unless the operator passes `--accept-no-lsm`, which is written to `host.env` with the date. |
| BK-CD14 | The runtime must report seccomp, and the kernel must have seccomp filters (`Seccomp:` in `/proc/self/status`); otherwise refused. |
| BK-CD15 | cgroup v2 (`/sys/fs/cgroup/cgroup.controllers`) is expected for the memory and `pids` limits; v1 is a warning. |
| BK-CD16 | eBPF and Tetragon are reported: kernel version, BTF (`/sys/kernel/btf/vmlinux`), and a Tetragon agent (socket, export file or policy directory). Falco is reported as present or absent only. The protected base (Shirudo or Tetragon) is required by S-0053 (`BK-PB*`). |
| BK-CD17 | The host has `cosign` at the version pinned in `tools/ci/versions.env`, because the start script verifies every image (BK-H22). `--install-cosign` downloads that version from the project's release page and installs it only if its SHA-256 matches the value pinned in the installer. |
| BK-CD18 | The installer reports, as warnings: clock not synchronized, less than 8 GiB of memory (the sum of the profile's limits is 7.75 GiB), port 8443 already in use, and the secrets, configuration files and internal certificates the operator still has to provide. |
| BK-CD19 | `check` exits 0 when nothing blocks, 1 when something does, 2 on usage error, and `--json` prints one object with every finding (`id`, `level` = `ok`/`warn`/`block`/`info`, `detail`). |

### Host preparation (`install.sh apply`)

| ID | Rule |
|---|---|
| BK-CD20 | `apply` runs `check` first and stops on any blocking finding, including those of §3 "Operating system" (BK-CD40). It is idempotent, and `--dry-run` prints every action without doing it. |
| BK-CD21 | It writes only inside a fixed list: `/etc/possessio`, `/srv/possessio`, `/opt/possessio`, `/run/possessio-secrets`, `/etc/tmpfiles.d/possessio.conf`, `/etc/apparmor.d/possessio-*`, `/etc/tetragon/tetragon.tp.d/possessio-*`, `/etc/systemd/system/possessio-stack.service`, `/usr/local/bin/cosign` (only with `--install-cosign`), and SELinux file contexts for those directories. It never disables or relaxes an LSM, never changes the runtime's configuration, and never opens a firewall port. |
| BK-CD22 | AppArmor hosts: the profiles `possessio-default`, `possessio-envoy` and `possessio-waf` are copied to `/etc/apparmor.d` and loaded in enforce mode (`apparmor_parser -r`); the load is checked in `/sys/kernel/security/apparmor/profiles`. Complain mode is used only when the operator asks for it (`--apparmor-mode complain`), and `check` then reports the edge as not confined. |
| BK-CD23 | SELinux hosts: the stack's directories get the `container_file_t` type as persistent file contexts (`semanage fcontext` + `restorecon`; `chcon` with a warning when `semanage` is missing), and every service runs with `label=type:container_t` (MCS separation per container). The edge keeps its own seccomp profiles. |
| BK-CD24 | The edge seccomp profiles are installed root-owned, mode 0644, in `/etc/possessio/seccomp`. |
| BK-CD25 | `host.env` (mode 0644, no secret) records the decisions: CPU, LSM and the `security_opt` value of each zone, the Compose command, the socket, the trust policy, the signer identity, the acceptance of `--accept-no-lsm` if any. `start.sh` reads it, only known keys and without executing it, refuses an LSM value that is not one of the suite's, and lets the environment take precedence. The Compose file stays the same on every host. |
| BK-CD26 | Data directories are created with the owner the image expects (PostgreSQL 70:70, mode 0700); `/run/possessio-secrets` is recreated at boot through `tmpfiles.d`, mode 0700. Missing secrets and certificates are listed by `check`, never created. |
| BK-CD27 | Tetragon policies are installed only with `--tetragon monitor` or `--tetragon enforce` and only where an agent was detected. Outside Kubernetes they filter by the component's binary (no pod labels). `enforce` is refused unless the monitor policies were installed in an earlier run, and replaces them. |
| BK-CD28 | `--systemd` installs `possessio-stack.service`, which runs `start.sh` (verification before start) after the runtime and the network are up, and stops the stack with `start.sh --down`. |

### Operating system (`install.sh prepare`, `host-prepare.sh`)

These rules apply to the protection machine only. On the legacy server nothing is updated or changed; the sensor reports what is pending.

| ID | Rule |
|---|---|
| BK-CD40 | `install.sh check` (and therefore `apply`) blocks while the host has pending package updates, while a reboot is pending, or while any item of the baseline (BK-CD44..CD52) is not in force. Not knowing whether updates are pending (package cache older than 24 h, repository unreachable) blocks too. |
| BK-CD41 | `prepare` refreshes the package lists and applies every pending update with the distribution's own tool (`apt-get dist-upgrade`, `dnf upgrade --refresh`, `zypper update`, `apk upgrade`), keeping the configuration files the operator changed. |
| BK-CD42 | A reboot is pending when the package manager says so (`/var/run/reboot-required`, `needs-restarting -r`) or when a newer kernel is installed than the one running. `prepare` then exits with code 3 and does not harden yet; the operator reboots and runs it again. |
| BK-CD43 | A host without access to its repositories (an air-gapped site with a mirror under maintenance) can be released only with `--accept-no-updates REASON`, which is recorded with the date in `/etc/possessio/accept-no-updates` and reported by `check` as a warning, never silently. |
| BK-CD44 | sysctl: `kernel.kptr_restrict=2`, `kernel.dmesg_restrict=1`, `kernel.unprivileged_bpf_disabled=1`, `kernel.yama.ptrace_scope=2`, `kernel.randomize_va_space=2`, reverse path filter on, redirects and source routes off, martians logged, SYN cookies on, protected hard and symbolic links, `fs.suid_dumpable=0`. The values are checked live, after the firewall applied its own. |
| BK-CD45 | SSH: no root login, at most 3 authentication attempts, no X11 or agent forwarding, TCP forwarding only local (the operator's `ssh -L` to the console; never remote), idle timeout, verbose logging. Password authentication is switched off only when some account has an `authorized_keys`; otherwise it stays and `check` warns, so that the operator is never locked out. The configuration is validated with `sshd -t` before the reload. |
| BK-CD46 | Unused filesystems and protocols cannot be loaded: cramfs, udf, dccp, sctp, rds, tipc, usb-storage. |
| BK-CD47 | `auditd` is enabled with rules for identity files, sudoers, the SSH configuration, time changes, kernel module loading, the stack's directories and the runtime's socket. |
| BK-CD48 | Automatic security updates are on (`unattended-upgrades` with its timers, `dnf-automatic` with `upgrade_type = security`), without automatic reboot. |
| BK-CD49 | A clock synchronization service is active (chrony or systemd-timesyncd). |
| BK-CD50 | The LSM is enforcing now and at boot: the AppArmor service enabled, or SELinux `enforcing` in `/etc/selinux/config` and in the running kernel. |
| BK-CD51 | A host firewall denies inbound by default and allows only the SSH port, the edge (8443) and the ports the operator names (`ufw` or `firewalld`). |
| BK-CD52 | Process core dumps are off (limits and systemd-coredump). Docker, when present, runs with `live-restore`, `no-new-privileges`, no userland proxy and, on SELinux hosts, `selinux-enabled`; an existing `daemon.json` that the suite did not write is never overwritten, and a new one is validated with `dockerd --validate` before the restart. |

### Guided installation (`bootstrap.sh`, `wizard.sh`)

| ID | Rule |
|---|---|
| BK-CD60 | The installation starts from one command line, never from the console: `bootstrap.sh` downloads the bundle over HTTPS, installs the pinned cosign (BK-CD17), verifies the bundle signature (keyless by the CI identity, or a pinned key on an isolated network) and its internal `SHA256SUMS`, and only then extracts it and runs the wizard. Nothing downloaded is executed before verification; a path with `..` or an absolute path in the archive is refused. |
| BK-CD61 | The wizard runs nine numbered steps in order: host and bundle, every update, reboot, operating system baseline, questions, runtime, internal CA and configuration, verification and start, summary. A reboot exits with code 3; running the same command again continues. |
| BK-CD62 | With a terminal it is interactive, with colors, a spinner and progress bars (the update bar follows `dpkg` through `APT::Status-Fd`; hardening and start count their actions and containers). Without a terminal, with `NO_COLOR` or `--plain`, it prints plain timestamped lines. Everything also goes to `/var/log/possessio-install.log` (0600). |
| BK-CD63 | Questions: applications (public name, internal destination, path the gate protects), public TLS certificate (files, or self-signed for tests with a warning), initial protection in `monitor` with an owner and at most 30 days, where the gate's assertion key lives, and the login provider (internal by default, Keycloak optional). The answers are saved without secrets in `/var/lib/possessio-install/answers.env`, which `--answers` replays without questions on another machine. The answers file is read by a list of known keys and never executed. |
| BK-CD64 | The wizard writes the gate configuration (one route per application in `monitor` with owner and expiry), the edge configuration (one virtual host and one destination per application, inside markers of the production model) and checks it with `check-edge-tls.sh`. |
| BK-CD65 | Without a company PKI or Vault, the wizard creates an internal CA for the services' mTLS and a local Vault with only the gate's Transit key (`vault-local.sh`), unsealed by `start.sh` before the gate. Both are meant for small sites and tests; the summary says so. |
| BK-CD66 | The summary lists every active layer (LSM, edge seccomp, containers, signed images, internal mTLS, gate key, login, WAF and gate modes, host firewall, operating system, Tetragon, Shirudo) and ends with the one-time link for the first administrator to register a passkey in the console, opened through `ssh -L 9440:127.0.0.1:9440` (the baseline allows only local TCP forwarding). |
| BK-CD67 | Only Docker Engine runs on the protection machine. Podman with Compose v2 cannot apply the edge seccomp profiles (Compose sends the profile content; Podman expects a path) and refuses the `uid` option of the PostgreSQL tmpfs; it comes back, with Quadlet units, only if a customer asks for it. On RHEL, Rocky, AlmaLinux and Oracle Linux, Docker Engine comes from Docker's official repository. |
| BK-CD68 | Envoy's L7 runtime layer (`/srv/possessio/envoy-runtime`, BK-L7-22) is created with the writer as owner (the gate, 65532), group `possessio-l7` (1729), mode 2750 with setgid; Envoy gets the group through `group_add`. The gate writes its decision log to `/srv/possessio/gate-log`, read by the console. |
| BK-CD69 | Protected applications live in one file, `/etc/possessio/apps.env` (no secret, key list only, never executed): per application the name, public address, internal server (`http[s]://host[:port]`), protected path and mode, with owner and deadline for monitor and off. The wizard writes the first one; `deploy/container/apps.sh` generates the gate configuration (one route per application) and the edge's (one virtual host and one destination per application) from it, for the wizard and for later changes. `apps.sh apply` (root) checks the file, shows the difference, asks, keeps the previous files as `.prev`, checks the edge with `check-edge-tls` and recreates envoy, gate and console through `start.sh`. |
| BK-CD70 | `install.sh check` tests every outbound HTTPS destination the installation and the images need (GitHub and its release downloads, `ghcr.io` and its layers, `cgr.dev`, `registry-1.docker.io`, the Sigstore trust root and transparency log; `download.docker.com` when Docker is missing; `quay.io` with Keycloak). Any HTTP answer counts; a DNS, connection or TLS failure blocks, naming the host, what it is for and the page with the full list (`docs/network-egress.md`). `POSSESSIO_NETWORK_CHECK=no` skips it for private mirrors. |
| BK-CD71 | Ports 8443 (edge) and 9443 (sensors) held by another program block, naming the program; with `possessio-stack` running they belong to the stack. |
| BK-CD72 | When anything blocks, the text report ends with "requisitos mínimos não atingidos" and one line per block, so the operator sees why the installation did not go ahead and what is missing. |

### Release bundle

| ID | Rule |
|---|---|
| BK-CD30 | `bundle.sh` writes one deterministic `tar.gz` (sorted entries, fixed owner and time, `gzip -n`) with the Compose profile, the hardening profiles and scripts, the installer, `images.lock`, `versions.env`, `release.env` and `SHA256SUMS`. The release signs it with `cosign sign-blob` (keyless, the CI identity), and the operator verifies the signature before extracting and running anything as root. |

## 4. Order of operations

1. Verify the bundle signature, extract it.
2. `install.sh prepare`: updates; if it exits 3, reboot and run it again; then the baseline.
3. `install.sh check`: nothing blocking.
4. `install.sh apply [--install-cosign] [--systemd] [--signer-issuer … --signer-identity …]`.
5. The operator's infrastructure writes secrets (Vault Agent) and internal certificates (SPIRE or the company CA).
6. `start.sh` (or the `possessio-stack` unit): every image verified, then started.

## 5. Threats

ST-360 to ST-369 in [threat-model.md](threat-model.md#container-delivery-s-0040).

## 6. What this does not do

- It does not make an unconfined host safe: with `--accept-no-lsm` the edge loses the denial of `exec` that only AppArmor gives here; seccomp still applies.
- On SELinux hosts the edge runs as `container_t`, which separates containers from each other and from the host but does not deny `exec` inside the container the way `possessio-envoy` does on AppArmor. A dedicated SELinux type for the edge is future work.
- The baseline is a subset of CIS Level 2: partitions with `nodev,nosuid,noexec`, secure boot, a bootloader password, immutable audit rules (`-e 2`) and file integrity (AIDE) stay with the operator ([host/cis-level2.md](../../deploy/hardening/host/cis-level2.md)).
- Tetragon outside Kubernetes is monitor-first and matches by binary path; it was not loaded into a real agent in these tests.

## 7. Implementation status (2026-11-29)

**Homologation** (2026-11-29, one ARM64 VM on the maintainer's machine): Ubuntu 22.04 from April 2022, kernel 5.15.0-25, never updated. `check` blocked; `prepare` applied 359 updates and stopped asking for a reboot (new kernel); after the reboot (5.15.0-204) it applied the baseline; `check` released the host; `apply` loaded the three AppArmor profiles in enforce on a real kernel for the first time and installed cosign with the pinned checksum. The suite images were built for arm64 in the VM, pushed to a local registry, signed with a laboratory key and verified by `start.sh` (`key-offline`); Envoy, the WAF and the gate came up with seccomp and AppArmor, mTLS between them, the assertion key in Vault Transit, Redis and PostgreSQL in mTLS. A request without a proof was refused by the gate (401) after the WAF flagged the SQL injection in it. The homologation found and fixed five defects: Docker refuses unknown keys in `daemon.json`; ufw resets `log_martians`; the WAF seccomp profile lacked `statx` and `openat2`, which runc uses before the `execve`; the production Compose passed `postgres` twice to PostgreSQL; and the LSM message without a runtime.

**Homologation, second round** (2026-11-30, one VM at a time on the maintainer's machine): Ubuntu 22.04 never updated, from zero through `bootstrap.sh` (signature verified, 359 updates with the dpkg progress bar, reboot, baseline, seven services up, enrollment link); Rocky Linux 9.9 with SELinux enforcing and Docker CE (every container in `container_t` with its own MCS category, edge seccomp applied, no AVC denial); openSUSE Leap 16 with SELinux and zypper (complete); Alpine 3.22 refused as designed; Rocky 9.9 with Podman up to step 7 (BK-CD67); Tetragon 1.6 standalone policies in a real agent (monitor reports, enforce kills the unexpected exec; needs `kptr_restrict=1`, now in the baseline when Tetragon is present). Defects found and fixed: the answers file was ignored; the bundle lacked the Vault policy and had a timestamp in the future on non-UTC build machines; `sudo` on Enterprise Linux does not see `/usr/local/bin`; buildah ignores the `**` negation of the per-Dockerfile ignore file; SELinux file contexts for `/run` must go through `/var/run`; Podman refuses short image names without a terminal; Docker without `selinux-enabled` blocked before the hardening that sets it; openSUSE has no `/etc/ssh/sshd_config`, its `auditctl` refuses a watch on a missing path and its Docker package ships a `daemon.json`; Ubuntu's apport sets `fs.suid_dumpable=2` at every boot; the SSH baseline blocked the `ssh -L` the summary asks for; Tetragon cannot load with `kptr_restrict=2`. Not run: an amd64 host (the build machine has no x86 emulator).


| ID | Status | Where | What is still missing |
|---|---|---|---|
| BK-CD01 | implemented | `deploy/container/build.sh`, `deploy/container/images/go-service.Dockerfile`, `--platform=$BUILDPLATFORM` in the JVM and Keycloak Dockerfiles | Multi-platform push not run (no registry with both platforms here); arm64 built in the homologation, amd64 only by cross-compilation in the build stage |
| BK-CD02 | implemented | `build.sh --check-bases` reads each index from the registry (all 11 bases have both platforms) | — |
| BK-CD03 | implemented | `build.sh` writes `release.env`; `start.sh` reads it and refuses tags | — |
| BK-CD04 | implemented | `verify.sh` mode `key-offline`; tests in `deploy/hardening/test/verify.test.sh`; used in the homologation | — |
| BK-CD10..CD19 | implemented | `deploy/container/install.sh check`; `deploy/container/test/install.test.sh` (92 cases, sh and dash) | Podman and SELinux not run on a real host (fake hosts only) |
| BK-CD20..CD28 | implemented | `deploy/container/install.sh apply` | Tetragon standalone policies not loaded into a real agent; SELinux contexts not run on a real host |
| BK-CD40..CD52 | implemented | `deploy/container/host-prepare.sh`; homologated on Ubuntu 22.04 | dnf, zypper and apk paths exercised with fake hosts only |
| BK-CD30 | implemented | `deploy/container/bundle.sh` | Blob signing runs only in the release with an OIDC identity |
| BK-CD60..CD69 | implemented | `deploy/container/bootstrap.sh`, `wizard.sh`, `apps.sh`, `lib/ui.sh`, `vault-local.sh`; `test/installer.test.sh` | Podman (BK-CD67); amd64 host not run |
