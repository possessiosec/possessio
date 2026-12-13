<!-- Copyright 2026 Under Protection · SPDX-License-Identifier: AGPL-3.0-only -->
# Self-installation

**English** · [Português (Brasil)](pt-BR/self-install.md)

This guide is for teams that install the protection machine **without vendor access**. It says which VM to request, what to prepare, the order of the commands, how to start in observation and move to blocking, how to roll back, and what to do when something stops. The full technical reference is [deploy/container/README.md](../deploy/container/README.md).

## 1. The machine

The protection runs on its **own new VM, in front of the web server**. Never install it on the application server itself, and never reuse a server that may be compromised.

### Recommended system

| Choice | When |
|---|---|
| **Ubuntu Server 24.04 LTS, amd64** (recommended) | Default. AppArmor enabled out of the box, recent kernel with eBPF and BTF. |
| RHEL 9, Rocky Linux 9 or AlmaLinux 9, amd64 | When the team already runs the Red Hat family. SELinux must be `enforcing`. |
| Ubuntu 22.04/26.04, Debian 12/13, RHEL/Rocky/Alma 8 and 10 | Accepted. The list is closed: a system outside it is refused and there is no option to force it. |

Use the provider's or hypervisor's official minimal image, without control panels or extra agents. CPU `amd64` or `arm64`; `armv7` and `i386` are refused.

### Size

| | Minimum (the installer refuses below this) | Production |
|---|---|---|
| vCPU | 3 (4 with active deception on) | **4** |
| Memory | 8 GB | **16 GB** |
| Disk | 80 GB SSD | **120 GB SSD** |
| Network | 1 public IP reachable only by the CDN, or behind the load balancer | same, fixed IPv4 |

Why the disk is large: the installer reserves room for four image versions (current, two previous and the update canary), quotas for the audit trail (400-day minimum retention), transactions, WAF logs, captures, database and collector, and a final reserve so the disk never fills. For memory it adds each service's limit, the copy that runs during the canary and 2 GB for the system. The optional Keycloak needs 2 GB more. `install.sh check` shows the exact numbers and how much is missing.

## 2. What to prepare

1. **Docker Engine 20.10 or newer with the Compose plugin 2.20 or newer.** If the VM has no Docker, the installer installs Docker Engine and the Compose plugin from Docker's official repository (`download.docker.com`) on Ubuntu 24.04 and on RHEL, Rocky and AlmaLinux 9, after checking the repository signing key against a pinned fingerprint; it never runs a downloaded script. On other systems, install it yourself from Docker's official repository. An existing Docker is never upgraded or replaced: if it is too old, the installer stops and says what to upgrade. The installer then hardens Docker's `daemon.json`. Podman and rootless Docker are refused. To turn the automatic installation off (for example, with your own mirror on an isolated network), set `POSSESSIO_DOCKER_INSTALL=no`.
2. **Protected base, mandatory:** Tetragon (provisional base) or Shirudo (full base) installed and running before Possessio. Without either, the installer stops and there is no option to skip it. On Ubuntu 24.04, Tetragon comes from its official release package (tarball with `install.sh`); run the first installation with `--tetragon monitor`.
3. **Outbound access** from the VM to: the OS repositories, `download.docker.com`, the Possessio release URL, the Possessio image registry, `cgr.dev` (Redis, PostgreSQL), `registry-1.docker.io` (Envoy), `quay.io` (only with the optional Keycloak), `github.com` (cosign and Tetragon), and the public Sigstore services (`fulcio.sigstore.dev`, `rekor.sigstore.dev`, `tuf-repo-cdn.sigstore.dev`) to verify signatures. Without internet, use the air-gapped bundle (§3, alternative).
4. **Inbound access**: the edge listens on **8443** (point the CDN origin to port 8443; Cloudflare supports it) and legacy server sensors connect on **9443**. The installer turns on the VM firewall allowing only SSH, 8443 and 9443. Restrict 8443 to the CDN ranges in the cloud firewall and SSH to the admin network.
   **Give the real SSH port** when the wizard asks: the firewall denies everything else and you lose access if the port is wrong.
5. **Synchronized clock** (chrony or systemd-timesyncd).
6. **From the application server**: internal address and port of each application, and its platform (set `iis-aspnet` for IIS/ASP.NET). Once live, the application server must accept HTTP **only** from the protection VM.
7. **DNS and certificate** for the public name, or the CDN in front (Cloudflare is the supported default).
8. An **administrator e-mail** for the one-time link that enrolls the console passkey.

## 3. Installation

Run as root, from a terminal (the wizard is interactive and shows progress for each step).

```bash
# 1. download and verify the entry command BEFORE running it
curl -fsSLO https://<release>/possessio-install.sh
curl -fsSLO https://<release>/possessio-install.sh.sha256
sha256sum -c possessio-install.sh.sha256

# 2. install (verifies the bundle signature before extracting anything)
sudo sh possessio-install.sh --version <version> --release-url https://<release> \
     --identity '<CI identity published on the release page>' \
     --issuer https://token.actions.githubusercontent.com
```

The wizard runs, in order: check host and bundle → update the OS → **reboot if needed** (exit 3: reboot and run the same command; it resumes) → install Docker Engine if missing → harden the OS → ask what to protect → prepare Docker → generate PKI, secrets and configuration → verify each image and start → print the summary and the first administrator's passkey link.

Never run `curl ... | sh`: nothing would verify the script itself.

**Air-gapped alternative:** copy `possessio-stack-<version>.tar.gz` and the release public key to the VM and run `sudo sh possessio-install.sh --bundle possessio-stack-<version>.tar.gz --key release.pub`.

**No Vault in the company:** the wizard offers a local Vault (`vault-local.sh`). It is meant for small environments: the unseal key lives on the VM's disk, so whoever is root on the VM holds the gate's assertion key. For larger production, use the company's Vault or KMS.

## 4. Observation and blocking

Everything starts in **observation**, except what is always refused (malformed requests, traffic limits, IIS/ASP.NET platform refusals).

| Part | Starts blocking |
|---|---|
| WAF (Coraza with OWASP CRS) | By itself, after 72 h with at least 10,000 requests from 50 sources and at most 0.1 % false positives. |
| Learned per-route rules | By themselves, and only to tighten: after 14 days (minimum 7), 1,000 samples from 50 users and two application cycles. They roll back by themselves if refusals spike. Loosening always needs a person. |
| Any route in observation | Observation has an owner and an expiry of at most 30 days. When it expires it becomes blocking, with warnings 7 days and 1 day before. |
| Browser signature (cookie bound to the browser) | When the operator decides, after seeing users' browsers register their key. |

**During an incident**, before turning on blocking for the browser signature, invalidate every application session and rotate the application's secrets (on IIS/ASP.NET, the `machineKey`). In blocking mode, the first browser that presents a cookie owns it.

## 5. Rolling back

- **Take the protection out of the path:** point DNS or the CDN origin back to the old server. Takes the DNS TTL; seconds with the Cloudflare proxy.
- **Stop the stack:** `sudo /opt/possessio/current/deploy/hardening/compose/start.sh --down`.
- **Put an application back in observation:** edit `/etc/possessio/apps.env` (the console prepares the file) and run `sudo deploy/container/apps.sh apply` on the VM; it shows the diff and keeps the previous version.
- Keep the VM logs before reinstalling.

There is no uninstall command. To start over, create a new VM.

## 6. When it stops

Exit codes: `0` ok, `1` something blocks or an action failed, `2` wrong usage, `3` reboot the machine.

| Message | What to do |
|---|---|
| system not in the list / kernel below 4.18 | Use a system from §1. It cannot be forced. |
| no Compose v2 / Compose below 2.20 / Docker Engine below 20.10 | Upgrade Docker Engine and `docker-compose-plugin` from Docker's official repository; the installer does not replace an existing Docker. |
| Docker key fingerprint does not match | Stop: the key served for `download.docker.com` is not Docker's. Check the network path (proxy, DNS) before trying again. |
| distribution packages that Docker would replace (`containerd`, `runc`, `podman`, `docker.io`) | On a machine dedicated to the protection, remove them and run again; the installer does not remove them. |
| rootless runtime / Podman | Use Docker Engine with the root daemon. |
| SELinux permissive / no LSM | RHEL family: `setenforce 1` and `SELINUX=enforcing` in `/etc/selinux/config`. Ubuntu/Debian: check that AppArmor is active (`aa-status`). |
| missing N cores / memory / disk | Grow the VM by the amount in the message. Without room for active deception, it stays off and the installation goes on. |
| no protected base | Install Tetragon (official package) or Shirudo and run again, with `--tetragon monitor` the first time. |
| reboot pending (exit 3) | Reboot and run the same command again. |
| no cosign / cosign differs from the pinned one | The wizard installs the pinned version and checks its SHA-256. If outbound `github.com` is blocked, allow it or use the air-gapped bundle. |
| image or bundle signature does not match | **Stop.** Do not force. Download again from the official page and check the CI identity. If it persists, open a ticket. |
| clock not synchronized | Enable chrony or systemd-timesyncd and run again. |

To ask for help without giving access to the machine, send the output of `sudo deploy/container/install.sh check --json`. It describes the host (system, kernel, runtime, LSM, capacity) and carries no secrets; review it before sending.

## 7. Known limits

- **Rehearsal on an Ubuntu 24.04 amd64 VM (4 vCPU, 16 GB):** `check` recognized the system, kernel, Docker, Compose and memory and showed each block with its reason; the disk requested was 73 GiB (hence the 80 GB minimum); `prepare --dry-run` listed updates, sysctl, auditd, chrony, ufw and Docker hardening. The wizard's 132 tests passed. The rehearsal did not reboot the machine, load AppArmor or start the images.

- The installer has automated tests against simulated hosts (in `sh` and `dash`) and was validated on a real Ubuntu arm64 VM. SELinux, `dnf` and amd64 hosts have only the simulated tests. Rehearse on a disposable VM identical to production before the first installation.
- Passkey and DBSC login in front of the legacy application exists as a module but is not yet mounted by the gate in the default installation.
