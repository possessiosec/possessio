<!-- Copyright 2026 Under Protection · SPDX-License-Identifier: AGPL-3.0-only -->
# Self-installation

**English** · [Português (Brasil)](pt-BR/self-install.md) · [Español](es/self-install.md) · [简体中文](zh-Hans/self-install.md)

This guide is for teams that install the protection machine **without vendor access**. It says which VM to request, what to prepare, the order of the commands, how to start in observation and move to blocking, how to roll back, and what to do when something stops. The full technical reference is [deploy/container/README.md](../deploy/container/README.md).

## 1. The machine

The protection runs on its **own new VM, in front of the web server**. Never install it on the application server itself, and never reuse a server that may be compromised.

### Recommended system

| Choice | When |
|---|---|
| **Ubuntu Server 24.04 LTS, amd64** (recommended) | Default. AppArmor enabled out of the box, recent kernel with eBPF and BTF. |
| RHEL 9, Rocky Linux 9 or AlmaLinux 9, amd64 | When the team already runs the Red Hat family. SELinux must be `enforcing`. |
| Ubuntu 22.04/26.04, Debian 12/13, RHEL/Rocky/Alma/Oracle 8 to 10, CentOS Stream 9/10, Amazon Linux 2023, openSUSE Leap 16.0, SLES 15 SP7 and 16 | Accepted while the vendor maintains them. Docker is installed automatically on all of them except Amazon Linux, openSUSE and SLES, where the installer names the distribution packages to install first. A derivative (Linux Mint, Pop!_OS, EuroLinux and similar) is treated as its base when the base is on the list, with a warning. Any other system is refused and there is no option to force it. |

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

1. **Docker Engine 20.10 or newer with the Compose plugin 2.20 or newer.** If the VM has no Docker, the installer installs Docker Engine and the Compose plugin from Docker's official repository (`download.docker.com`) on Ubuntu 22.04, 24.04 and 26.04, Debian 12 and 13, and Enterprise Linux 8, 9 and 10 (RHEL, Rocky, AlmaLinux, Oracle Linux, CentOS Stream and derivatives), after checking the repository signing key against a pinned fingerprint; it never runs a downloaded script. On Amazon Linux and SUSE, install the distribution's Docker package first; the installer says which. An existing Docker is never upgraded or replaced: if it is too old, the installer stops and says what to upgrade; if its service is stopped, the installer starts it once. The installer then hardens Docker's `daemon.json`. Podman and rootless Docker are refused. To turn the automatic installation off (for example, with your own mirror on an isolated network), set `POSSESSIO_DOCKER_INSTALL=no`.
2. **Protected base, mandatory, installed by the installer:** Tetragon (provisional base) or Shirudo (full base). If neither is present, the installer installs Tetragon v1.8.0 from its official release package (`github.com/cilium/tetragon`), checks the pinned SHA-256 before extracting, starts the `tetragon` service and waits for the agent to answer; it never runs the downloaded `install.sh`. Then it loads the suite's policies in monitor mode. Minimum requirements: amd64 or arm64, kernel 5.4 or newer with BTF (`/sys/kernel/btf/vmlinux`; Enterprise Linux 8 qualifies with its 4.18 kernel), eBPF and kprobes in the kernel, kernel lockdown not in `confidentiality` mode, systemd, a VM or physical machine (not a container) and 400 MB free in `/usr/local`. If any requirement is not met, the installer stops and lists each one with what the host has and what to do; there is no option to skip the base. A Shirudo that is present and intact is used as is (Tetragon is then not installed, the two exclude each other). Shirudo itself is not installed by the installer: it needs a kernel with the signed BPF loader, TPM 2.0 and signed boot (UKI with Secure Boot), and distribution kernels do not ship that loader. To use your own Tetragon package, set `POSSESSIO_BASE_INSTALL=no` and install it before running the installer. What the installer does, by hand (SHA-256 values from the v1.8.0 release page):

   ```bash
   V=1.8.0; A=amd64   # or arm64
   curl -fsSL --proto =https -O https://github.com/cilium/tetragon/releases/download/v$V/tetragon-v$V-$A.tar.gz
   case $A in amd64) S=e88691c5f05a2a61aba58974a080603050b924c7f13ecc06f3d05172feb05f59 ;;
              arm64) S=f894ff7fc0fe1d7c778bee183fd6710b4b70fc3269ce06994e8637c485c1f2af ;; esac
   echo "$S  tetragon-v$V-$A.tar.gz" | sha256sum -c
   tar -xzf tetragon-v$V-$A.tar.gz && (cd tetragon-v$V-$A && sudo ./install.sh)
   systemctl is-active tetragon   # must answer active
   ```
3. **fail2ban, mandatory, installed by the installer:** from the distribution's own packages (on Rocky, AlmaLinux and Oracle Linux, from EPEL enabled through the distribution's signed package; on RHEL you enable EPEL yourself and the installer says how). The installer turns on the SSH jail reading the journal, on the ports `sshd` listens on, and the edge jail (requests the WAF refused, banned locally in the `DOCKER-USER` chain). Banning at Cloudflare stays optional: you turn it on in the console and store the token with `ban.sh token`; the installer never asks for it. Amazon Linux has no fail2ban package and is refused for the protection server.
4. **Outbound access**: open the destinations listed in [Outbound firewall rules](network-egress.md) (host, port and purpose, split between installation, automatic updates and optional integrations). The installer tests each HTTPS destination and stops naming the one that does not answer. Installation without internet is not supported yet in this version.
5. **Inbound access**: the edge listens on **8443** (point the CDN origin to port 8443; Cloudflare supports it) and legacy server sensors connect on **9443**. The installer turns on the VM firewall allowing only SSH, 8443 and 9443. Restrict 8443 to the CDN ranges in the cloud firewall and SSH to the admin network.
   **Give the real SSH port** when the wizard asks (it suggests the port `sshd` listens on now): the firewall denies everything else and you lose access if the port is wrong.
   **Log in with a user that has sudo and an SSH key**, not as root: hardening turns off SSH login as root. If no account with sudo could log in afterwards (with its own key, whenever any account on the machine has a key, because then password login is turned off too), the wizard stops before changing anything and says so.
6. **Synchronized clock** (chrony or systemd-timesyncd).
7. **From the application server**: internal address and port of each application, and its platform (set `iis-aspnet` for IIS/ASP.NET). Once live, the application server must accept HTTP **only** from the protection VM.
8. **DNS and certificate** for the public name, or the CDN in front (Cloudflare is the supported default).
9. An **administrator e-mail** for the one-time link that enrolls the console passkey.

## 3. Installation

Run with sudo, from a terminal (the wizard is interactive and shows progress for each step).

```bash
# 1. download the entry command and its signature, and verify it BEFORE running it
curl -fsSL --proto =https -O https://<release>/possessio-install.sh -O https://<release>/possessio-install.sh.sigstore.json
# cosign pinned to v2.6.5 and its SHA-256 (on arm64: cosign-linux-arm64, 426193b4c5da4d4d643e822f48fe0cc8a476ca1782a272704831f5a0cef716d7)
curl -fsSL --proto =https -o cosign https://github.com/sigstore/cosign/releases/download/v2.6.5/cosign-linux-amd64
echo 'c3b4f5410e608af03a5eb0aaac84a4313d8da131248e08ff1759ac70c79d1644  cosign' | sha256sum -c && chmod +x cosign
./cosign verify-blob --bundle possessio-install.sh.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/possessiosec/possessio/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com possessio-install.sh
less possessio-install.sh   # short on purpose: read it before running it as root

# 2. install (verifies the bundle signature before extracting anything)
sudo sh possessio-install.sh --version <version> --release-url https://<release> \
     --identity '<CI identity published on the release page>' \
     --issuer https://token.actions.githubusercontent.com
```

The wizard runs, in order: check host and bundle → update the OS → **reboot if needed** (exit 3: reboot and run the same command; it resumes) → install Docker Engine if missing → install the protected base (Tetragon) if missing → harden the OS → install and turn on fail2ban → ask what to protect → prepare Docker → generate PKI, secrets and configuration → verify each image and start → print the summary and the first administrator's passkey link.

Never run `curl ... | sh`: nothing would verify the script itself.

**Without internet:** not supported yet in this version. The release does not publish the public key or a bundle with the images yet.

**No Vault in the company:** the wizard offers a local Vault (`vault-local.sh`). It is meant for small environments: the unseal key lives on the VM's disk, so whoever is root on the VM holds the gate's assertion key. For larger production, use the company's Vault or KMS.

### Answers file (unattended install)

Without a terminal, or with `--answers FILE` (passed to the wizard after `--`: `sudo sh possessio-install.sh ... -- --answers answers.env`), the wizard asks nothing: each question takes the value from the file or, if the key is missing, its default. The file is read as data, never run: one `KEY=value` per line, no quotes, no `export`, blank lines and lines starting with `#` ignored, unknown keys ignored with a warning. A variable already set in the environment wins over the file. After step 5 the wizard saves the answers it used in `/var/lib/possessio-install/answers.env` (without the risk acceptance), ready to reuse on another machine.

Before changing anything on the host, the wizard checks the file: a value outside the options of `POSSESSIO_TLS`, `POSSESSIO_KMS`, `POSSESSIO_IDP` or `POSSESSIO_EDGE_CLIENT_IP` prints a warning, and with the local Vault (the default `POSSESSIO_KMS=local`) the install stops right away, exit 2, unless `POSSESSIO_ACCEPT_SOFTWARE_KEY=DE_ACORDO` and `POSSESSIO_RISK_BY` are set (or the same acceptance is already recorded on this machine).

| Key | Accepted values | Default |
|---|---|---|
| `POSSESSIO_SSH_PORT` | port `sshd` will listen on; the firewall closes every other port | the port `sshd` listens on now (`sshd -T`), else 22 |
| `POSSESSIO_AUTO_REBOOT` | `yes` lets the wizard reboot by itself when the update needs it (same as `--reboot`) | empty: stop with exit 3 and wait for you |
| `POSSESSIO_APPS` | number of applications behind this edge, `1` to `9` | `1` |
| `POSSESSIO_APP_<n>_NAME` | short name, `[a-z][a-z0-9-]{0,30}` | `app<n>` |
| `POSSESSIO_APP_<n>_HOST` | public DNS name clients use | `app<n>.example.com` |
| `POSSESSIO_APP_<n>_UPSTREAM` | internal destination, `http[s]://host[:port]` | `http://10.0.0.10:80` |
| `POSSESSIO_APP_<n>_PREFIX` | path the gate protects, starting with `/` | `/` |
| `POSSESSIO_EDGE_CLIENT_IP` | `direct` (clients connect to this edge), `cloudflare` (only Cloudflare ranges connect; client from `X-Forwarded-For`), `proxies` (another proxy or load balancer) | `direct` |
| `POSSESSIO_EDGE_PROXY_CIDRS` | with `proxies`: IPv4 ranges of the proxy, comma separated | empty |
| `POSSESSIO_EDGE_PROXY_HOPS` | with `proxies`: `X-Forwarded-For` hops counted from the right, `1` to `3` | `1` |
| `POSSESSIO_TLS` | `files` (your PEM chain and key) or `selfsigned` (test only, clients will warn) | `selfsigned` |
| `POSSESSIO_TLS_CERT`, `POSSESSIO_TLS_KEY` | with `files`: absolute paths to the PEM chain and key | `/root/edge.crt`, `/root/edge.key` |
| `POSSESSIO_MODE_OWNER` | e-mail of the owner of the monitor period | `seguranca@example.com` |
| `POSSESSIO_MODE_DAYS` | days in monitor before a decision is required, `1` to `30` | `14` |
| `POSSESSIO_KMS` | `cloud` (cloud KMS or HSM, recommended), `local` (local Vault: virtual KMS, key in software on this machine), `vault` (company Vault; set up by hand, the wizard stops and says what to do) | `local` |
| `POSSESSIO_KMS_REF` | with `cloud`: key reference, `awskms:...`, `gcpkms:...`, `azurekv:...` or `ocikms:...` | none (required) |
| `POSSESSIO_ACCEPT_SOFTWARE_KEY` | with `local` and no terminal: exactly `DE_ACORDO` (the risk acceptance; not saved in the reusable answers) | none (required) |
| `POSSESSIO_RISK_BY` | with `local` and no terminal: who accepts the risk, `[A-Za-z0-9._@+-]{1,128}`; goes to the audit trail | none (required) |
| `POSSESSIO_IDP` | `none` (passkey checked by the gate) or `keycloak` (about 2 GiB more) | `none` |
| `POSSESSIO_DECEIVE_LANGS` | `auto` or a comma list of `en pt es zh fr ru id de ja tr vi it pl` | `auto` |
| `POSSESSIO_SIGNER_ISSUER`, `POSSESSIO_SIGNER_IDENTITY` | OIDC issuer and identity regex of the CI that signs the images; the entry command already passes them | from the entry command |
| `POSSESSIO_TRUST_POLICY` | path to your own image trust policy | the bundle's `trust-policy.txt` |
| `POSSESSIO_ACCEPT_NO_LSM` | any non-empty value accepts a host without AppArmor or SELinux applied by Docker (recorded in `host.env`) | empty: refused |
| `POSSESSIO_COLLECTOR_URL` | collector address as seen by the legacy servers, `https://...` | this machine's IP on port 9443 |

Complete example, self-signed certificate and local Vault:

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

### Backup

Before an update by hand, before rerunning the wizard, and on a schedule, copy the machine's state. Stop the stack first so PostgreSQL is copied consistently:

```bash
sudo systemctl stop possessio-stack.service possessio-waf-log.service
sudo test -d /srv/possessio/vault && sudo docker stop possessio-vault   # only with the local Vault
sudo sh -c 'umask 077; set --
  for d in /etc/possessio /srv/possessio /var/lib/possessio /var/lib/possessio-install; do
    [ -e "$d" ] && set -- "$@" "$d"
  done
  exec tar -czf possessio-backup-$(date -u +%Y%m%d).tar.gz "$@"'
sudo test -d /srv/possessio/vault && sudo /opt/possessio/current/deploy/container/vault-local.sh up   # only with the local Vault: starts and unseals it
sudo systemctl start possessio-stack.service possessio-waf-log.service
sudo test -d /srv/possessio/vault && sudo /opt/possessio/current/deploy/container/vault-local.sh connect   # only with the local Vault
```

| Path | What it holds |
|---|---|
| `/etc/possessio` | configuration (`host.env`, `apps.env`, WAF, gate), internal PKI and CA, secrets |
| `/srv/possessio` | data: PostgreSQL, the gate's decision log (audit trail), collector, console, WAF log; with the local Vault, its data and unseal key |
| `/var/lib/possessio` | update and operations state; exists only when installed with automatic updates (`--auto-update`) |
| `/var/lib/possessio-install` | the wizard's saved answers and install state |

The command copies only the paths that exist on the machine.

The file holds the secrets and, with the local Vault, the key that unseals the gate's assertion key: keep it encrypted and outside the VM. To restore on a new VM of the same version, install the same release, stop the stack, extract the file at `/` and start the stack. A restore across versions has not been tested yet.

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
| no protected base | Install Tetragon (official package) or Shirudo, check that the agent is running, and run the same command again. |
| reboot pending (exit 3) | Reboot and run the same command again. |
| no cosign / cosign differs from the pinned one | The wizard installs the pinned version and checks its SHA-256. If outbound `github.com` is blocked, allow it. |
| image or bundle signature does not match | **Stop.** Do not force. Download again from the official page and check the CI identity. If it persists, open a ticket. |
| clock not synchronized | Enable chrony or systemd-timesyncd and run again. |

To ask for help without giving access to the machine, send the output of `sudo deploy/container/install.sh check --json`. It describes the host (system, kernel, runtime, LSM, capacity) and carries no secrets; review it before sending.

## 7. Known limits

- **Rehearsal on an Ubuntu 24.04 amd64 VM (4 vCPU, 16 GB):** `check` recognized the system, kernel, Docker, Compose and memory and showed each block with its reason; the disk requested was 73 GiB (hence the 80 GB minimum); `prepare --dry-run` listed updates, sysctl, auditd, chrony, ufw and Docker hardening. The installer's offline tests passed. The rehearsal did not reboot the machine, load AppArmor or start the images.

- The installer has automated tests against simulated hosts (in `sh` and `dash`) and was validated on a real Ubuntu arm64 VM. SELinux and `dnf` hosts have only the simulated tests; on amd64, only the `check` and `prepare --dry-run` rehearsal above ran. The keyless check of the release images has not run on a real host yet. Rehearse on a disposable VM identical to production before the first installation.
- Passkey and DBSC login in front of the legacy application exists as a module but is not yet mounted by the gate in the default installation.
