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

Why the disk is large: the installer reserves room for four image versions (current, two previous and the update canary), quotas for the audit trail (400-day minimum retention), transactions, WAF logs, captures, database and collector, and a final reserve so the disk never fills. For memory it adds each service's limit, the copy that runs during the canary and 2 GB for the system. The optional Keycloak needs 4 GiB more. `install.sh check` shows the exact numbers and how much is missing.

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
   **Application on this same server?** The firewall also drops what the containers send to it, and the edge would answer 502. The wizard and `apps.sh apply` find that case and open only that port, only from the container network, and say which rule they applied (`ufw` or `firewalld`). `POSSESSIO_HOST_FW=off` in `/etc/possessio/host.env` only shows the rule; `sudo deploy/container/apps.sh host-fw /etc/possessio/apps.env` shows it at any time. A destination of `127.0.0.1` points to the container itself: use this server address on the container network.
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

With `POSSESSIO_ENROLL_DEVICES=on` it also runs `devices.sh check` on the device-enrollment answers below (https issuer and JWKS, Team ID format, at least one platform) and stops, exit 2, before touching the host if any is invalid; any value other than `on` or `off` is refused.

| Key | Accepted values | Default |
|---|---|---|
| `POSSESSIO_SSH_PORT` | port `sshd` will listen on; the firewall closes every other port | the port `sshd` listens on now (`sshd -T`), else 22 |
| `POSSESSIO_AUTO_REBOOT` | `yes` lets the wizard reboot by itself when the update needs it (same as `--reboot`) | empty: stop with exit 3 and wait for you |
| `POSSESSIO_APPS` | number of applications behind this edge, `1` to `128` | `1` |
| `POSSESSIO_APP_<n>_NAME` | short name, `[a-z][a-z0-9-]{0,30}` | `app<n>` |
| `POSSESSIO_APP_<n>_HOST` | public DNS name clients use | `app<n>.example.com` |
| `POSSESSIO_APP_<n>_UPSTREAM` | internal destination, `http[s]://host[:port]` | `http://10.0.0.10:80` |
| `POSSESSIO_APP_<n>_PREFIX` | path the gate protects, starting with `/` | `/` |
| `POSSESSIO_APP_<n>_WEBSOCKET` | `on` if the application uses WebSocket (socket.io, SignalR); the handshake goes through the WAF and the gate, the messages after it do not | `off` |
| `POSSESSIO_APP_<n>_EXTRA_METHODS` | methods besides `GET`, `HEAD`, `POST` and `OPTIONS` that the application uses: `PUT`, `PATCH`, `DELETE`, separated by commas | empty |
| `POSSESSIO_EDGE_CLIENT_IP` | `direct` (clients connect to this edge), `cloudflare` (only Cloudflare ranges connect; client from `X-Forwarded-For`), `proxies` (another proxy or load balancer) | `direct` |
| `POSSESSIO_EDGE_PROXY_CIDRS` | with `proxies`: IPv4 ranges of the proxy, comma separated | empty |
| `POSSESSIO_EDGE_PROXY_HOPS` | with `proxies`: `X-Forwarded-For` hops counted from the right, `1` to `3` | `1` |
| `POSSESSIO_EDGE_PROVIDER` | with `proxies`: `cloudflare` if Cloudflare is behind those proxies (tunnel, load balancer) | empty |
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
| `POSSESSIO_OPENAI_KEY_FILE` | path of a file with only the OpenAI API key, to turn on the optional AI advisor; the key itself never goes in the answers file (delete the file after the install; the path is not saved in the reusable answers) | empty: advisor off |
| `POSSESSIO_ENROLL_DEVICES` | `off` or `on`: device enrollment (mobile app with the key bound to the device); see Device enrollment below | `off` |
| `POSSESSIO_ENROLL_DEVICES_HOST` | with `on`: public DNS name of the enrollment, different from every application and from the decoy host | none (required) |
| `POSSESSIO_ENROLL_TOKEN_ISSUER` | with `on`: `iss` of your identity provider's token, `https://...` | none (required) |
| `POSSESSIO_ENROLL_TOKEN_AUDIENCE` | with `on`: `aud` the token must carry | none (required) |
| `POSSESSIO_ENROLL_JWKS_URI` | with `on`: JWKS of your identity provider, `https://...` | none (required) |
| `POSSESSIO_ENROLL_APPATTEST_TEAM_ID`, `POSSESSIO_ENROLL_APPATTEST_BUNDLE_ID` | with `on` and an iOS app: Apple Team ID (`[A-Z0-9]{10}`) and bundle id of your app, both or neither | empty: no iOS |
| `POSSESSIO_ENROLL_ANDROID_KEY` | with `on`: `true` to accept Android Key Attestation | `false` |
| `POSSESSIO_ENROLL_STEP_UP_VALUES` | with `on`: comma list of `acr` values that count as step-up; empty refuses the first device of each user | empty |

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

Everything starts in **observation**, except what is always refused (malformed requests, traffic limits, IIS/ASP.NET platform refusals). Traffic limits: one client address may send 200 requests at once and 100 per second after that; above it the edge answers 429, in observation too. The console's "Traffic limits" screen shows how many were refused.

| Part | Starts blocking |
|---|---|
| WAF (Coraza with OWASP CRS) | By itself, after 72 h with at least 10,000 requests from 50 sources and at most 0.1 % false positives. |
| Learned per-route rules | By themselves, and only to tighten: after 14 days (minimum 7), 1,000 samples from 50 users and two application cycles. They roll back by themselves if refusals spike. Loosening always needs a person. |
| Any route in observation | Observation has an owner and an expiry of at most 30 days. When it expires it becomes blocking, with warnings 7 days and 1 day before. |
| Browser signature (cookie bound to the browser) | When the operator decides, after seeing users' browsers register their key. |

**Enforce now.** You do not have to wait: `sudo /opt/possessio/current/deploy/container/apps.sh promote <application>` puts an application in blocking and `sudo /opt/possessio/current/deploy/container/waf-promote.sh now` does the same for the WAF. Both first show what observation would have refused, then ask. The "Protected applications" and "WAF" screens have a button that prepares the same commands.

**SIEM.** Telemetry is on from the first start and sends nothing until you add a destination in the console ([how to](telemetry.md)).

**Device history.** The console's "Device history" screen works from the first start: what each device did in the last 24 hours, under a pseudonym, in a signed chain the screen checks. To turn it off, add `POSSESSIO_HISTORY=off` to `/etc/possessio/host.env` and run `sudo /opt/possessio/current/deploy/hardening/compose/start.sh`. Above about 45,000 requests a day the oldest leave earlier; [device-history.md §8.1](../spec/suite/device-history.md#81-default-installation) says how to raise the limit.

**Browser policy (CSP).** The "Browser policy (CSP)" screen starts in observation: the edge adds two headers that only report (`Content-Security-Policy-Report-Only` and `Reporting-Endpoints`, with browser reports sent to `/__possessio/csp-report` on the same host), learns what each application loads, and blocks nothing. Each route then starts blocking by itself (`POSSESSIO_CSP_PROMOTE=attack`, the default): after the clean window (14 days of learning, the last 7 without change) and at once while the edge is under attack. To approve by hand, set `POSSESSIO_CSP_PROMOTE=off` in `/etc/possessio/host.env`: a route then shows "ready" and waits for you to review and approve it with `/opt/possessio/current/deploy/container/csp.sh`, as [csp.md §12](../spec/suite/csp.md#12-default-installation-bk-cp55-bk-cp57-bk-cp73-bk-cp74) explains; `csp.sh rollback` undoes an automatic version, and that route then waits for you. `POSSESSIO_CSP=off` turns everything off. After either, run `sudo /opt/possessio/current/deploy/hardening/compose/start.sh`.

**Contracts per application.** The "Contracts (guard)" screen starts with no contract. A contract lists what each route of an application accepts; paste one there and the console checks it and gives the command to run on this server: `sudo /opt/possessio/current/deploy/container/guard.sh apply FILE`. It is signed with a key created at installation (`guard-operator.key`, in the secrets folder and in the configuration backup), and a file changed without that signature is refused. A contract only records what it would refuse, until `sudo /opt/possessio/current/deploy/container/guard.sh promote APP`; `demote APP` and `undo` go back, with no restart. `POSSESSIO_GUARD=off` in `/etc/possessio/host.env` turns it off, after running `sudo /opt/possessio/current/deploy/hardening/compose/start.sh`. Limits: [guard.md §17](../spec/suite/guard.md#17-installed-gate-the-signed-local-file).

**Egress guard (optional).** Off by default. It reads the answers of the routes you choose and records when one carries to a customer the data of another. It recognizes decoy records you plant in the accounts and owner fields you declare in JSON answers; other data passes without a record. The "Egress guard" screen shows a sample file and the steps: `sudo /opt/possessio/current/deploy/container/egress.sh apply APP FILE`, `canary CUSTOMER`, `owners APP FILE` and `on`. It blocks nothing until `sudo /opt/possessio/current/deploy/container/egress.sh promote APP`, which shows what would be blocked and asks for 1,000 answers read; `demote APP` goes back. In blocking mode, a covered page over 64 KiB is refused. `sudo /opt/possessio/current/deploy/container/egress.sh off` turns it off. It adds under 1 ms to the median request of the covered applications and nothing to the others. The findings also go to the SIEM destinations you registered. It needs 192 MiB more memory. Limits: [output-content.md §10](../spec/suite/output-content.md#10-in-the-installation).

**Operations.** The Start, Storage and Updates screens are fed by `possessio-ops`, which runs on the server as a systemd service and only measures: it deletes nothing. To turn automatic updates on afterwards, run `sudo /opt/possessio/current/deploy/container/units.sh auto-update`. `POSSESSIO_OPS=off` in `/etc/possessio/host.env`, followed by `start.sh`, stops the agent and also the guard that switches versions. Details in [operations.md §12](../spec/suite/operations.md#12-default-installation-bk-op55-to-bk-op59).

**Active deception.** With a decoy name set in "Attacker blocking", the search for `.env`, `.git`, backups and database dumps in your applications also goes to an isolated service that answers slowly with fake files, also in observation. Only names no real page uses go there: a `/static/.env.js` or a `/datasets/data.zip` stays with your application. It uses up to 512 MiB of memory. The "Active deception" screen shows what goes there and prepares the change; `POSSESSIO_EDGE_SECRET_FILES=off` in `apps.env` turns it off and `notfound` answers 404 without the service. An installation that already has a decoy name gets this the next time `apps.sh apply` runs. SQL injection and forced sign-in are not diverted: the WAF and the limits deal with them. Details in [edge-secret-files.md](../spec/suite/edge-secret-files.md).

**Positive model of the WAF (off by default).** Besides refusing what looks like an attack, the WAF can learn what each route of each site accepts and refuse what it never saw ([positive-model.md](../spec/suite/positive-model.md)). To turn it on, add `POSSESSIO_POSITIVE=learn` to `/etc/possessio/host.env` and run `sudo /opt/possessio/current/deploy/hardening/compose/start.sh`: a key is created once (it never changes, and a new key means learning again), the WAF logs the shape of each request, also after the first model, and the `possessio-positive-promote` timer builds a model every hour once there are 10,000 allowed requests from 50 sources, replacing it when the traffic brings something new. Nothing is refused while learning. When the model looks right, switch to `POSSESSIO_POSITIVE=observe` and run `start.sh` again: the WAF stops logging shapes, the model stops changing and logs what it would refuse, and it starts blocking by itself after 72 h of that same model with at most 0.1 % would-refuse among 10,000 requests from 50 sources. To promote without waiting for the timer: `sudo /opt/possessio/current/deploy/container/positive-promote.sh now --reason "why"` shows the numbers and asks; it refuses below those floors, `--force` only goes over the false refusal ceiling, and who and why go to `/var/lib/possessio-positive-eval/history.log`. To go back to observation: `sudo /opt/possessio/current/deploy/container/positive-promote.sh demote --reason "why"`, which restarts the clock and holds the automatic promotion for 7 days; `positive-promote.sh undo` undoes the last `now` or `demote`, if nobody changed the state since. `POSSESSIO_POSITIVE=off` and `start.sh` take the model out of the WAF.

**Remote support.** The console's "Remote support" screen is ready, and nothing is open: the bridge runs as root, so it is installed only when an administrator makes the link on the screen and runs its command ([how to](remote-support.md)). `POSSESSIO_REMOTE_SUPPORT=off` in `host.env` removes it.

**During an incident**, before turning on blocking for the browser signature, invalidate every application session and rotate the application's secrets (on IIS/ASP.NET, the `machineKey`). In blocking mode, the first browser that presents a cookie owns it.

## 5. Rolling back

- **Take the protection out of the path:** point DNS or the CDN origin back to the old server. Takes the DNS TTL; seconds with the Cloudflare proxy.
- **Stop the stack:** `sudo /opt/possessio/current/deploy/hardening/compose/start.sh --down`.
- **Put an application back in observation:** `sudo /opt/possessio/current/deploy/container/apps.sh demote <application>` (14 days; `--days N`, at most 30). It shows the diff and keeps the previous version.
- **Put the WAF back in observation:** `sudo /opt/possessio/current/deploy/container/waf-promote.sh demote`; the automatic promotion waits 7 days.
- **Undo the last promote or demote exactly:** `sudo /opt/possessio/current/deploy/container/apps.sh undo` brings `apps.env` back byte for byte (mode, owner and deadline of every application), and `sudo /opt/possessio/current/deploy/container/waf-promote.sh undo` does the same for the WAF mode and its observation clock.
- **Put the positive model back in observation:** `sudo /opt/possessio/current/deploy/container/positive-promote.sh demote --reason "why"`; the automatic promotion waits 7 days. `sudo /opt/possessio/current/deploy/container/positive-promote.sh undo` brings back the exact state of before the last `now` or `demote`, and refuses if the state changed since.
- Keep the VM logs before reinstalling.

There is no uninstall command. To start over, create a new VM.

### Backup

The machine backs up its configuration, the database (enrolled devices), the local Vault, the audit trail and the logs: every hour, without stopping anything, it makes encrypted copies in `/srv/possessio/backup` if something changed or 24 hours passed. The installation creates the keys, and the wizard shows the recovery key at the end. If you left it for later, take it off the server, because without it no copy opens:

```bash
sudo cat /root/possessio-recovery.key                                     # store it in a password vault elsewhere
sudo /opt/possessio/current/deploy/container/backup.sh key-saved          # paste it: checks the key and deletes the file
sudo /opt/possessio/current/deploy/container/backup.sh settings COPY_DIR=/mnt/backup   # optional: second folder, on another disk
sudo /opt/possessio/current/deploy/container/backup.sh restore KEY_FILE COPY_FILE      # shows what changes and asks
sudo /opt/possessio/current/deploy/container/backup.sh restore KEY_FILE COPY_FILE --with-data   # also the database and the Vault, on this same server
sudo /opt/possessio/current/deploy/container/backup.sh logs KEY_FILE /root/audit audit   # joins the copied audit trail in a new folder
sudo /opt/possessio/current/deploy/container/backup.sh settings LOGS_DAYS=30 LOGS_MAX_MB=2048 AUDIT_DAYS=400   # how long logs and trail stay (defaults); DATABASE, VAULT, AUDIT, LOGS take on or off
```

The console's Backup screen shows the situation of each part and downloads copies. On this same server a restore keeps the database and the Vault in use, because older ones undo enrolments and revocations; on a new server they come back with the configuration. Keep a second folder on another disk or download copies: a lost disk takes the copies on it.

To keep an image of all the folders as well, for example before rerunning the wizard, copy the machine's state. Stop the stack first so PostgreSQL is copied consistently:

```bash
sudo systemctl stop possessio-stack.service possessio-waf-log.service possessio-tetragon-log.service
sudo test -d /srv/possessio/vault && sudo docker stop possessio-vault   # only with the local Vault
sudo sh -c 'umask 077; set --
  for d in /etc/possessio /srv/possessio /var/lib/possessio /var/lib/possessio-install; do
    [ -e "$d" ] && set -- "$@" "$d"
  done
  exec tar -czf possessio-backup-$(date -u +%Y%m%d).tar.gz "$@"'
sudo test -d /srv/possessio/vault && sudo /opt/possessio/current/deploy/container/vault-local.sh up   # only with the local Vault: starts and unseals it
sudo systemctl start possessio-stack.service possessio-waf-log.service possessio-tetragon-log.service
sudo test -d /srv/possessio/vault && sudo /opt/possessio/current/deploy/container/vault-local.sh connect   # only with the local Vault
```

| Path | What it holds |
|---|---|
| `/etc/possessio` | configuration (`host.env`, `apps.env`, WAF, gate), internal PKI and CA, secrets |
| `/srv/possessio` | data: PostgreSQL, the gate's decision log (audit trail), collector, console, WAF log, device history, telemetry (signed audit trail and SIEM destinations); with the local Vault, its data and unseal key |
| `/var/lib/possessio` | update and operations state |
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

### Device enrollment (optional)

Off by default. With `POSSESSIO_ENROLL_DEVICES=on` (wizard step 5, the answers file, or later `sudo /opt/possessio/current/deploy/container/devices.sh setup --host ... --issuer https://... --audience ... --jwks https://... [--team-id ... --bundle-id ...] [--android yes]`), the stack also runs `possessio-enroll`, the only writer of the device registry: it checks your identity provider's token, the DPoP proof and the platform attestation, and issues the device certificate that the edge then requires. Nothing about your identity provider or your apps has a default: the wizard asks, `devices.sh check` validates.

- **Device CA in a file:** a P-384 CA of this machine in `/etc/possessio/ca/devices/`; the key goes to the service only as a 0400 secret, and the service refuses it if it is a link, readable by group or others, or does not match the certificate. It lasts 5 years and is extended with the same key at start when under 30 days are left. The edge stops accepting the internal CA as device CA and trusts this one; a device CA of your own already in `/etc/possessio/pki/envoy/device-ca.crt` is left alone, with a warning.
- **Network:** clients reach it only through the edge, at `https://<POSSESSIO_ENROLL_DEVICES_HOST>/v1/`, with the WAF and the rate limits but without the gate. The edge removes any `X-Possessio-Device-Cert` sent by the client and writes the certificate it validated itself; the service accepts that header only from the edge's internal certificate. The operator listener (revocation) is on loopback inside the container and never published. The service reaches PostgreSQL over mTLS on an internal network the edge is not on, as the `possessio_enroll` role, whose password is passed to `psql` on stdin, never on the command line.
- **Public certificate:** with `POSSESSIO_TLS=files`, your certificate must also cover the enrollment name.
- **Not yet:** no revocation list (CRL) for the device certificates; a revoked device is refused because the gate reads the registry, not because of the certificate. step-ca as the device CA is the next phase.

`devices.sh status` shows the state; `devices.sh off` turns it off (then `apps.sh apply` to remove the route).

To act on one device, copy its id from the Devices screen and run, on the server, `sudo devices.sh suspend ID` (refused until `resume ID`) or `sudo devices.sh revoke ID` (final, asks first). Each change stays in the registry's audit trail with your server user; repeating a command changes nothing. The gate reads the device state on every request, so from the next request a suspended or revoked device is refused on the routes that require a device. The revoke command does not end the user's sessions at the identity provider, nor access to routes that do not require a device: that happens only when Shared Signals is configured (`POSSESSIO_SSF_CONFIG`, which sends `session-revoked`); without it, end the sessions in the identity provider.

### Internal certificates

The services of the stack talk to each other with certificates of an internal CA, created by the wizard. Every day at 04:00 and at each start, those with less than 30 days left are renewed for 365 days with the same key, so the sensors keep recognizing the collector. PostgreSQL and the local Vault reload; Redis, the collector, Keycloak, the gate and the edge restart, the edge last. It happens about once a year and takes the application away for some seconds; restarting Redis ends the open application sessions.

The CA of a new installation lasts 10 years. From 90 days before the end, the console and `install.sh check` warn. Under 30 days it is extended by itself, with the same key, so the stack does not stop.

```sh
sudo /opt/possessio/current/deploy/container/certs.sh check                   # until when each one is valid
sudo /opt/possessio/current/deploy/container/certs.sh renew                   # renew and apply now
sudo /opt/possessio/current/deploy/container/certs.sh rotate-ca --yes         # new CA, with a new key, and every certificate issued again
```

Run `rotate-ca` in a maintenance window: every service restarts. If one does not come back, the previous CA returns by itself; it stays in `/etc/possessio/ca/old-<date>`. Sensors enrolled through the console need nothing. If the key of the CA leaked, use `rotate-ca --yes --drop-old`: the collector then also refuses sensors whose certificate was issued by hand by the old CA. Certificates from SPIRE or from your company's CA are not touched.

## 7. Known limits

- **Rehearsal on an Ubuntu 24.04 amd64 VM (4 vCPU, 16 GB):** `check` recognized the system, kernel, Docker, Compose and memory and showed each block with its reason; the disk requested was 73 GiB (hence the 80 GB minimum); `prepare --dry-run` listed updates, sysctl, auditd, chrony, ufw and Docker hardening. The installer's offline tests passed. The rehearsal did not reboot the machine, load AppArmor or start the images.

- The installer has automated tests against simulated hosts (in `sh` and `dash`) and was validated on a real Ubuntu arm64 VM. SELinux and `dnf` hosts have only the simulated tests; on amd64, only the `check` and `prepare --dry-run` rehearsal above ran. The keyless check of the release images has not run on a real host yet. Rehearse on a disposable VM identical to production before the first installation.
- Passkey and DBSC login in front of the legacy application exists as a module but is not yet mounted by the gate in the default installation.
