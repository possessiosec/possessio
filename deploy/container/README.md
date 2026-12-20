<!-- Copyright 2026 Under Protection · SPDX-License-Identifier: AGPL-3.0-only -->
# Container delivery of the protection stack (S-0040)

**English** · [Português (Brasil)](README.pt-BR.md)

Reference implementation of [spec/suite/container-delivery.md](../../spec/suite/container-delivery.md) (`BK-CD*`). The
stack (Envoy, WAF, gate, Redis, PostgreSQL) runs on its own machine in front of the web server. Keycloak is optional:
`install.sh apply --idp keycloak` records `POSSESSIO_IDP=keycloak` and `start.sh` then adds `compose.keycloak.yaml`
(+2 GiB; 8 GiB recommended instead of 6 GiB). By default the gate verifies the passkey and the token comes from the
customer's IdP. The legacy
server only gets `possessio-sensor` (and optionally the fence), from the packages in `go/sensor`.

| Path | What |
|---|---|
| `bootstrap.sh`, `wizard.sh`, `lib/ui.sh` | Entry command (verifies the signature first) and the nine-step wizard with progress bars; `vault-local.sh` for sites without a Vault |
| `apps.sh` | Protected applications from `/etc/possessio/apps.env`: `check`, `render` (gate and edge configuration) and `apply` (shows the difference, keeps the previous files, recreates envoy, gate and console). The console prepares the file; an admin runs `apply` on the server (BK-CD69) |
| `install.sh` | POSIX sh installer. `prepare`: updates, reboot when needed, Docker Engine when missing (through `docker-install.sh`), hardening baseline (through `host-prepare.sh`). `check`: what this host can enforce (`--json` for machines). `apply`: prepares the host for the S-0011 production profile |
| `host-prepare.sh` | `status`, `update`, `harden` for the protection machine only (BK-CD40..CD52) |
| `docker-install.sh` | `can-install`, `ensure`: without Docker, installs Docker Engine and the Compose plugin from Docker's official repository with the key fingerprint checked (Ubuntu 24.04, RHEL/Rocky/AlmaLinux 9); an existing Docker is only checked (BK-CD12) |
| `images/go-service.Dockerfile` | Go services for `linux/amd64` and `linux/arm64` by cross-compilation; targets `gate`, `waf`, `telemetry`, `console`, `collector` |
| `build.sh` | `--check-bases` (every base has both CPUs), multi-platform build and push, `release.env` with digests |
| `enroll.sh` | Server enrollment from the console: `setup` creates the minimal enrollment CA (key only in the collector's secret), the directory shared by collector and console and the collector address in `host.env`; `start.sh` then adds `compose.enroll.yaml`. `status` prints the address and pin the console shows. The wizard runs `setup`. |
| `update.sh` | Automatic update: `fetch` finds the newest release, checks the signature and offers it to the `possessio-ops` guard; `exec` runs the switches the guard asks for (in-place, with rollback); `status`. systemd timer and path with `install.sh apply --auto-update` |
| `bundle.sh` | Deterministic operator bundle from a commit, with `SHA256SUMS`; signed with `cosign sign-blob` in the release |
| `test/` | `run.sh`: cases against fake hosts (root in a directory, stubs), in `sh` and `dash`, plus shellcheck |

## Guided installation (one command)

The installation is done from the terminal, not from the console. The entry command verifies the bundle signature
before running anything; the wizard updates the system, reboots when needed, hardens it, asks what to protect,
installs, verifies every image and ends with the first administrator's one-time passkey link.

```bash
# download possessio-install.sh and possessio-install.sh.sigstore.json, then verify it with cosign verify-blob
#   (the exact commands are in the Install section of the root README)
sudo sh possessio-install.sh --version <v> --release-url https://<release> \
     --identity '<CI identity regex>' --issuer https://token.actions.githubusercontent.com
# isolated network: not supported yet in this version (the release publishes no public key or image bundle)
# automation:        ... -- --answers answers.env        (the wizard saves one in /var/lib/possessio-install)
```

Every key of the answers file, its accepted values and defaults, and a complete example are in
[Answers file (unattended install)](../../docs/self-install.md#answers-file-unattended-install).

With a terminal it is interactive, with progress bars per step; without one (pipes, CI) it prints plain lines.
Accepted systems are a closed list (spec BK-CD11); anything else is refused without an option to force it. Docker
Engine only: Podman with Compose cannot apply the edge seccomp profiles (BK-CD67).
Without Docker, `install.sh prepare` and the wizard install Docker Engine and the Compose plugin from Docker's official
repository (`docker-install.sh`: Ubuntu 24.04 and RHEL, Rocky and AlmaLinux 9, amd64 and arm64; repository key checked
against a pinned fingerprint before it is trusted; no downloaded script is run). An existing Docker is only checked,
never upgraded or replaced; below Engine 20.10 or Compose 2.20 the installer stops and says what to upgrade.
`POSSESSIO_DOCKER_INSTALL=no` turns the automatic installation off.

## Operator flow

```bash
cosign verify-blob --bundle possessio-stack-<v>.tar.gz.sigstore.json \
  --certificate-identity-regexp '<CI identity>' --certificate-oidc-issuer '<issuer>' possessio-stack-<v>.tar.gz
tar -xzf possessio-stack-<v>.tar.gz && cd possessio-stack-<v>
sudo deploy/container/install.sh prepare          # exit 3 = reboot and run it again
sudo deploy/container/install.sh check
sudo deploy/container/install.sh apply --install-cosign --systemd \
  --signer-issuer https://token.actions.githubusercontent.com --signer-identity '<CI identity>'
# secrets (Vault Agent) and internal certificates (SPIRE or the company CA), as in deploy/hardening
sudo /opt/possessio/current/deploy/hardening/compose/start.sh
```

What the installer decides per host:

| Host | LSM used | Edge |
|---|---|---|
| Ubuntu, Debian, SUSE with AppArmor | `apparmor=possessio-default`, `possessio-envoy`, `possessio-waf` in enforce | seccomp + AppArmor (no `exec`) |
| RHEL, Rocky, Alma, Oracle, Fedora, Amazon Linux 2023 with SELinux enforcing | `label=type:container_t`, `container_file_t` contexts | seccomp + SELinux MCS (no dedicated type yet) |
| Permissive SELinux, Docker without `selinux-enabled`, no LSM | refused (`--accept-no-lsm` records the risk) | seccomp only |
| Rootless runtime | refused with AppArmor; warning with SELinux | — |
| `armv7`, `i386`, other CPUs | refused (use the sensor packages) | — |

## Support package (S-0068)

In the console, **Support package** downloads a `.zip` (`YYYY-MM-DD_HH-MM_Possessio_vN.N.zip`) with the main logs of the application and of Possessio, secrets removed and personal data pseudonymised, a `resumo.json` with refusals grouped by route and reason and a `LEIA-ME.md` with a prompt ready for an AI. Container output reaches the console through `support-spool.sh` (timer `possessio-support-spool.timer`, every 5 minutes, enabled by `apply --systemd`; without systemd, `sudo deploy/container/support-spool.sh enable` or schedule `run`). To include the application's containers, list their names in `POSSESSIO_SUPPORT_CONTAINERS` in `/etc/possessio/host.env`; for application log files, mount them read-only in the console and pass `-support-log name=/path`.

## Homologation (2026-11-29)

One ARM64 VM with Ubuntu 22.04 from April 2022, never updated, and Docker from the distribution: `prepare` applied 359
updates, stopped for the reboot (kernel 5.15.0-25 → 5.15.0-204), then applied the baseline; `check` released the host;
`apply` loaded the AppArmor profiles in enforce (first time on a real kernel) and installed cosign with the pinned
checksum. The images were built for arm64 in the VM, signed with a laboratory key and verified by `start.sh`
(`key-offline`); Envoy, WAF and gate came up in mTLS with the assertion key in Vault Transit, Redis and PostgreSQL in
mTLS; a request without a proof was refused by the gate after the WAF flagged its SQL injection. A legacy Ubuntu 16.04
server with DVWA got the sensor from its `.deb`, and the collector accepted its signed batches. Five defects found
there are fixed in this branch (see the spec §7).

**Not run here:** Podman, SELinux and the dnf, zypper and apk paths on real hosts (fake hosts only); an amd64 host;
Tetragon standalone policies in a real agent; the Keycloak suite image in the VM (the official image by digest stood
in for the Compose reference).
