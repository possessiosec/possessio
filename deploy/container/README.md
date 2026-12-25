<!-- Copyright 2026 Under Protection · SPDX-License-Identifier: AGPL-3.0-only -->
# Container delivery of the protection stack (S-0040)

**English** · [Português (Brasil)](README.pt-BR.md)

Reference implementation of [spec/suite/container-delivery.md](../../spec/suite/container-delivery.md) (`BK-CD*`). The
stack (Envoy, WAF, gate, Redis, PostgreSQL) runs on its own machine in front of the web server. Keycloak is optional:
`install.sh apply --idp keycloak` records `POSSESSIO_IDP=keycloak` and `start.sh` then adds `compose.keycloak.yaml`
(+4 GiB of memory; `install.sh check` shows the total). By default the gate verifies the passkey and the token comes from the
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
| `telemetry-setup.sh` | Telemetry of the default installation (BK-T83, BK-T84): `ensure` (called by `start.sh` after the images are verified) creates once the certificates, the pseudonym key, the audit key (with the image itself) and `telemetry.json`; if it cannot, the stack starts without telemetry and says why. |
| `certs.sh` | Internal certificates (BK-CR01 to BK-CR07): `renew` (daily timer, and at each start by `start.sh`) signs again those under 30 days with the same key and reloads or restarts only the services that need it; `check` shows the validity; `rotate-ca --yes` replaces the internal CA and goes back by itself if a service does not return |
| `devices.sh` | Device enrollment, compose-enroll phase A (BK-CD75 to BK-CD79), off by default: `setup` validates the client inputs (identity provider issuer, audience and JWKS in https, Apple Team ID and bundle id, Android Key Attestation), writes them to `host.env` with `POSSESSIO_ENROLL_DEVICES=on` and runs `ensure`; `ensure` (called by `start.sh` when on) creates once the device CA in a file, the 0400 secrets, the `possessio-enroll` certificate and the `possessio_enroll` password; `check`, `status`, `off`. `start.sh` then adds `compose.devices.yaml`, and `apps.sh render` adds the edge route. No CRL; step-ca is phase B. |
| `units.sh` | systemd units that must also reach installations that only update: Tetragon copy, daily renewal and the operations agent. Called by `install.sh` and by `start.sh` (BK-CR05, BK-OP55). `units.sh auto-update` turns automatic updates on |
| `service-setup.sh` | Services of the default installation that feed console screens: `ensure history` (called by `start.sh`) creates once the keys, `history.json` and the directories of the device history (BK-DH21); `placeholders history` only lets the stack start without it. `ensure csp` issues the certificate of the browser policy service and adds each application of `apps.env` in observation (BK-CP55) |
| `csp.sh` | Browser policy in the container installation (BK-CP57): `status`, `draft`, `approve FILE WHO WHY`, `rollback WHO WHY` and `edge` (puts the edge in the mode the version in force asks, BK-CP73; approve and rollback do it too), run in a throwaway container of the verified image |
| `guard.sh` | Contracts per application (BK-CD83): `status`, `apply FILE`, `promote APP`, `demote APP`, `remove APP`, `undo` and `sign`. Builds and checks in a throwaway container of the gate's image; signs with the operator's key on the host. |
| `egress.sh` | Egress guard (BK-CD84), optional: `on`, `off`, `status`, `apply APP FILE`, `owners APP FILE`, `canary CUSTOMER`, `promote APP`, `demote APP`, `remove APP` and `undo APP`. Records answers that carry another customer's data; blocks only after `promote`. |
| `tetragon-log.sh` | Unit `possessio-tetragon-log`: copies only the suite's events from the Tetragon export of the host to the telemetry (BK-T86) |
| `update.sh` | Automatic update: `fetch` finds the newest release, checks the signature and offers it to the `possessio-ops` guard; `exec` runs the switches the guard asks for (in-place, with rollback); `status`. systemd timer and path with `install.sh apply --auto-update` or, afterwards, `units.sh auto-update` |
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

The configuration, the database, the local Vault, the audit trail and the logs are backed up by `backup.sh` ([config-backup.md](../../spec/suite/config-backup.md)): `apply` creates the keys and `apply --systemd` also enables `possessio-backup.timer`, which checks every hour and writes encrypted copies to `/srv/possessio/backup`. Take the recovery key off the server with `sudo deploy/container/backup.sh key-saved`; restore with `backup.sh restore KEY COPY`. On the same server the database and the Vault come back only with `--with-data`.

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
