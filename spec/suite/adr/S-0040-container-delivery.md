# S-0040 · Container delivery of the protection stack, with an installer that updates and hardens the host first

**English** · [Português (Brasil)](S-0040-container-delivery.pt-BR.md)

- Status: **accepted** by the maintainer on 2026-11-29 for the form of delivery (signed containers plus one installer for several distributions and CPUs; `.ova` and native packages deferred), for the operating system gate (update, reboot, harden, then install) and for variant A of the legacy server (decision cards); the remaining choices below are proposed and reversible.
- Context: the protection stack runs on its own machine in front of the web server; only the sensor and the optional fence go on the legacy host and already ship as packages for every CPU and distribution (S-0026). The S-0011 profile assumes a host that enforces AppArmor or SELinux and seccomp, and an operating system that is up to date; nothing checked either.
- Decision: [container-delivery.md](../container-delivery.md), `BK-CD01..CD52`. (1) Every suite image for `linux/amd64` and `linux/arm64`, built without CPU emulation. (2) `install.sh` decides the LSM from what the runtime enforces, refuses a host without one unless the operator accepts it in writing, and records its decisions in `host.env`, read by `start.sh`; the Compose file is the same on every host. (3) `prepare` applies every pending update, stops for a reboot when the kernel changed, applies a hardening baseline, and `apply` refuses until all of that is in force. (4) A `key-offline` trust mode for isolated networks.
- Variant 1, Podman (decided by the maintainer on 2026-11-30: Docker only):
  - **Docker only on the protection machine**; Podman is refused with the reason. The homologation showed that Podman with Compose v2 cannot apply the edge seccomp profiles and refuses the PostgreSQL tmpfs `uid` option.
  - Later, only if a customer asks: Podman through Quadlet units, which take seccomp profiles by path.
  - Refused: `podman-compose` (partial support for health conditions and secrets) and Podman with its default seccomp on the edge (the edge loses its own profile).
- Variant 2, host without an active LSM:
  - **A (in the spec)**: refused unless `--accept-no-lsm`, recorded with the date.
  - B: warning only. Looks protected, is not.
- Variant 3, legacy server (decided by the maintainer: A):
  - **A**: the sensor only reports pending updates and releases that no longer receive fixes; nothing is changed on that host.
  - B: the same gate as the protection machine. Refused: forcing updates can break the legacy application.
- Rejected alternatives: a virtual appliance as the only delivery (one more operating system for the project to patch, does not fit managed platforms); installing Docker or Podman from the installer (golden images and support contracts are the operator's); relying on documentation for the host baseline (defaults are what ships).
- Consequences: rules `BK-CD*`; threats ST-360..ST-369; `start.sh` reads `host.env` and `release.env`; the production Compose takes the LSM per zone from variables whose defaults are AppArmor; a homologation on a never-updated Ubuntu 22.04 VM found and fixed five defects, among them two in the S-0011 profile that had never started as a whole.
- Residual risk: on SELinux hosts the edge does not get the `exec` denial of the AppArmor profile (ST-364); `key-offline` has no transparency log (ST-366); the baseline is a subset of CIS Level 2.
