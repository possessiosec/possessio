# S-0026 · Sensor and fence on more CPUs and distributions, self-contained, with native packages

**English** · [Português (Brasil)](S-0026-sensor-platforms.pt-BR.md)

- Status: **accepted** on 2026-11-29 (the maintainer's request; the choices below are the implementation's and can be revisited) · extends S-0016 and S-0017
- Context: the maintainer asked that `possessio-sensor` support arm, i386 and amd64 and the popular distributions (Oracle Linux, Amazon Linux, Ubuntu, Debian, RHEL, CentOS and others), and that it be **self-contained**: it must not depend on another package on the host, such as a Python runtime. S-0016 already made the sensor a static Go binary; what was missing was the CPU list, the packages each distribution installs natively, and a test that proves both on clean systems.
- Decision:
  1. **CPUs** (BK-N15): `modern` for linux/amd64, linux/386, linux/arm64 and linux/arm v7 (hard float); `legacy-linux` for amd64 and 386 only (kernel 2.6.32 hosts on arm are not a target); Windows amd64 in both Windows tiers. The `modern` toolchain is the CI floor, Go 1.27.4; the legacy tiers keep their own (S-0015 §4, BK-N13).
  2. **Self-contained** (BK-N16): one static ELF per CPU, `CGO_ENABLED=0`, no interpreter and no needed library; it runs in an empty file system. The sensor never starts another program. The fence starts only the host's own firewall tool (`nft`, `iptables`, `netsh`), which is the firewall itself; a host without one is refused at start. Install scripts use only `/bin/sh` and the base system's `useradd` or BusyBox `adduser`. No package declares a dependency.
  3. **Packages** (BK-N17): `deb`, `rpm`, `apk` and `tar.gz` for every `modern` CPU; for `legacy-linux`, an `el6` `rpm` and a `tar.gz`. Written by `possessio-pkg`, part of the module, standard library only, deterministic from `SOURCE_DATE_EPOCH`. Nothing starts at install; removal of the fence clears its rules.
  4. **Matrix** (BK-N18): every release installs both packages with the distribution's own tool in clean containers of the listed distributions and CPUs (arm through QEMU user emulation), runs one cycle as the unprivileged user to a collector, removes them, and runs both binaries in an empty file system.
- Alternatives rejected:
  - nFPM or another third-party packager: one more supply chain in the release for a few hundred lines of format code; a build-time tool download was also refused in the development environment.
  - The distributions' own `rpmbuild`, `dpkg-deb` and `abuild` in containers: a build that depends on mutable images.
  - A dynamically linked build, or a scripting runtime: contradicts the requirement.
  - A legacy `deb` for Debian 6: kernel 2.6.32 Debian hosts use the `tar.gz`.
- Consequences: packages are unsigned; the release signs `SHA256SUMS` and each file with cosign (S-0012) and a signed repository is future work (ST-200). Containers share the host kernel: the matrix proves the userland, not the kernel floor, which stays with NT-20. New threats ST-200 to ST-205.
