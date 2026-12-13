<!-- Copyright 2026 Under Protection · SPDX-License-Identifier: AGPL-3.0-only -->
# Host alternative: RHEL or Ubuntu at CIS Level 2 (BK-H30)

**English** · [Português (Brasil)](cis-level2.pt-BR.md)

When the platform cannot run Bottlerocket, Flatcar or Talos, the supported alternative is RHEL 9 or Ubuntu 24.04
hardened to the CIS Benchmark **Level 2 – Server**. This is a checklist for the operator; nothing here is executed by
the suite. Apply with the vendor tooling and keep the scan report with the release evidence:

- RHEL 9: `oscap xccdf eval --profile xccdf_org.ssgproject.content_profile_cis --results cis.xml /usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml`
- Ubuntu 24.04 (Ubuntu Pro): `usg audit cis_level2_server`, then `usg fix cis_level2_server`

| # | Control | Why it matters for the suite |
|---|---|---|
| 1 | Separate partitions for `/tmp`, `/var`, `/var/log`, `/var/log/audit`, `/home` with `nodev,nosuid` (and `noexec` on `/tmp`) | No execution from writable paths, same idea as the container tmpfs |
| 2 | Unused filesystems and protocols disabled (cramfs, squashfs, udf, usb-storage, dccp, sctp, rds, tipc, algif_aead) | Smaller kernel attack surface on tier-0 nodes |
| 3 | Secure boot on, bootloader password, kernel `lockdown=integrity` | Kernel and bootloader cannot be swapped by a root shell |
| 4 | SELinux enforcing (RHEL) or AppArmor enforcing (Ubuntu), all profiles loaded | BK-H11 profile (`apparmor/possessio-default`) needs the LSM on |
| 5 | `auditd` on with immutable rules (`-e 2`), audit of `execve`, module loading, time and identity changes | Host-side trail for the runtime alerts of BK-H31 |
| 6 | SSH: no root login, no passwords, key-only from the bastion, `MaxAuthTries 3`, idle timeout | Host access is an attack path around every container control |
| 7 | No compilers, no package caches, minimal packages; automatic security updates | Fewer tools for an attacker who lands on the host |
| 8 | sysctl: `kernel.kptr_restrict=2`, `kernel.dmesg_restrict=1`, `kernel.unprivileged_bpf_disabled=1`, `kernel.yama.ptrace_scope=2`, `user.max_user_namespaces` limited, redirects off | Blocks common container-escape and eBPF abuse primitives |
| 9 | Time sync with authenticated NTP (chrony with NTS) | Token, DPoP and certificate validity depend on the clock |
| 10 | Container runtime: rootless or userns-remap, `no-new-privileges` default, live-restore, no TCP socket for the daemon | Same defaults as BK-H11 on the host side |
| 11 | Local firewall default-deny inbound; only kubelet/runtime ports from the control plane | Matches BK-H51 at the node level |
| 12 | File integrity (AIDE) on `/etc`, `/usr/bin`, `/usr/sbin`, daily | Detects host tampering between images |

Record deviations (control, reason, compensating control, owner, expiry) in the deployment's risk register.
