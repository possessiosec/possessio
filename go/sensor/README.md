# possessio-sensor

Read-only host sensor for legacy servers. Specification: [spec/suite/sensor.md](../../spec/suite/sensor.md) (BK-N*, tests NT-*), decisions [S-0016](../../spec/suite/adr/S-0016-sensor.md) and [S-0017](../../spec/suite/adr/S-0017-fence.md) (accepted); host containment (egress learning, the fence's egress capability and `possessio-heal`): [spec/suite/host-containment.md](../../spec/suite/host-containment.md), decision [S-0037](../../spec/suite/adr/S-0037-host-containment.md); learning mode of the tracer (AppArmor in complain, auditd, a positive profile the console builds and the administrator applies): [spec/suite/sensor-learn.md](../../spec/suite/sensor-learn.md), decision [S-0051](../../spec/suite/adr/S-0051-sensor-learn-mode.md) (accepted). Go, standard library only, `CGO_ENABLED=0`, `go.mod` at `go 1.20` so the same source builds with the three tier toolchains (S-0015 §4).

## Layout

| Path | What | Rules |
|---|---|---|
| `internal/fim` | Read-only scan, Merkle root (RFC 6962 style), diff | BK-N40..N43 |
| `internal/budget` | Disk read budget | BK-N22 |
| `internal/tail`, `internal/redact` | Log tailing across rotation and truncation, redaction | BK-N31..N33 |
| `internal/webcode` | Executable classification, file → route map, change events | BK-N50, BK-N51 |
| `internal/discover` | nginx and Apache configuration, read-only proposals | BK-N30 |
| `internal/envelope`, `internal/strictjson` | Ed25519 envelopes chained by SHA-256, strict JSON | BK-N60, BK-N63 |
| `internal/spool`, `internal/transport` | Bounded spool, outbound mTLS with collector key pin | BK-N24, BK-N62 |
| `internal/tier`, `internal/update`, `internal/hostprio` | Tier check, signed update manifest, lowest priority | BK-N11, BK-N12, BK-N22, BK-N70, BK-N71 |
| `internal/agent` | The cycle: heartbeat, scan, diff, events, logs, ship | BK-N20..N25, BK-N64 |
| `internal/collector` | Chain verifier, HTTP handler | BK-N63..N65 |
| `internal/indicators`, `internal/analysis` | Web shell indicators; mode B on the host with budgets and automatic recorded fallback to mode A | BK-N53..N58 |
| `internal/netconn`, `internal/bypass` | Established TCP connections without privileges; gate bypass findings from connections and access logs | BK-N100..N105 |
| `internal/fence` | Signed commands, fixed scope, simulation, confirm and health rollback, iptables/nft/netsh backends, exec without shell; the separately enabled `egress` capability in its own chain or table on the output hook | BK-N110..N123, BK-N210..N219 |
| `internal/outbound`, `internal/sockowner` | Outbound destinations learned without privileges (sampled socket table, owner executable when readable), proposal with phases and states, the fence's blocked-attempt log lines | BK-N200..N205, BK-N217 |
| `internal/dnsq` | A and AAAA queries to one configured resolver with the answer's TTL, strict bounded parsing (20000 mutations per test run) | BK-N212 |
| `internal/signed` | Wire format of operator commands shared by the fence and the healer (Ed25519 over the exact body) | BK-N112, BK-N113 |
| `internal/heal`, `cmd/possessio-heal` | Optional, privileged, Linux-only healer: good list by release notice, freeze only in `paranoia`, quarantine by rename, verified restore, thaw with two signatures, local thaw; every path through `openat` with `O_NOFOLLOW` | BK-N220..N243 |
| `internal/learn`, `cmd/possessio-tracer` | Optional, privileged, Linux-only learning mode: complain profile and audit rules per subject, parsing of AppArmor and audit records, strong alert for a shell started by the runtime, aggregation, enforce of the console's profile after hash and structure checks, rollback | BK-AP01..AP40 |
| `cmd/possessio-sensor`, `cmd/possessio-collector` | Binaries (the collector is a reference for pilots, with an optional fence command queue `-fence-dir`) | BK-N124 |
| `cmd/possessio-fence` | Optional, privileged binary of [fence.md](../../spec/suite/fence.md): `run`, `clear`, `sign` (also `--egress-file`), `add-signature`, `keygen` | BK-N110..N125, BK-N210..N219 |
| `internal/pkg`, `cmd/possessio-pkg` | deb, rpm, apk and tar.gz writers, standard library only, deterministic (build time only) | BK-N17 |
| `internal/selfcheck` | Guard that sensor, fence and heal stay self-contained: no process, cgo or plugin; static ELF; system DLLs only | BK-N16 |
| `install.sh`, `render-installer.sh` | One-command install on the legacy server: detects CPU, kernel tier and package format, checks each package against the SHA-256 embedded at release time, installs with the native tool ([INSTALL.md](INSTALL.md)) | BK-N17, BK-N18 |
| `test/one-command.sh` | The one-command installer in clean containers (deb, rpm, apk, tar, el6 with a 2.6.32 kernel stub) and a tampered package refused | BK-N18 |
| `test/distros.sh`, `test/distros.txt` | Install, run and remove in clean containers of each distribution and CPU; empty file system run | BK-N18 |
| `test/egress.sh`, `test/dnsstub` | Egress on real `iptables` 1.4.7 in `centos:6`, with the reference collector and a laboratory resolver | NT-90..NT-93 |
| `test/heal.sh` | `possessio-heal` and the `LinuxFS` tests as root in `centos:6`, with the reference collector | NT-94..NT-98 |
| `packaging/` | systemd units and SysV init scripts: the sensor with `nice 19` and idle I/O, the fence as root with only `CAP_NET_ADMIN`/`CAP_NET_RAW`, the healer as root with only the file capabilities (`CAP_CHOWN`, `CAP_FOWNER`, `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`), the tracer's service with only `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE` | BK-N21, BK-N22, BK-N110, BK-N236, BK-AP38 |

## Build and test

```sh
go test ./...                              # with the current toolchain
GOTOOLCHAIN=go1.23.12 go test ./...        # legacy-linux toolchain
GOTOOLCHAIN=go1.20.14 go test ./...        # legacy-windows toolchain
./build.sh                                 # sensor and fence for amd64, 386, arm64, armv7 and Windows, heal and tracer for Linux, packages, collector, in dist/
test/distros.sh dist                       # NT-44 and NT-45 (docker; arm needs qemu-user in binfmt_misc)
test/egress.sh                             # NT-90..NT-93 on real iptables (docker)
test/heal.sh                               # NT-94..NT-98 with the real healer (docker)
```

## Platform results (2026-11-28)

| Test | Result |
|---|---|
| Unit tests on Go 1.24.7, 1.23.12 and 1.20.14, and with `-race` | green |
| `go vet` for `GOOS=windows` with Go 1.20.14 | green |
| NT-19: `modern` amd64 binary in `centos:6` (glibc 2.12) and `ubuntu:12.04` (eglibc 2.15) containers, as `nobody`: `version`, `scan`, `run --once` over mTLS to the reference collector, chain continued between the two containers, new `shell.php` raised `web_executable_change` with indicator `exec_fed_by_request` | green |
| NT-19: `legacy-linux` amd64 and 386 binaries in the same containers: `version` and `scan` run; `run` refuses with `tier_mismatch` because the container kernel is 6.x (NT-16 behavior) | as expected |
| NT-22..NT-26 (modes B and A, fallback) in unit and agent tests, on the three toolchains and with `-race` | green |
| Mode B binary in `centos:6` and `ubuntu:12.04`: new `x.php` and `y.php` raised `eval_decoded_input` and `known_web_shell_marker`; `analysis.json` stays `host` | green |
| NT-27..NT-29 (bypass by connection and access log, pages of 100) and NT-30..NT-39, NT-41 (fence) on the three toolchains and with `-race` | green |
| NT-40: `legacy-linux` fence binary in `centos:6` with `NET_ADMIN`, real `iptables` 1.4.7 (Oracle Linux 6 package), reference collector with `-fence-dir`: gate kept, other source and its already established connection cut, drift reapplied, remove, rollback without confirm, `clear` while running | green; `ip6tables`, `nft` and `netsh` not run on a real kernel |
| NT-42: no process, cgo or plugin outside the fence's firewall runner; ten binaries static (ELF without interpreter or needed library), Windows PE with system DLLs only (2026-11-29) | green |
| NT-43: deb, rpm, apk, tar structure and byte-identical rebuilds; rpm read by `rpm -K` of CentOS 6 (`sha1 md5 OK`) and Rocky 9 (`digests OK`) | green |
| NT-44 (2026-11-29): 47 clean containers, install with the native tool, unprivileged user, `run --once` accepted by the collector (3 envelopes each, 0 refused), removal. amd64: CentOS 6 and Oracle Linux 6 (legacy `el6` rpm, refuses with `tier_mismatch` on the container kernel as expected), CentOS 7, Oracle Linux 7, 8, 9, RHEL 8 and 9 UBI, Rocky 8 and 9, Alma 8 and 9, Fedora 41, Amazon Linux 2018.03, 2 and 2023, openSUSE Leap 15.6, Ubuntu 12.04, 14.04, 16.04, 18.04, 20.04, 22.04, 24.04, Debian 7 to 12, Alpine 3.12, 3.16, 3.20, BusyBox (tar). 386: Debian 12, Ubuntu 18.04, Alpine 3.20. arm64 (QEMU): Ubuntu 22.04, Debian 12, Amazon Linux 2023, Oracle Linux 9, Rocky 9, openSUSE 15.6, Alpine 3.20. armv7 (QEMU): Debian 12, Ubuntu 22.04, Alpine 3.20 | green (second run; the first found the three install-script bugs fixed in `bb42179`) |
| NT-45: sensor `scan` and fence `version` in an empty file system on amd64, 386, arm64, armv7 | green |
| Not run here: SUSE Linux Enterprise images (registry not reachable; openSUSE Leap shares its userland) and real arm hardware | — |
| Host containment (S-0037, 2026-11-30): unit, agent, CLI and battery tests (`BAT-CON-01..05`) on Go 1.27.4 with `-race`, 1.23.12 and 1.20.14 | green |
| NT-90..NT-93 (`test/egress.sh`): `legacy-linux` fence in `centos:6` with `NET_ADMIN`, real `iptables` 1.4.7 from the Oracle Linux 6 package (signature checked, files mounted read-only because the Docker disk was full), reference collector, laboratory resolver, internal and "internet" (TEST-NET-2) networks: 44 checks (would-block by executable, apply, database and relay kept, unseen internet and metadata refused, open beacon cut, inbound replies, foreign resolver dropped, per-kind logging counters, NT-91 refusal, `paranoia`, two signatures to leave it, drift, relay moving address, rollback without confirm, `clear` while running). Under Apple's x86 emulation the executable shows as `/run/rosetta/rosetta` | green |
| NT-94..NT-98 (`test/heal.sh`): `legacy-linux` healer as root in `centos:6`, reference collector with `-heal-dir`, `LinuxFS` tests as root | green (first run found the NT-97 defect fixed in `ec7b80f`) |
| Not run for S-0037: `nft` and `netsh` egress, `ip6tables` (no IPv6 filter table in the container kernel), real 2.6.32 kernels | — |
| NT-20: real kernels (Ubuntu 12.04 VM, CentOS 6 VM, Windows Server 2012 R2) | **not run**: containers share the host kernel, so the kernel floor is still verified only by the Go release notes |
