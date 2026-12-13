# `possessio-sensor`: read-only host sensor for legacy servers

**English** · [Português (Brasil)](sensor.pt-BR.md)

> Draft 0.1.0 · 2026-11-28 · decision [S-0016](adr/S-0016-sensor.md) (**accepted** 2026-11-28: mode B by default with automatic, recorded fallback to mode A). Language and build tiers follow the language ADR (S-0015, accepted 2026-11-28 with variant A, §4): Go, static, standard library only, one source and three build tiers. A first implementation lives in `go/sensor` on branch `feat/sensor`.

## 1. Why

The gate sees requests. It cannot see the files and logs of the legacy server behind it. The guard needs them to bind contracts to what is really deployed (BK-G50, BK-G53), and the guard's own review found a contradiction in the concept it came from: "agentless" and "learn from file hashes" cannot both hold (guard.md §2). This specification resolves it: the suite stays agentless in the request path, and a **separate, optional, read-only sensor** runs on the legacy host.

`possessio-sensor` is the only Possessio component that runs on the customer's existing server, outside the hardened environment of S-0011. That host may be old (CentOS 6, Ubuntu 12.04, Windows Server 2008 R2), unpatched, and administered by people outside the project. Every rule below follows from that.

It does four things:

1. **Integrates** with the server already there: discovers web server document roots and log files from their configuration, read-only, and proposes them to the operator.
2. **Collects logs**: tails files, survives rotation, redacts secrets, ships lines.
3. **File integrity monitoring (FIM)**: hashes and watches the files of the configured roots.
4. **Evaluates the web server's code** for the guard: classifies files that the web server executes, maps them to routes for file-routed stacks, and reports new or changed executables. Content indicators run **on the host by default (mode B)**, within a budget, and the sensor falls back by itself, with a record, to **mode A** (analysis in the collector) on incompatibility, resource use or another detected risk (BK-N54..N58).

## 2. Coverage goal: at least 70 % of server operating systems

The maintainer asked for at least 70 % of the server operating system market, including old hosts such as CentOS 6 (kernel 2.6.32, glibc 2.12) and Ubuntu 12.04 (kernel 3.2, glibc 2.15).

### 2.1 Sources (read 2026-11-28)

| Source | What it measures | Figures | Use |
|---|---|---|---|
| [W3Techs, operating systems](https://w3techs.com/technologies/overview/operating_system) (2026-11-27) | OS of public websites, where the OS is known | Unix 92.3 %, Windows 7.9 % | **Primary** |
| [W3Techs, Linux](https://w3techs.com/technologies/details/os-linux) (2026-11-28) | Linux share and distribution split | Linux 64.6 % of all sites with known OS. Of Linux sites: Ubuntu 15.3 %, Debian 5.2 %, CentOS 1.0 %, AlmaLinux 0.3 %, Amazon Linux 0.2 %, Rocky 0.2 %, Red Hat 0.1 %, CloudLinux 0.1 %, distribution unknown 77.7 % | Distribution split only |
| [StatCounter, "server"](https://gs.statcounter.com/os-market-share/server/worldwide) (Sep 2026) | Lists Android, iOS and desktop systems at the top | — | **Rejected**: not server data |
| [IDC server tracker 4Q25](https://www.idc.com/resource-center/press-releases/4q25servertracker/) (2026-03-12) | Vendor revenue | No OS figures | Not usable |

Limits, stated plainly: W3Techs measures **public websites**, not internal servers, and it gives no version split. No free, dated source of the installed base of enterprise servers by OS version was found. Paid reports (IDC, Gartner) were not read.

### 2.2 Why the goal holds anyway

The supported set does not depend on the distribution or its version, only on a kernel floor and a Windows floor:

| Family | Supported | Tier (§4) |
|---|---|---|
| Linux, any distribution, kernel ≥ 3.2 (Ubuntu 12.04 and later, Debian 7 and later, RHEL/CentOS/Alma/Rocky/Oracle 7 and later, SLES 12 and later, Amazon Linux, Fedora, openSUSE, Alpine) on amd64, 386, arm64 and armv7 | yes | `modern` |
| Linux kernel 2.6.32 to 3.1 (RHEL/CentOS/Oracle 6, Debian 6, SLES 11 SP1 to SP4) on x86-64 and 386 | yes | `legacy-linux` |
| Windows Server 2016, 2019, 2022, 2025 on amd64 | yes | `modern` |
| Windows Server 2008 R2, 2012, 2012 R2 on amd64 | yes | `legacy-windows` |
| Linux older than 2.6.32 (RHEL/CentOS 5, SLES 11 GA), Windows Server 2003 and 2008 (not R2), AIX, Solaris, HP-UX, z/OS | no | agentless fallback (§13) |
| FreeBSD 13 and later | not in the goal; Go builds it, untested | — |

**Conservative figure.** Counting only what W3Techs identifies as Linux plus Windows, the supported families are **64.6 % + 7.9 % = 72.5 %** of websites with a known OS, all versions included except those below the floors. The 27.7 % of "Unix" that W3Techs does not identify as Linux is counted as unsupported, although most of it is probably Linux too; the true figure is likely higher. Hosts below the floors are not measured by any source we read and are assumed small.

**Without the legacy tiers** the same families are still covered from kernel 3.2 and Windows Server 2016, which includes Ubuntu 12.04. The legacy tiers exist because the maintainer named CentOS 6 explicitly, not because the 70 % needs them.

BK-N1. The coverage claim names its source and date, and is recomputed at each release from the then current figures. A claim without a dated source is not published.

## 3. Architecture

```mermaid
flowchart LR
    subgraph host["Legacy host (TB10, not hardened)"]
        ws["Web server<br/>nginx, Apache, IIS, Tomcat"] --- files[("Document roots<br/>and logs")]
        s["possessio-sensor<br/>read-only, unprivileged,<br/>budgets, spool"]
        files -. "read" .-> s
    end
    s -- "outbound mTLS only,<br/>signed hash-chained envelopes" --> col
    subgraph sup["Supported host (hardened, S-0011)"]
        col["Collector<br/>chain check, silence alarm,<br/>code evaluation"]
        col --> guard["possessio-guard<br/>proposals (BK-G53)"]
        col --> siem[("SIEM / audit")]
    end
    upd["Signed release channel<br/>(S-0012)"] -. "pull" .-> s
```

The sensor never listens on a socket, never receives commands, and never changes the host. The collector is the only peer it talks to, besides the update channel it pulls.

## 4. Platforms and build tiers (`BK-N1x`)

| ID | Rule |
|---|---|
| BK-N10 | One source tree in Go, standard library only, `CGO_ENABLED=0`, built with `-trimpath`. `go.mod` declares `go 1.20`, and the code uses no standard library API added after Go 1.20, so it builds with every tier's toolchain. CI builds with the three toolchains on every change. |
| BK-N11 | Tiers: `modern` (current Go, updated with every Go release; Linux kernel ≥ 3.2, Windows Server ≥ 2016); `legacy-linux` (last Go that supports kernel 2.6.32, today 1.23.x); `legacy-windows` (last Go that supports Windows Server 2008 R2 and 2012, today 1.20.x). The tier is embedded in the binary and reported in every heartbeat. |
| BK-N12 | The installer and the sensor itself choose the tier from the kernel release or the Windows build. A legacy binary refuses to start on a host where `modern` runs (`tier_mismatch`). A `modern` binary refuses to start on a kernel below 3.2 or a Windows below 2016. |
| BK-N13 | Legacy tiers are best effort: they collect, hash and ship only; they talk only to a collector pinned by key (BK-N62); `doctor` lists each legacy host with an owner and an expiry, as other exceptions of the suite are. For each release `govulncheck` runs against each frozen standard library and the reachable advisories are published with the release. |
| BK-N14 | No eBPF, Tetragon, kernel module, `LD_PRELOAD`, `ptrace` or hook into the web server is ever required. Change events, where the host offers them (`inotify`, `fanotify`, Windows `ReadDirectoryChangesW`), are hints that schedule an early rescan of a path; the periodic full scan is the source of truth.  The learned hardening profile ([sensor-profile.md](sensor-profile.md), S-0031) uses eBPF, fanotify and `ptrace` only through the separate, optional `possessio-tracer`; the sensor itself still requires none of them. |
| BK-N15 | **CPUs** (S-0026). `modern`: linux/amd64, linux/386, linux/arm64, linux/arm v7 (hard float), windows/amd64. `legacy-linux`: amd64 and 386. `legacy-windows`: amd64. The `modern` toolchain is the CI floor (Go 1.27.4 today). |
| BK-N16 | **Self-contained.** Each binary is a static executable with no interpreter, no needed shared library and no runtime; it runs in an empty file system. The sensor never starts another program (no `os/exec`, cgo or plugin). The fence starts only the host's firewall tool (`nft`, `iptables`/`ip6tables` from `/usr/sbin` or `/sbin`, `netsh`) and refuses to start on a host without one. Install scripts use only `/bin/sh` and the base system's `useradd` or BusyBox `adduser`; no package declares a dependency. |
| BK-N17 | **Packages.** For every `modern` Linux CPU: `deb`, `rpm`, `apk` and `tar.gz`; for `legacy-linux`: an `el6` `rpm` and a `tar.gz`. They are written by `possessio-pkg` (standard library only, deterministic from `SOURCE_DATE_EPOCH`), install the binary in `/usr/bin` (sensor) or `/usr/sbin` (fence) with systemd, SysV and OpenRC services, create the unprivileged user and a `0700` state directory from the install script (not as a package entry, which apk and rpm would reset to root), and start nothing. Removing the fence clears its rules first. |
| BK-N18 | **Matrix.** Each release runs NT-44 and NT-45 on the distributions and CPUs of `go/sensor/test/distros.txt` (today 47 clean containers: Oracle Linux 6 to 9, CentOS 6 and 7, RHEL 8 and 9 UBI, Rocky and Alma 8 and 9, Fedora 41, Amazon Linux 2018.03, 2 and 2023, openSUSE Leap 15.6, Ubuntu 12.04 to 24.04, Debian 7 to 12, Alpine 3.12 to 3.20, BusyBox; 386, arm64 and armv7 for a subset). A distribution not listed is supported when its kernel meets BK-N11; the list is what is tested. |

## 5. Never harm the host (`BK-N2x`)

| ID | Rule |
|---|---|
| BK-N20 | **Read only.** The sensor opens monitored files read-only, takes no locks on them, never changes their timestamps where the platform lets it avoid that, and writes only inside its own state directory (offsets, baseline cache, spool, staged update). |
| BK-N21 | **Least privilege.** It runs as a dedicated unprivileged account. Read access comes from group membership or ACLs set by the operator (for example the `adm` group for logs, `log_group` in `auditd.conf` for the audit log). It never requires root or Administrator. A path it cannot read is reported as `unreadable`, never escalated. |
| BK-N22 | **Budgets.** Default budgets: disk read 4 MiB/s, at most 1 file open for hashing at a time, resident memory under 64 MiB, spool 256 MiB. Lowest CPU and I/O priority where the platform offers it (`nice 19`, idle I/O class, Windows below-normal and background mode). Each budget is configurable only downward from the defaults without the operator's explicit `--allow-higher-budget`. |
| BK-N23 | **Never block, never propagate failure.** Every failure inside the sensor (unreadable file, full spool, unreachable collector, bad configuration after start) is local: it is counted, reported when possible, and the sensor keeps running with what still works or exits cleanly. Nothing in the web server's path waits on the sensor. |
| BK-N24 | **Bounded spool.** When the spool is full the oldest envelopes are dropped and a `dropped` counter rises; the next heartbeat carries the counter, and the collector raises a gap alarm (BK-N63). |
| BK-N25 | **No inbound.** No listening socket, no remote command channel, no shell execution. Remote commands exist only in the separate `possessio-fence` (S-0017), never in the sensor. Configuration is a local file owned by an administrator; its SHA-256 travels in every heartbeat so a change is visible remotely. |

## 6. Integration and log collection (`BK-N3x`)

| ID | Rule |
|---|---|
| BK-N30 | Discovery reads the configuration of nginx (`root`, `access_log`, `error_log`, `include`), Apache httpd (`DocumentRoot`, `CustomLog`, `ErrorLog`, `Include`), Tomcat (`appBase`) and IIS (`applicationHost.config` physical paths and log directory). It proposes roots and logs; it never edits server configuration and it does not start monitoring anything the operator did not confirm in the sensor's own configuration. |
| BK-N31 | Tailing persists an offset per file with its identity (device and inode, or Windows file id). A new identity at the same path is a rotation: the old file is read to its end, then the new one from the start. A size below the offset is a truncation: reading restarts at 0 and a `truncated` event is emitted. A log with no saved offset (first start, or a log newly added to the configuration) starts at its end: its past is neither shipped nor turned into events; a log that appears only after the start is read from its beginning. |
| BK-N32 | A line longer than 16 KiB is cut and flagged `truncated_line`. Lines are shipped at least once with their file offset, so the collector can remove duplicates. One read of a log takes at most 4 MiB and 8192 lines; a flood written between two reads is read over the next ones, in order, with nothing skipped, and a rotated file is finished before the new one is read. |
| BK-N33 | Before a line leaves the host it is redacted: values of `Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `DPoP` and similar headers; query and form parameters whose names contain `pass`, `pwd`, `secret`, `token`, `key`, `session`, `auth`, `code`; JWT-shaped strings; digit runs of 13 to 19 that pass the Luhn check (card numbers); Brazilian CPF patterns. Redaction replaces the value with `[REDACTED]` and keeps the name. |
| BK-N34 | Windows Event Log and `journald` readers are out of the first release; their files and the IIS W3C logs are read as files. |

## 7. File integrity (`BK-N4x`)

| ID | Rule |
|---|---|
| BK-N40 | A full scan of each configured root runs at start and periodically (default 1 h), within the budgets of BK-N22. Each entry records the path relative to the root, type, size, permission bits, owner and group ids where the platform has them, modification time, and SHA-256 of the content for regular files. |
| BK-N41 | Symbolic links are recorded with their target and **not followed**. Device files, sockets and pipes are recorded by type only. Files above the size limit (default 64 MiB) are recorded with `skipped: too_large`, never partially hashed. Unreadable files are recorded as `unreadable`. |
| BK-N42 | The scan result has a Merkle root: SHA-256 over the entries sorted by path, each leaf hashing a canonical encoding of the entry. Equal trees give equal roots on every platform. |
| BK-N43 | The diff between two scans reports `added`, `removed`, `modified` (content), `metadata` (mode, owner, type, link target) per path. The baseline that changes are judged against lives in the **collector**; the host keeps only the last scan to compute deltas, so a local attacker who rewrites it changes nothing the collector trusts. |
| BK-N44 | Who changed a file comes from the host's own audit trail where it exists (`auditd` watch rules, Windows object access auditing) shipped as a log; the sensor does not install audit rules itself, it prints the rules for the operator. |

## 8. Evaluation of the web server's code (`BK-N5x`, modes B and A)

| ID | Rule |
|---|---|
| BK-N50 | In both modes the host first classifies by metadata: each file in a document root is classified as `executable` when the web server runs it by extension (`.php`, `.phtml`, `.php3`..`.php8`, `.phar`, `.asp`, `.aspx`, `.ashx`, `.asmx`, `.jsp`, `.jspx`, `.cgi`, `.pl`, `.py`, `.cfm`, `.shtml`) or `static`. A new or modified `executable` in a document root is a `web_executable_change` event with high priority. |
| BK-N51 | For file-routed stacks (PHP, classic ASP, ASP.NET Web Forms, JSP) the sensor maps each executable to its URL path (document root relative path; `index.*` and `default.*` also map to the directory). The map is shipped with the scan and feeds the guard as **proposals** for BK-G53: candidate routes and a "route set complete" hint. It never widens a contract by itself. |
| BK-N52 | File content leaves the host only when the operator enables `upload_executables` for a root, only for `executable` files that were added or changed, up to 1 MiB each. Off by default: source code often holds credentials. |
| BK-N53 | The collector evaluates uploaded content and the metadata: files not present in the signed release manifest (BK-G50) are **drift**; deterministic indicators (dynamic evaluation of decoded input, very long encoded literals, `system`/`exec`-family calls fed by request variables, known web shell markers) raise a web shell suspicion with the matched rule names. Indicators are signals for a human or a proposal, never a verdict that changes a gate decision. Content from the host is untrusted input for any AI drafting (BK-G80). |
| BK-N54 | **Analysis modes.** Mode **B** (`host`, the default): the sensor also runs the deterministic indicators of BK-N53 on the host, over added or changed `executable` files only, and ships the rule names that matched, never the content (content still needs BK-N52). Mode **A** (`collector`): metadata only on the host, as BK-N50 to BK-N52; indicators run in the collector. The indicator rules are compiled into the binary and change only with a signed update (BK-N70), so there is no separate rule channel to attack. |
| BK-N55 | **Host analysis budget.** In mode B each cycle evaluates at most 200 files and 16 MiB, each file at most 1 MiB read through the read budget of BK-N22, with a time limit of 250 ms per file and 5 s per cycle. Files beyond the per-cycle limit wait for the next cycle; a file beyond the size limit is reported `not_evaluated: too_large`. |
| BK-N56 | **Automatic fallback to A.** The sensor leaves mode B and goes to mode A by itself, without waiting for anyone, when any of these holds: **incompatibility** (a legacy tier, BK-N13; an analyzer failure or a recovered panic); **resource use** (a time limit of BK-N55 exceeded, or heap above 48 MiB after an evaluation); **other risk** (host load average above twice the number of CPUs where the platform reports it; the collector or the operator asking for A in the configuration). Evaluation already done in the cycle is kept; nothing is retried in B. |
| BK-N57 | **Every fallback is recorded.** A fallback emits an `analysis_mode_change` event with the previous mode, the new mode, the reason (`legacy_tier`, `analyzer_error`, `time_budget`, `memory_budget`, `host_load`, `configured`) and the measured value; it is persisted in the state directory and every heartbeat carries the current mode and the reason. The collector raises an alarm on every fallback, so forcing A to blind host-side analysis is visible (ST-90). |
| BK-N58 | **No automatic return to B.** After a fallback the sensor stays in A until its binary version or its configuration hash changes; then it tries B once again. A fallback never changes what the sensor uploads: content still leaves the host only under BK-N52. |

## 8.1 Gate bypass detection (`BK-N10x`)

Anyone who talks to the application on the legacy host without going through the gate skips every protection of the suite. The sensor detects it, read-only and without root, on every tier.

| ID | Rule |
|---|---|
| BK-N100 | The operator declares the application ports (`bypass.ports`) and the sources allowed to reach them (`bypass.gate_sources`: the gate's addresses or networks, after any NAT or load balancer in between) plus optional monitors (`bypass.monitors`, for example a load balancer health check). Loopback is a bypass unless `bypass.allow_loopback` is set, because a local process can also skip the gate. |
| BK-N101 | **Connections.** At every heartbeat the sensor reads the established TCP connections of the host (`/proc/net/tcp` and `/proc/net/tcp6` on Linux, readable by any user; `GetTcpTable` on Windows, IPv4 in the first release) and reports every connection whose local port is an application port and whose remote address is not allowed. No packet capture, no root. |
| BK-N102 | **Access log.** Each access log line is checked too, in memory before redaction: the client address (first field of nginx and Apache common or combined formats; `c-ip` of IIS W3C logs located by its `#Fields` header) that is not an allowed source is a bypass request. This catches connections too short for the periodic sample of BK-N101. |
| BK-N103 | Findings are aggregated per cycle and per remote address (count, first and last seen, port, source `connection` or `access_log`), at most 100 addresses per envelope, and shipped as `bypass_detected` events. The collector raises an alarm per new address. |
| BK-N104 | A sample of connections is not proof of absence (BK-N81): the sensor sees only what was open when it looked, and an attacker with root can hide sockets. The control that closes the bypass is the network (BK-X10, TB5) or the optional firewall rule of [fence.md](fence.md). |
| BK-N105 | The sensor never changes the firewall or any connection. Blocking belongs to `possessio-fence`, a separate, privileged and optional component ([fence.md](fence.md), S-0017). |
| BK-N106 | **Flows.** With each scan the sensor sends one `flows` event: its established TCP connections from the same read-only source as BK-N101, aggregated by direction (`in` when the local port is listening, read from the same files; `out` otherwise; `unknown` where listening ports cannot be read), local address, peer address and service port, with a count; loopback left out; at most 256 flows. The console draws its map from them (S-0041, BK-CO20). `"flows": false` turns it off. |

## 8.2 Operating system updates of the legacy host (`BK-N27x`)

On the legacy server the suite never updates anything: forcing updates can break the application (S-0040, variant A). The sensor tells the operator what the host is missing, read-only.

| ID | Rule |
|---|---|
| BK-N270 | The sensor sends one `os_updates` event at start and then once a day: distribution and version, the vendor's end of public support (`eol`), and `supported` = `yes`, `no` (past it), `extended` (past it, but paid extended support lists such as Ubuntu Pro ESM or ELS repositories are present) or `unknown` (not in the table). |
| BK-N271 | It only reads files. It never runs the package manager, never refreshes the package lists and never installs, holds or removes a package (BK-N20). |
| BK-N272 | Debian and Ubuntu: installed versions from `/var/lib/dpkg/status` against the package lists already on the host (`/var/lib/apt/lists/*_Packages`), compared with dpkg's version order; `security` counts the ones found in a security list. Alpine: `/lib/apk/db/installed` against the cached `APKINDEX`. RHEL and derivatives: the rpm database is not read without running rpm, so `pending` is `-1` (not known) with a note. Not knowing is never reported as zero. |
| BK-N273 | The report carries the age of the newest package list (`lists_age_days`), at most 20 package names and a note when the lists are missing, old or larger than the read budget (256 MiB). The collector logs it and raises `os_unsupported` when `supported` is `no`. |
| BK-N274 | The end-of-support table is in the sensor and covers the distributions of BK-N18; updating it is a new sensor release. |
| — | The same report carries the release to upgrade to and whether the host is ready for Shirudo: BK-PB10 and BK-PB11 in [protected-base.md](protected-base.md). |

## 9. Transport, identity and the collector (`BK-N6x`)

| ID | Rule |
|---|---|
| BK-N60 | Every batch is an **envelope**: version, sensor id, sequence number, SHA-256 of the previous envelope, time, kind (`heartbeat`, `scan`, `diff`, `log`, `event`), payload; signed with Ed25519 by the sensor's own key. The signature covers the exact bytes sent; nothing is re-serialized before verification. |
| BK-N61 | The sensor key is created on the host at enrollment, stored readable only by the sensor account, and its public key is registered in the collector by an operator. Keeping it in a TPM or the Windows key store is research. |
| BK-N62 | Transport is HTTPS with TLS 1.2 or later, a client certificate from the suite's **infrastructure** CA (never a device CA, BK-A), and the collector pinned by the SHA-256 of its public key. The sensor sends `POST` to one configured URL and reads only an acknowledgement of the last sequence number. |
| BK-N63 | The collector parses envelopes strictly (unknown fields, duplicate keys and trailing data are refused; size cap 4 MiB) and refuses, per sensor: a bad signature, an unknown key, a replayed sequence, and a `prev` that does not match the previous envelope (fork). A sequence that skips numbers is accepted only with a `gap` alarm, because the spool may have dropped envelopes (BK-N24); the chain continues from it, never silently. A refused envelope is answered `422` with its reason; the sensor drops it from the spool and counts it as `rejected` in the next heartbeat, so one bad envelope never blocks the rest. Invalid UTF-8 is refused like a duplicate key. An exact repeat of a key is a duplicate at any level; keys that differ only by case or Unicode folding are a duplicate only where the object is decoded into a struct (encoding/json would match both to one field), never in a map, whose keys are data such as two log paths. The sensor's own state files and quarantine records are read with the same refusals except unknown fields, which another version may have written; no package of the sensor other than the strict parser decodes JSON. |
| BK-N64 | A heartbeat every 60 s carries: tier, binary SHA-256, configuration SHA-256, budget counters, dropped and rejected envelopes, unreadable paths. Five missing heartbeats raise a **silence** alarm. |
| BK-N65 | A sensor restart that lost its state starts a new chain with sequence 1 and a `restart` flag; the collector accepts it only with an alarm, so an attacker who wipes the state is visible. |

## 10. Update (`BK-N7x`)

| ID | Rule |
|---|---|
| BK-N70 | Updates follow S-0012. The sensor pulls a signed manifest (Ed25519 key of the release channel, separate from transport and sensor keys) naming version, tier, OS, architecture and the SHA-256 of the binary. |
| BK-N71 | The sensor installs only when: the signature verifies, the tier, OS and architecture match its own, the version is strictly greater than the running one (no rollback by the channel), and the downloaded binary hashes to the manifest. It stages the binary in its state directory, and the service manager (systemd, Upstart, SysV init, Windows service) swaps it by an atomic rename and restarts it. Any failure keeps the running version. |
| BK-N72 | Rollout is a canary at fleet level: the channel offers a version to a configured share of sensors first; the collector compares their heartbeats and error counters with the rest before widening. Going back to an earlier version is a new, higher version that contains the old code. |

## 11. Trust (`BK-N8x`)

| ID | Rule |
|---|---|
| BK-N80 | A sensor's reports are **detection signals**. No gate decision is loosened because of them; at most they start a proposal or an incident. |
| BK-N81 | **Silence is not integrity.** Root or Administrator on the host can blind, stop or forge the sensor. A clean report proves only that the sensor, as it ran, saw nothing. |
| BK-N82 | The collector treats everything from the host as untrusted input: strict parsing, size caps, no execution, no rendering as HTML. |

## 12. Privacy (`BK-N9x`)

| ID | Rule |
|---|---|
| BK-N90 | No request bodies, no response bodies. Log lines are redacted on the host (BK-N33). Uploads of code are off by default (BK-N52). |
| BK-N91 | The collector keeps raw log lines 30 days by default, scans and diffs for the life of the release, in the region of the deployment. |

## 13. Fallback without the sensor

Hosts below the floors of §2.2, or whose owner refuses an agent: the collector pulls files and logs over SSH on a schedule (polling FIM), and the host forwards `auditd` and `syslog` natively. OpenSSH 5.3 on CentOS 6 needs legacy algorithms enabled on the collector side; that is recorded as an exception with an owner and an expiry.

## 14. Tests (`NT-*`)

Written before the code (AGENTS.md). Unit tests run in `go/sensor`; the platform tests run the static binary in containers and virtual machines.

| Test | Scenario | Expected | Rules |
|---|---|---|---|
| NT-01 | Scan of a tree twice, nothing changed | Same Merkle root; empty diff | BK-N40, BK-N42 |
| NT-02 | One file changed, one added, one removed, one chmod | Diff reports exactly `modified`, `added`, `removed`, `metadata` | BK-N43 |
| NT-03 | Symlink to `/etc/shadow` inside a root | Recorded as link with target, not followed, not hashed | BK-N41 |
| NT-04 | File above the size limit, unreadable file | `too_large` and `unreadable`, scan continues | BK-N41, BK-N23 |
| NT-05 | Read budget of 1 MiB/s over 3 MiB | Scan takes at least about 2 s; never faster than the budget | BK-N22 |
| NT-06 | Log rotation by rename and by truncation | Every line delivered once in order; `truncated` event on truncation | BK-N31 |
| NT-07 | 100 KiB line | Cut at 16 KiB and flagged | BK-N32 |
| NT-08 | Lines with `Authorization: Bearer`, `?password=`, a JWT, a valid card number, a CPF | All values replaced by `[REDACTED]`; names kept; non-secret text unchanged | BK-N33 |
| NT-09 | Envelope altered in one byte, signed by an unknown key, sequence repeated, `prev` forked; then a gap | The first four refused with their own reason; the gap accepted with a `gap` alarm | BK-N60, BK-N63 |
| NT-10 | Envelope with duplicate key, unknown field, trailing data, 5 MiB | Refused before signature check | BK-N63 |
| NT-11 | Spool full | Oldest dropped, counter rises, newest kept | BK-N24 |
| NT-12 | New `shell.php` in a document root | `web_executable_change`, route `/shell.php` in the map | BK-N50, BK-N51 |
| NT-13 | `index.php` in a subdirectory | Maps to `/dir/index.php` and `/dir/` | BK-N51 |
| NT-14 | Collector indicators on a known web shell sample and on a plain page | Suspicion with rule names on the first; nothing on the second | BK-N53 |
| NT-15 | Update manifest: bad signature, other tier, lower or equal version, binary hash mismatch | Each refused; running version kept | BK-N71 |
| NT-16 | Kernel `2.6.32-754.el6` with a `modern` binary; `5.15` with a `legacy-linux` binary | Both refuse to start with their reason | BK-N12 |
| NT-17 | Collector with a certificate whose key does not match the pin | Connection refused, envelope stays in the spool | BK-N62, BK-N23 |
| NT-18 | nginx and Apache configurations with includes | Roots and logs proposed; files unchanged | BK-N30 |
| NT-19 | Static binary in `centos:6` and `ubuntu:12.04` containers | Runs, scans and prints version and tier. Containers share the host kernel, so this checks only the C library independence | BK-N10 |
| NT-20 | `modern` binary on an Ubuntu 12.04 VM; `legacy-linux` on a CentOS 6 VM; `legacy-windows` on Windows Server 2012 R2 | Runs a scan and ships to a collector | BK-N11 |
| NT-21 | Sensor never writes outside its state directory during a full run | File system diff of the monitored roots is empty | BK-N20 |
| NT-22 | Mode B with a new `shell.php` | Event carries `indicators: [exec_fed_by_request]` and no content | BK-N54 |
| NT-23 | Mode B on a `legacy-linux` binary | Starts in A with an `analysis_mode_change` event, reason `legacy_tier` | BK-N56, BK-N57 |
| NT-24 | Analyzer exceeds 250 ms on a file; heap above the cap; load average above 2 × CPUs; analyzer panics | Each one falls back to A with its reason, recorded once, and the cycle completes | BK-N55..N57 |
| NT-25 | 300 changed executables in one cycle | 200 evaluated, the rest in the next cycle; never more than 16 MiB per cycle | BK-N55 |
| NT-26 | Restart after a fallback, same binary and configuration; then with a new configuration | Stays in A; then tries B once | BK-N58 |
| NT-27 | Established connection to port 80 from an address outside `gate_sources`; one from the gate; one from loopback | Only the first and the loopback one reported, as `bypass_detected` with source `connection` | BK-N100, BK-N101 |
| NT-28 | Access log lines (combined and IIS W3C with `#Fields`) from the gate and from another address | Only the other address reported, source `access_log` | BK-N102 |
| NT-29 | 500 distinct bypassing addresses in one cycle | One event per 100 addresses, counts kept | BK-N103 |
| NT-120 | Version order of dpkg (epoch, tilde, revision) and apk (suffixes, -rN) | Same order as dpkg and apk | BK-N272 |
| NT-121 | Ubuntu 16.04 with two newer versions in the lists, one from the security list; the agent over three cycles | `supported` `no`, `eol` 2021-04-30, `pending` 2, `security` 1; one event at start and one after 24 h | BK-N270, BK-N272 |
| NT-122 | Ubuntu 20.04 with ESM lists; a host without package lists | `extended`; `pending` -1 with a note, never 0 | BK-N270, BK-N272 |
| NT-123 | CentOS 6 without os-release, rpm database | `centos 6`, `eol` 2020-11-30, `pending` -1 | BK-N272 |
| NT-124 | Alpine 3.20 with a cached APKINDEX (signature and index streams) | `pending` 1 (openssl) | BK-N272 |
| NT-125 | Supported release; tree snapshot before and after | `yes`, nothing changed on the host | BK-N271 |
| NT-42 | Source tree and the ten binaries (sensor and fence, linux amd64, 386, arm64, armv7, windows amd64) | No `os/exec`, cgo or plugin outside the fence's firewall runner; ELF without interpreter or needed library; PE importing only system DLLs | BK-N16 |
| NT-43 | Packages for each CPU and format | Arch names of each format, no declared dependency, rpm regions and digests, apk datahash, deb conffiles, byte-identical rebuilds | BK-N17 |
| NT-44 | The matrix of BK-N18 | Install with the native tool, unprivileged user and `0700` state, `version`, `scan` and `run --once` as that user accepted by the collector (legacy: refuses with `tier_mismatch` on a modern kernel), removal | BK-N16..N18 |
| NT-45 | Both binaries in an empty file system, each CPU | `scan` and `version` run | BK-N16 |

## 15. Open questions

1. Is the current Go binary usable on the RHEL 6 kernel thanks to its backports? If so, `legacy-linux` can go (NT-20).
2. Which Windows Server versions does the customer base really run? W3Techs gives no version split.
3. Should the sensor key move to a TPM where one exists (BK-N61)?
4. Should the collector run inside the gate's cluster or as its own service? The first release assumes its own service on a supported host.

## 16. Milestone

M12, optional, does not block 1.0: BK-N10..N91, tests NT-01..NT-29 and NT-42..NT-45 green, the three tiers built in CI, and a pilot host per tier reporting to a collector for two weeks without an alarm caused by the sensor itself.
