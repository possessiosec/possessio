# Learned hardening profile: the sensor observes, the collector drafts, monitoring is automatic, a person releases enforcement

**English** · [Português (Brasil)](sensor-profile.pt-BR.md)

> Draft 0.1.0 · 2026-11-29 · decision [S-0031](adr/S-0031-sensor-learned-hardening.md) (**accepted** 2026-11-29 by the maintainer: the sensor stays unprivileged and a separate, optional, privileged `possessio-tracer` holds eBPF, fanotify, ptrace and the application of drafts; monitoring variants are loaded automatically, enforcement is released in the web console after a minimum time, and the operator may tighten earlier on the server). Extends [sensor.md](sensor.md) (S-0016, S-0026) and keeps every rule there. No code yet.

## 1. Why

Most legacy web applications run with far more than they use: the web server user can start any program, write anywhere it owns, open any outbound connection and keep capabilities nobody remembers granting. Writing a seccomp filter, an AppArmor profile or an SELinux module by hand for such an application is slow and breaks it on the first path nobody thought of.

The sensor already runs on that host. This specification lets it **observe what the application really does** (system calls, files, network, child processes, capabilities) and lets the collector turn the observations into **drafts** of hardening for the tools the host already has. Each draft is loaded **automatically in a monitoring mode** that never weakens what is in force, is listed in the Possessio web console with what it would deny, and spends weeks there. After a minimum time a person releases enforcement from the console, one artifact at a time; before that time the operator may tighten directly on the server, on the record.

The main risk is not the tooling. It is the **rare path**: the monthly closing job, the weekly backup, the error page, the certificate renewal, the disaster recovery test. Anything the observation window did not see becomes a denial in enforcement. Most of the rules below exist for that reason (§8).

## 2. The kernel decides what can be seen

eBPF runs inside the kernel of the host where it is loaded. A sensor on a legacy server therefore depends on **that server's** kernel, not on the gate's or the collector's. CO-RE programs and Tetragon need BTF type information for the running kernel: in practice a 5.x kernel built with it (RHEL 8 has it backported to 4.18). RHEL and CentOS 7 (3.10), CentOS 6 (2.6.32), Ubuntu 16.04 (4.4) and Ubuntu 18.04 (4.15) do not have it. The sensor's floors stay where S-0016 and S-0026 put them (kernel 2.6.32 and 3.2, static binary, no interpreter), so learning must work in **layers**, detected on the host, each one stating what it misses.

## 3. Architecture

```mermaid
flowchart LR
    subgraph host["Legacy host (TB10)"]
        app["Web application<br/>httpd, nginx, php-fpm, Tomcat"]
        s["possessio-sensor<br/>unprivileged: audit log, LSM log,<br/>/proc, Tetragon export"]
        t["possessio-tracer (optional)<br/>privileged, Linux only:<br/>eBPF, fanotify, ptrace"]
        app -. "observed" .-> s
        app -. "observed" .-> t
        t -- "aggregated sets,<br/>local socket" --> s
    end
    s -- "signed envelopes<br/>(kind profile_obs)" --> col
    subgraph sup["Supported host (S-0011)"]
        col["Collector + profiler<br/>generalize, score coverage,<br/>draft, sign"]
        col --> con["Web console<br/>would-be denials, readiness,<br/>release enforce"]
    end
    op["Operator"] --> con
    t -- "pulls signed commands<br/>(GET, mTLS)" --> con
    op -. "early tighten,<br/>local command" .-> t
```

- **`possessio-sensor`** keeps every rule of sensor.md: unprivileged, no listening socket, no command channel, no child process. It gains readers for logs and files the operator already lets it read.
- **`possessio-tracer`** is a new, separate, optional binary, in the pattern of `possessio-fence` (S-0017): Linux only, privileged by narrow capabilities, no listening socket. It has two roles. **Observe**: L1, L4 and L6 below, handing aggregated observations to the sensor over a local Unix socket owned by the sensor account; the sensor signs and ships them. **Apply**: it pulls signed commands from the console, as the fence does, and loads a bundle's monitoring or enforce variant with the host's own tools (§9). It is the only Possessio component that changes the host's hardening.
- **The profiler** runs in the collector, on a supported host. Generalization, coverage scoring and draft generation never run on the legacy host.
- **The web console** shows each subject's drafts, would-be denials, readiness and the commands that the tracer will run, and is where a person releases enforcement.
- **The operator** decides. On the server, the tracer's local command lets them tighten before the minimum time (BK-N186).

## 4. Collection levels (`BK-N13x`)

Levels are not exclusive: the sensor uses every level that its probe (§5) finds working and merges them. A level is named in every observation it produced, and every draft records the levels behind it.

| Level | Where | Needs | Sees | Misses | Host cost |
|---|---|---|---|---|---|
| **L1 · eBPF** | tracer | BTF at `/sys/kernel/btf/vmlinux`, kernel ≥ 5.8 for the ring buffer and `CAP_BPF` (RHEL 8 4.18 accepted after the load test), `CAP_BPF` + `CAP_PERFMON` (or `CAP_SYS_ADMIN` below 5.8) | Every system call number per subject, exec with arguments, file opens with flags and result, `connect`/`bind`/`accept` with addresses, capability checks with result, short-lived processes | Almost nothing for these categories. Not the content of anything | Low to medium; bounded by in-kernel aggregation (BK-N152) |
| **L1t · Tetragon export** | sensor | Tetragon already installed by the customer, its JSON export file readable by the sensor's group | What the loaded TracingPolicies cover. Possessio ships a learning policy (exec, file, network, capabilities) that the operator may load | System calls not hooked by a policy; anything Tetragon drops | Tetragon's own |
| **L2 · audit** | sensor | `auditd` running, the audit log readable through `log_group` (BK-N21), rules printed by Possessio and installed by the operator | `execve` with arguments, `open`/`openat`/`creat`/`unlink`/`rename` with result, `connect`/`bind` with `saddr`, by `uid` or `exe` (`-F exe` where the kernel supports it) | The complete system call set (only listed calls; `-S all` is refused by default, §4.1), capabilities actually used, anything during an audit backlog overflow | Medium; high for file calls on busy hosts, hence the rule filters |
| **L3 · LSM in learning mode** | sensor | AppArmor with an **unconfined** subject given a `complain` profile; SELinux with an `auditallow` module for a **confined** subject's domain (logs what the policy grants, changes nothing), or a new domain loaded **permissive** for an unconfined subject; never a global permissive or a confined subject made permissive (BK-N143); messages readable in the audit log, `kern.log` or `messages` | AppArmor: file paths with permissions, capabilities used, exec, network families, signals, mounts. SELinux: accesses by class and permission, capability use, ports by type | System calls (no seccomp draft from this level). Destination addresses (AppArmor has none; SELinux has port types only) | Low; `auditallow` on a busy domain is medium |
| **L4 · fanotify** | tracer | Kernel with fanotify enabled, `CAP_SYS_ADMIN`; `FAN_OPEN_EXEC` from 5.0 | File opens and exec on the marked mounts, with the process id | Network, system calls, capabilities, writes that do not open | Low to medium |
| **L5 · /proc sampling** | sensor | Nothing; always on | Process tree, executable and its SHA-256, uid, held capabilities (`CapEff`, `CapPrm`, `CapBnd`), `NoNewPrivs` and `Seccomp` state, cgroup and unit, listening sockets, host connections (BK-N101), mounts | Anything shorter than the sampling interval; file accesses; system calls; which held capabilities are **used**; which process owns a socket of another user | Very low |
| **L6 · ptrace** | tracer | `CAP_SYS_PTRACE`, Yama `ptrace_scope` below 3, the operator's explicit opt-in per run | The exact system call sequence of **one** traced worker | Everything outside that worker and that time box | High: commonly several times slower on system call heavy code; the worker is stopped while the tracer handles each call |

BK-N130. The levels, their requirements and what each misses are those of the table above. A level not detected as working is not used, and a draft never claims a category its levels could not see (BK-N164).

BK-N131. The sensor itself uses only L1t, L2, L3 and L5, as its unprivileged account (sensor.md BK-N21). L1, L4 and L6 exist only in `possessio-tracer`. The tracer is optional; without it the sensor still learns from the other levels.

BK-N132. **Preference.** L1 when it works; otherwise L1t when present; otherwise L2 and L3 together with L5; L4 adds file evidence where L2 is too expensive. L6 is the **last resort**: only when no other level can give the system call set and the operator wants a seccomp draft, only on one worker of a pool (never the master process, never PID 1), with a time box (default 1 h, maximum 24 h), and it stops by itself at the end of the box or when the worker's latency budget (default p99 + 50 % measured before tracing) is exceeded.

BK-N133. The tracer **detaches cleanly** when it stops or crashes: it never uses `PTRACE_O_EXITKILL`, it uses `PTRACE_SEIZE`, and a supervisor in the tracer's service detaches remaining tracees on restart. eBPF programs are pinned nowhere; they disappear with the tracer process.

BK-N134. **Windows** is out of the first release. AppLocker or WDAC in audit mode, Windows Firewall per program and ETW are the candidate levels for a later version; the sensor keeps doing on Windows what sensor.md says.

### 4.1 Audit rules

BK-N135. The audit rules are printed by `possessio-sensor profile audit-rules`, never installed by the sensor (as BK-N44). They select by the subject's `uid` or `exe`, only the call families of §6, with success and failure, under one key (`-k possessio_profile`). They set `-f 1` (printk on failure), never `-f 2` (panic); the printer refuses to emit them on a host whose current failure mode is 2 unless the operator passes `--accept-audit-panic`, and it prints a backlog and a rate limit sized from the host's measured syscall rate. `-S all` is printed only with `--all-syscalls` and a warning about cost.

## 5. Automatic detection (`BK-N14x`)

BK-N140. At start, and again when the kernel release, the LSM state or the tracer's presence changes, the sensor runs a **probe** and reports it as a `profile_capabilities` event. The probe only reads: kernel release and architecture; `/sys/kernel/btf/vmlinux`; `/sys/kernel/security/lsm` or the older indicators (`/sys/fs/selinux/enforce`, `/sys/module/apparmor/parameters/enabled`); the subject's LSM label from `/proc/<pid>/attr/current`; the audit log path and whether it is readable; the presence and readability of a Tetragon export; `kernel.yama.ptrace_scope`; whether the tracer's socket answers and which levels the tracer reports working.

BK-N141. A level counts as working only after a **positive check**, never because a version number says so: for L1 the tracer loads a minimal program and reads one event back; for L2 the sensor sees an event carrying its rule key within 5 min of the rules being reported installed; for L3 it sees one learning-mode message for the subject; for L4 the tracer receives one event on a test mark. A failed check is reported with its reason (`no_btf`, `verifier_rejected`, `no_capability`, `audit_unreadable`, `no_rule_events`, `lsm_disabled`, `subject_enforcing`, `yama_blocks`).

BK-N142. A level that stops producing events for 1 h while the subject is active (seen by L5) is a **downgrade**: the sensor emits `profile_level_lost` with the level and the reason it can infer, and the collector marks the window as interrupted for the categories that level covered (BK-N173). A level is never assumed back silently.

BK-N143. Learning never weakens what is in force. Global learning modes are detected and alarmed, never recommended: SELinux in permissive for the whole system (through `/sys/fs/selinux/enforce`), AppArmor disabled, `audit=0`. A subject already confined (an enforcing AppArmor profile, a confined SELinux domain) is never moved to complain or permissive to learn; it learns through `auditallow`, L1, L2 or L4.

### 5.1 What a typical host gets

From kernel release notes and distribution defaults; **not verified** on virtual machines until NT-61 runs.

| Host | Kernel | Levels expected | Drafts with enough evidence |
|---|---|---|---|
| CentOS / RHEL / Oracle 6 | 2.6.32 | L2, L3 (SELinux), L5; L4 if the kernel has it | SELinux module, egress (iptables owner match), exec allowlist. No seccomp in monitoring mode (no `SECCOMP_RET_LOG`), no systemd |
| CentOS / RHEL / Oracle 7 | 3.10 | L2, L3 (SELinux), L4, L5 | SELinux module, systemd drop-in without `IPAddressAllow` and `SystemCallLog` (systemd 219), egress by iptables owner match |
| Ubuntu 16.04 | 4.4 | L2, L3 (AppArmor), L4, L5 | AppArmor profile, systemd subset (229), egress. Seccomp only as enforce, so not drafted by default |
| Ubuntu 18.04 | 4.15 (GA) | L2, L3 (AppArmor), L4, L5 | As above, plus seccomp in log mode and `IPAddressAllow` (systemd 237) |
| RHEL / Alma / Rocky 8 | 4.18 + BTF | L1 after load test, L2, L3, L4, L5 | All, including seccomp and Tetragon where Tetragon is installed |
| Ubuntu 20.04 | 5.4 GA (no BTF); HWE 5.8+ | L2 to L5; L1 on HWE | All with L1; otherwise as 18.04 |
| Ubuntu 22.04+, Debian 11+, RHEL 9, Amazon Linux 2 (5.10) and 2023 | 5.10+ | L1, L2 to L5 | All |

## 6. What is observed and how it is aggregated (`BK-N15x`)

BK-N150. A **subject** is the unit that receives one profile: service or unit name (or container id), executable path and SHA-256, and uid. Workers of a pool (php-fpm children, httpd workers) are one subject. The operator confirms the subjects proposed by discovery (BK-N30); nothing is observed for a subject the operator did not confirm.

BK-N151. Per subject, observations are **sets with counters**, never raw event streams: system call numbers per architecture; files as (path, access: read, write, create, delete, exec, mmap-exec); exec as (child executable, SHA-256, `argv[0]`, redacted arguments); network as (family, type, direction, local port for listen, remote address and port for connect); capabilities checked, granted and denied; signals sent. Each item carries first seen, last seen, count, the levels that saw it, and the release manifest hash current when it was first seen (BK-G50).

BK-N152. Aggregation happens before data leaves the producer: in the kernel maps for L1, in memory for the others, flushed every 5 min. Budgets of sensor.md BK-N22 apply to the sensor; the tracer has its own (resident memory under 64 MiB, at most 1 % of one CPU averaged over 5 min outside L6). Events beyond the budget are counted as `dropped` per level, and any drop marks that hour as incomplete for the categories concerned (BK-N173).

BK-N153. Envelopes of kind `profile_obs` carry the deltas of the sets since the last flush. They use the transport, signature and chain of sensor.md §9 unchanged. The tracer never sends observations to the collector itself.

BK-N154. **Redaction.** Arguments of exec go through the rules of BK-N33, plus values following options whose name contains `pass`, `pwd`, `secret`, `token`, `key`, and any argument after `-p` for the common database clients. Paths are kept, because a profile needs them; paths under user data directories declared by the operator are generalized on the host to their directory (`/var/www/uploads/*`).

## 7. Drafts (`BK-N16x`)

The profiler generalizes the sets (BK-N162), checks them against the never-include list (BK-N191) and writes, per subject, one **bundle** for the targets the host can run.

| Target | Monitoring variant | Enforce variant | Host prerequisite | Levels it needs |
|---|---|---|---|---|
| seccomp (OCI JSON and systemd `SystemCallFilter=`) | default `SCMP_ACT_LOG` | default `SCMP_ACT_ERRNO(EPERM)`; never `KILL` unless chosen | `SECCOMP_RET_LOG` (kernel ≥ 4.14) for monitoring | L1 or L6, or L2 with `--all-syscalls`; else only the coarse systemd group draft (`@system-service` minus groups never seen) |
| AppArmor profile | `flags=(complain)`, automatic only for an unconfined subject | enforce, with `audit deny` for the never-include items | AppArmor enabled | L3 AppArmor, or file and exec data from L1, L2, L4 |
| SELinux policy module (`.te`, audit2allow style) | `auditallow` module (automatic); for an unconfined subject, its new domain permissive (not automatic, BK-N180) | new domain enforcing, with only the observed and reviewed `allow` rules | SELinux enabled | L3 SELinux; L1 or L2 for review hints |
| Tetragon TracingPolicy | `Post` actions only | `Override` with an error where the kernel allows it; `Sigkill` only if chosen | Tetragon installed | exec, file and network data from any level |
| systemd drop-in | directives that have no log mode are listed, not set | `NoNewPrivileges`, `ProtectSystem=strict` with `ReadWritePaths=`, `PrivateTmp`, `ProtectHome`, `CapabilityBoundingSet`, `RestrictAddressFamilies`, `IPAddressAllow`/`Deny`, `SystemCallFilter`, `MemoryDenyWriteExecute` only if no JIT was seen | systemd; each directive gated by the detected version | per directive (writes, capabilities used, families, egress, system calls) |
| Container (`docker run`, Compose, Kubernetes `securityContext`) | seccomp in log mode; others listed | `readOnlyRootFilesystem`, `capabilities: drop: [ALL]` plus the used ones, `allowPrivilegeEscalation: false`, `runAsNonRoot`, seccomp profile | the subject runs in a container | as systemd |
| Egress | `LOG` rules in a dedicated chain (`iptables -m owner --uid-owner`, `nft meta skuid`) | `REJECT` after the allowed list; systemd `IPAddressAllow` where available | owner match in the firewall | L1 or L2 `connect`; L5 samples alone give a draft marked `low_evidence` |

BK-N160. A bundle holds a `manifest.json` (subject, host, release manifest hash, window, levels per category, coverage score per category, rare events seen and unseen, items flagged by BK-N190..N191), one file per target with both variants, a `diff` against the previous bundle, and `apply.txt` and `rollback.txt` with the exact commands for the host's tools. The collector signs the manifest with its Ed25519 key; every file is named in it with its SHA-256.

BK-N161. Drafts are **per architecture** for seccomp: system call names and numbers differ between amd64, i386, arm64 and armv7; the x32 ABI is denied explicitly on amd64; on i386 kernels before 4.3 socket operations go through `socketcall`, so no socket-level filtering is drafted there.

BK-N162. **Generalization** is deterministic and shown: path segments that are numbers, dates, UUIDs or hashes become `*`; a directory with more than 50 distinct observed children becomes `dir/*` (never `**` above a declared root); never across `/etc`, `/root`, `/home`, `/proc/*/` of other subjects or the document roots for write access to executables. Every generalized rule lists the observed items it replaced.

BK-N163. Drafts only **restrict** what the subject has today. A draft never grants anything the current configuration denies; for SELinux this means no booleans, no new types on existing files and no `allow` that the current policy would otherwise deny unless it was observed **and** reviewed (BK-N191).

BK-N164. A category its levels could not see is **absent** from the draft, with a note, never filled by default. A draft from L5 alone has no file, system call or capability section.

## 8. Rare paths and readiness (`BK-N17x`)

BK-N170. **Window.** The default observation window is 35 days, so that one monthly cycle and its neighbours are inside it. The operator may lengthen it; shortening below 14 days needs `--accept-short-window`, recorded.

BK-N171. **Declared rare events.** The sensor reads, without changing them, the schedules on the host: crontabs (`/etc/crontab`, `/etc/cron.*`, `/var/spool/cron` where readable), systemd timers, `logrotate` configurations, and paths the operator declares (backup scripts, month-end jobs, certificate renewal). The operator adds calendar events the host cannot show (quarter close, disaster recovery test, yearly report). Each becomes an expected event with its next due time. The collector shows, per subject, which expected events were **seen running** during the window and which were not.

BK-N172. **Error paths.** Error handling is not scheduled. The bundle includes an **exercise list** for a staging copy (restart, deploy, backup and restore, database unreachable, disk full, expired upstream certificate, log rotation); the staging host's observations merge into the production profile only when its release manifest hash is the same.

BK-N173. **Readiness** of a category of a draft (system calls, files, exec, network, capabilities) requires, all of: the window reached; every declared rare event seen at least once with the current release; no new item in the last 14 days; no interruption (drop, downgrade, silence, `restart`) in the last 14 days; release manifest unchanged since the items were collected, or the changed files' items collected again. The collector computes readiness; it never promotes.

BK-N174. **Monitoring after loading.** A draft in force in its monitoring variant must show **zero would-be denials for 14 days**, each declared rare event included, before the enforce variant is offered. Would-be denials come back through L2 and L3 like any other observation and appear per rule.

BK-N175. A deploy (a new release manifest hash) moves the affected categories back to *collecting*. A draft never follows a release silently.

## 9. Monitoring, release in the console, early tightening (`BK-N18x`)

The maintainer's rule (S-0031): **monitoring is automatic, enforcement is a person's decision in the web console after a minimum time, and the operator may tighten earlier on the server.**

BK-N180. **Automatic monitoring.** When a bundle is generated, the console orders its monitoring variant loaded, and the tracer loads it without waiting for anyone, **only if that variant cannot change what the application is allowed to do**: seccomp with `SCMP_ACT_LOG` as an added filter; an AppArmor `complain` profile for an unconfined subject; an SELinux `auditallow` module; a Tetragon policy with `Post` actions only; the egress chain with `LOG` rules only. Anything else (a confined subject moved to a new permissive domain, a systemd directive without a log mode, any `REJECT`) is never loaded automatically and waits in the console as an enforce candidate. Without the tracer, the console shows the monitoring commands for the operator to run.

BK-N181. **No restart by Possessio.** A variant that only takes effect when the process starts (seccomp through systemd or the container, unit drop-ins) is staged and marked `pending_restart`; it takes effect at the next restart the operator or the host's own routine makes. Its 14 days of BK-N174 start when the sensor sees it in force (BK-N182).

BK-N182. **Feedback.** The sensor reads, unprivileged, what is really in force: `Seccomp` and `NoNewPrivs` in `/proc/<pid>/status`, the LSM label and mode in `/proc/<pid>/attr/current`, the unit's drop-ins, and the egress chain where readable. It reports their hashes; the collector compares them with the signed bundle and alarms on a mismatch or on a mode that went back to learning (ST-237, ST-240).

BK-N183. **The console.** Per subject and category: the observed items and their levels, the generalized rules with what they replaced, flagged items (BK-N190), would-be denials per rule and per day, the declared rare events seen and unseen, the readiness of BK-N173 and BK-N174 with what is missing, and the exact commands the tracer will run for each variant.

BK-N184. **Minimum time and release.** The console offers **Apply enforce** for a category only when it is ready (BK-N173) and its monitoring variant has shown zero would-be denials for 14 days (BK-N174). The default minimum is therefore the 35-day window plus 14 days in monitoring for the slowest category; the operator may lengthen it, never shorten it in the console. Release is per category, in the order of BK-N187, one host of a pool first.

BK-N185. **Applying from the console** follows the fence's protocol (fence.md, S-0017 variant B): an Ed25519-signed command naming the subject, the bundle's manifest hash, the variant and the category; pulled by the tracer by `GET` over mTLS, never pushed; verified (signature, host, subject, bundle hash on disk, sequence); **simulated** first (the tracer loads the rules in their monitoring form, or checks them with the tool's own syntax check, and reports what it would change); applied; then **confirmed** in the console within 5 min, or rolled back by the tracer. After a confirm the tracer keeps watching the subject's health for 30 min (BK-N188) and rolls back by itself if it falls.

BK-N186. **Early tightening on the server.** Before the minimum time the console does not offer enforcement, but the operator on the host may run `possessio-tracer apply --early --bundle <manifest-hash> --category <c> --reason "<text>"` as root. The tracer applies only an enforce variant of a bundle whose collector signature it verifies locally, only categories whose draft has no unjustified flagged item, and with the same simulation, health watch and rollback as BK-N185 (the confirm is the operator's terminal prompt). The application is recorded locally with the reason, reported in the next heartbeat, and shown in the console as `early` with the readiness that was missing; the collector raises an informational alarm. The local command can tighten only: it never loads a monitoring variant over an enforce one, and it never unloads a profile except by `rollback` of its own last application.

BK-N187. **Order of enforcement** suggested per subject, least to most likely to break: `NoNewPrivileges` and capability bounding; egress; read-only file system with write paths; exec allowlist; LSM profile; system calls last.

BK-N188. **Health and rollback.** Health is the subject's own signal: process alive and not restarting in a loop (L5), the access log's share of 5xx and the latency measured by the gate for the subject's routes compared with the 7 days before. A fall beyond the configured threshold (default: 5xx share doubled, or p99 + 50 %) within 30 min of an application rolls it back, records why and alarms. `rollback.txt` stays in the bundle for a manual rollback; `possessio-tracer rollback` undoes the last application of a category locally, without the console.

BK-N189. **Denials in enforce** are alarms with the rule and the item and a one-click rollback in the console. A denial on a declared rare event raises the alarm's priority. **Monitoring does not last forever:** a category ready for 60 days and not released, or in monitoring for 90 days, raises a recurring alarm, as for routes left in `monitor` (ST-10).

## 10. Trust and poisoning (`BK-N19x`)

BK-N190. **Learning can be poisoned.** An attacker active during the window gets their behaviour into the allowlist. Items first seen within 24 h after a `web_executable_change`, a `bypass_detected` or a release-manifest drift on the same host, or first seen from an exec chain that starts at the web server and runs a shell, are **flagged** and never enter a draft without a reviewer's recorded justification.

BK-N191. **Never included without a recorded justification per item:** exec of a shell or interpreter (`sh`, `bash`, `dash`, `perl`, `python*`, `php` CLI) by the web server subject; system calls `ptrace`, `process_vm_*`, `bpf`, `perf_event_open`, `mount`, `umount2`, `pivot_root`, `kexec_*`, `init_module`, `finit_module`, `delete_module`, `keyctl`, `add_key`, `userfaultfd`; capabilities `CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_PTRACE`, `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_SETUID`, `CAP_SETGID`, `CAP_NET_RAW`, `CAP_BPF`; write to an executable in a document root; read of `/etc/shadow`, private keys or the sensor's own state; listening on a port not declared; outbound to a public address not in the operator's dependency list; SELinux `execmem`, `execstack`, `execheap`, `setenforce`, `load_policy`.

BK-N192. Observations are **detection signals and drafting input**, as all sensor data (BK-N80). They never change a gate decision. A host's root can forge them (BK-N81), so a draft is a proposal of what the application needs, not proof that it is clean.

BK-N193. The tracer's privilege is bounded. Observe role: capabilities `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN` (only for fanotify and kernels below 5.8), `CAP_SYS_PTRACE` (only while L6 runs), granted by the service manager and dropped per level not in use; no listening socket, and its only outbound connection is the command pull of BK-N185; no file write outside its state directory; no parser of remote input besides the signed command. Its eBPF objects are compiled at build time and embedded; nothing is compiled on the host. For the apply role it may write only the paths and tools of the bundle's targets (`/etc/apparmor.d/possessio.*`, SELinux modules named `possessio_*`, drop-ins named `90-possessio.conf`, the `POSSESSIO-EGRESS-*` chains, Tetragon policies named `possessio-*`), runs only the host's own tools for them (`apparmor_parser`, `semodule`, `systemctl daemon-reload`, `iptables`/`nft`, `tetra`), and never touches a rule or profile it did not create.

## 11. Privacy

BK-N195. Profiles contain paths, program names and addresses, which describe internal systems. They stay in the collector of the deployment's region, under the retention of BK-N91 for observations and the life of the subject for bundles. Exec arguments are redacted on the host (BK-N154). No file content, request or response is ever part of an observation.

## 12. Tests (`NT-*`)

Written before the code. Numbers NT-50 to NT-79 are reserved for this specification.

| Test | Scenario | Expected | Rules |
|---|---|---|---|
| NT-50 | Probe on hosts with and without BTF, with SELinux permissive per domain and per system, with the audit log unreadable | Levels reported with the reasons of BK-N141; global permissive alarmed | BK-N140, BK-N141, BK-N143 |
| NT-51 | L1 claimed by version but the verifier rejects the program | L1 not used, `verifier_rejected` | BK-N141 |
| NT-52 | auditd stopped during the window | `profile_level_lost`, categories marked interrupted, readiness reset | BK-N142, BK-N173 |
| NT-53 | Audit rule printer on a host with `-f 2` | Refuses without `--accept-audit-panic`; printed rules never contain `-f 2` | BK-N135 |
| NT-54 | ptrace on a php-fpm worker; tracer killed with SIGKILL | Worker keeps running, detached; master never traced | BK-N132, BK-N133 |
| NT-55 | ptrace latency budget exceeded | Tracer stops tracing by itself and records why | BK-N132 |
| NT-56 | Exec of `/usr/bin/mysqldump -pSecret db` observed | Argument stored as `-p[REDACTED]` | BK-N154 |
| NT-57 | 10 000 files under `/var/www/uploads/<date>/<uuid>.jpg` | One generalized rule listing what it replaced; never `**` above the root | BK-N162 |
| NT-58 | Subject seen running `sh -c` after a `web_executable_change` | Item flagged; absent from the draft until justified | BK-N190, BK-N191 |
| NT-59 | Draft from L5 only | No file, system call or capability section; note per missing category | BK-N164 |
| NT-60 | Seccomp draft for amd64, i386 (kernel 4.1 and 5.10), arm64 | Per-architecture names; x32 denied; no socket rules on i386 4.1 | BK-N161 |
| NT-61 | The hosts of §5.1 on virtual machines | Detected levels match the table, or the table is corrected | §5.1 |
| NT-62 | Monthly cron job declared, not yet run, window reached | Category not ready; job listed as unseen | BK-N171, BK-N173 |
| NT-63 | Draft in monitoring with one would-be denial on day 10 | Enforce not offered; denial shown per rule | BK-N174 |
| NT-64 | New release manifest after readiness | Affected categories back to collecting | BK-N175 |
| NT-65 | Loaded AppArmor profile differs from the signed bundle; mode set back to complain | Mismatch and downgrade alarms | BK-N182 |
| NT-70 | New bundle for an unconfined subject and for an SELinux-confined one | First: complain profile and seccomp log loaded automatically. Second: only `auditallow`; no permissive domain without a person | BK-N180, BK-N143 |
| NT-71 | Apply enforce clicked before readiness; console command forged or for another bundle hash | Console does not offer it; tracer refuses the forged one | BK-N184, BK-N185 |
| NT-72 | Apply enforce without confirm in 5 min; with confirm and 5xx doubled at minute 10 | Both rolled back by the tracer, with reasons | BK-N185, BK-N188 |
| NT-73 | `apply --early` with a valid signed bundle; with a bundle edited on disk; with a flagged item unjustified | First applied and shown as `early` in the console; the others refused | BK-N186 |
| NT-74 | Seccomp monitoring variant staged | `pending_restart` until the sensor sees it in force; no restart by Possessio | BK-N181 |
| NT-66 | SELinux observations that would need `allow httpd_t shadow_t:file read` and a boolean | Never drafted without justification; no boolean ever | BK-N163, BK-N191 |
| NT-67 | Source tree of the sensor | No apply path: no write to LSM, unit, firewall or module paths; no `os/exec` (NT-42 still green). Tracer writes only the paths of BK-N193 | BK-N193, BK-N16 |
| NT-68 | Tracer flooded with 200 000 events/s | Budgets held, `dropped` counted, hour marked incomplete | BK-N152 |
| NT-69 | Draft in monitoring for 91 days | Recurring alarm | BK-N189 |

## 13. Open questions

1. The eBPF loader in the tracer: the standard-library-only rule (BK-N10) does not cover CO-RE relocation. S-0031 proposes a pinned, vendored pure-Go library limited to the tracer, and the Tetragon export first.
2. Does the RHEL 6 kernel used by customers have fanotify enabled? NT-61 answers it.
3. Should the exercise list of BK-N172 become a runnable test pack per stack (PHP, Java, .NET on Linux)?
4. Windows levels (AppLocker or WDAC audit, ETW) in which release?

## 14. Milestone

Part of M12, optional, after the sensor's pilot: L2, L3, L5 and L1t in the sensor first, then the tracer with apply (§9), L1 and L4, L6 last. Done when NT-50 to NT-74 are green and one pilot application reached readiness in every category its host can see and ran enforced for 30 days without a denial that was not an attack.
