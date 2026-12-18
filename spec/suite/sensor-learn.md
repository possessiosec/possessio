# Learning mode of the legacy-server sensor: AppArmor in complain, auditd, a positive profile the administrator applies (`BK-AP01..AP40`)

**English** · [Português (Brasil)](sensor-learn.pt-BR.md)

> Draft 0.1.0 · decision [S-0051](adr/S-0051-sensor-learn-mode.md) (**accepted**). Implements the L2 (audit) and L3 (AppArmor in learning mode) levels of [sensor-profile.md](sensor-profile.md) (S-0031) in the optional, privileged `possessio-tracer`, and changes how enforcement reaches the server: the console checks readiness and generates the file and the command, and **never writes to the server**. Where the two languages differ, English prevails.

## 1. Why

A legacy web application usually runs with much more than it needs. The runtime of a Jetty or Struts application on Ubuntu 16.04 may start any program, write wherever its account can, and connect anywhere. When a request exploits it, the first thing the attacker does is start a shell.

This mode lets an administrator put **one application** under a profile that describes what it really does, without writing the profile by hand and without stopping the application to learn:

1. the tracer loads an AppArmor profile in **complain** mode for the application's executable and adds **auditd** rules for its account: programs started, outbound connections, writes;
2. the tracer reports what it sees, aggregated, to the collector; the console keeps it and builds a **positive profile** (everything not listed is denied);
3. the learning window must cover the **rare routines** (monthly closing, backups, certificate renewal). Until then the console shows what is missing;
4. when the profile is ready, the console shows it with its hash and gives the administrator **a file and a command**. The administrator applies it on the server, in enforce, as root. The console never writes to the server.

A shell started by the application's runtime is a **strong alert already during learning**: it is the most common sign of a web shell or of remote code execution, and it is never learned silently.

## 2. Components

| Component | Where | Privilege | What it does here |
|---|---|---|---|
| `possessio-tracer` | legacy server, Linux | root for `learn-start`, `learn-stop`, `enforce`, `rollback` (run by an administrator on the terminal); the `run` service keeps only `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE` | loads and removes the complain profile and the audit rules, reads the audit log and `kern.log`, aggregates, raises strong alerts, signs and sends envelopes, applies the enforce profile the administrator brings |
| `possessio-collector` | supported host | none | verifies the tracer's envelopes and writes `learn_*` lines with limits and alarms |
| `possessio-console` | supported host | none | keeps what the tracers reported, checks readiness, asks a person to decide on flagged items, builds the profile, gives the file and the command |
| administrator | the server's terminal | root | runs the command with the file downloaded from the console |

The tracer is a **separate, optional** binary, in the mold of the fence (S-0017) and the healer (S-0037). The sensor stays unprivileged (S-0016). The tracer has its own Ed25519 key and its own signed, numbered chain of envelopes, its own spool and the same mTLS transport to the collector with the collector's key pinned, like `possessio-heal` (BK-AP08). It has no listening socket and receives no command from the network.

## 3. Starting learning (`BK-AP01..AP06`)

- **BK-AP01.** Learning is opt-in, per subject, and needs root. A subject is declared in the tracer's configuration: a short name (`^[a-z0-9][a-z0-9_-]{0,31}$`), the absolute path of the executable, the **unprivileged** account it runs as (uid 0 refused), the directories where it is expected to write and the attachment (`path` or `unit`).
- **BK-AP02.** Never weaken a confinement in force to learn. If any process of the subject already runs under another AppArmor profile or another SELinux label (`other_profile`), or its processes are split between labels (`mixed`), `learn-start` refuses and says which label.
- **BK-AP03.** **Attachment.** By `path`, the profile attaches to every process that runs that executable. That is wrong when the executable is shared: on a server with several JVM services, every one of them runs `/usr/lib/jvm/.../bin/java`. If processes of the same executable run under other accounts, `learn-start` refuses unless the subject is attached by `unit` (the profile has no path; the administrator adds `AppArmorProfile=possessio.<name>` to the systemd unit in a drop-in, printed by the tracer) or `allow_shared_exe` is set on purpose. The enforce profile keeps the same attachment as the learning profile (BK-AP32).
- **BK-AP04.** **Audit rules** are written per architecture to a file of their own and loaded with `auditctl -R`. They filter by the subject's uid and carry three keys: `possessio_learn_exec` (`execve`, `execveat`), `possessio_learn_net` (`connect`; on i386 `socketcall` with `a0=3`) and `possessio_learn_write` (`open` with `a1&3`, `openat` with `a2&3`, `creat`, `rename`, `unlink`, `mkdir`, `link`, `symlink`, `truncate`, `chmod` and their `*at` variants, only those the architecture has). Never `-S all`, never a control rule (`-e`, `-f`, `-b`, `-D`).
- **BK-AP05.** **Audit preconditions.** `learn-start` reads `auditctl -s` and refuses when audit is off (`enabled 0`), when rules are locked until reboot (`enabled 2`) or when the failure mode is panic (`failure 2`: a full backlog would stop the kernel), unless `--accept-panic`.
- **BK-AP06.** **Possessio never restarts the application.** A running process stays unconfined until it starts again; the subject's state is then `pending_restart`, and the learning window does not count. States reported: `learning`, `pending_restart`, `enforce`, `not_running`, `other_profile`, `mixed`.

`learn-stop` removes the rules by key, removes the rules file and unloads the complain profile; a profile that is no longer the learning profile (an enforce already applied) is kept (BK-AP39).

## 4. Observation (`BK-AP07..AP14`)

- **BK-AP07.** **Levels and silence.** The tracer reports, for each source, `ok`, `no_events`, `silent_1h` or `unreadable`. A level that stops is an **interruption**: never presumed to have come back, counted by the console against readiness, and an alarm in the collector (`learn.level_lost`). On its first run the daemon starts at the end of each log, so a backlog is never read as new.
- **BK-AP08.** **Identity and transport**: own key, own chain, spool with a byte limit, mTLS with the collector's key pinned (§2).
- **BK-AP09.** **Heartbeat** every 60 s with the tracer's version and tier (`tracer`), so a silent tracer is seen like a silent sensor.
- **BK-AP10.** **Categories**: `exec` (programs started), `file` (paths with access letters `r w a m l k x`), `net` (families and, from audit, destinations), `cap` (capabilities used).
- **BK-AP11.** **AppArmor messages** (`apparmor="ALLOWED"` or `"DENIED"`, from the audit log or from `kern.log` as type 1400) are read only for the subject's profile and its children (`possessio.<name>//null-...`). A line that does not parse exactly is refused, never guessed.
- **BK-AP12.** **Audit events** are grouped by serial and read only when they carry one of the three keys. Quoted values are kept; unquoted hexadecimal values are decoded; socket addresses are decoded from hex; the enriched suffix (after `0x1d`) is dropped.
- **BK-AP13.** **Command lines are redacted** before they leave the server: the value of `-p<value>` and of every option whose name contains `pass`, `pwd`, `secret`, `token` or `key`, including inside `sh -c` strings; at most 512 bytes.
- **BK-AP14.** **Aggregation.** Items are merged in memory (counters, access letters, first and last time) and sent every 5 minutes in pages of at most 100 items. Beyond a cap, new items are counted as dropped; a page with drops is an interruption.

## 5. Strong alerts and items that need a person (`BK-AP20..AP24`)

- **BK-AP20.** **A shell started by the runtime is an alert at once**, sealed in its own envelope without waiting for the next page, during learning and after. Under AppArmor the profile itself attributes the exec to the subject. Under audit only, the parent's `/proc/<ppid>/exe` must be the subject's executable, or the parent is already gone (the usual case for `Runtime.exec` followed by exit). At most 50 alerts per cycle; the rest are counted.
- **BK-AP21.** **Program classes**, by base name with version suffixes ignored: shells (`sh`, `bash`, `dash`, `ash`, `ksh`, `zsh`, `csh`, `tcsh`, `busybox`), interpreters (`python*`, `perl*`, `ruby`, `php*`, `node`, `lua`, `tclsh`, `awk` and its variants, `jrunscript`, `jshell`, `groovy`), download and remote tools (`curl`, `wget`, `nc`, `ncat`, `netcat`, `socat`, `telnet`, `ftp`, `tftp`, `scp`, `sftp`).
- **BK-AP22.** **Writes outside the expected places** (the declared writable directories) are flagged `unexpected_write`. **Running a file the subject wrote** is the alert `exec_file_written`.
- **BK-AP23.** **A person decides** each flagged item and each strong alert: allow (it enters the profile) or deny (it enters as `audit deny`), always with a reason, by an administrator of the console, recorded in the console's audit trail. A strong alert whose item never arrived is listed too.
- **BK-AP24.** **Limits in the collector**: keys at most 256 characters, pages at most 100 items, every line below the console's 64 KiB limit. Alarms: `learn.shell_exec` and the other alert kinds, `learn.dropped`, `learn.level_lost`, `learn.enforce_<result>`.

## 6. Readiness and the positive profile in the console (`BK-AP15..AP19`, `BK-AP25..AP29`)

The console's **Learned profile** screen lists the subjects, and for each one the readiness lines, the flagged items with their decision, the strong alerts, the profile text with its SHA-256 and rule count, and the command.

- **BK-AP15.** **Window**: 35 days with every process in `learning`, counted from the first such report (`-learn-window-days`). **Quiet period**: the last 14 days without a new item (`-learn-quiet-days`).
- **BK-AP16.** **Rare routines**: the tracer reads the scheduled jobs of the subject's account (system crontab, `/etc/cron.d`, the account's crontab) once a day, with command lines redacted. Each one must be **seen running** (its program appears among the subject's exec items) before the profile is ready; the screen lists the ones not seen.
- **BK-AP17.** **Continuity**: no interruption (BK-AP07, BK-AP14) during the quiet period, and the console's item cap not reached.
- **BK-AP18.** **Ready** only when every line holds: valid name, in complain, window, quiet, continuity, routines, decisions on every flagged item, strong alerts reviewed.
- **BK-AP19.** The **command** is given only for a ready profile. An administrator may ask for it earlier by marking *early* and writing a reason; it is recorded as `profile_command_early` and the screen warns that rare routines may break.
- **BK-AP25.** **Positive profile**: one profile block named `possessio.<name>`, with the same attachment as the learning profile (BK-AP03), including only `<tunables/global>` and `<abstractions/...>`; file rules for what was seen or allowed; programs started with `ix` only (they inherit the profile, never leave it); shells, interpreters and download tools not allowed by a person are written as `audit deny <path> x,`.
- **BK-AP26.** **Generalization**: in a path, runs of digits, UUIDs, long hexadecimal strings and dates become `*`; a directory with more than 50 distinct children becomes `dir/*`. Paths under `/etc`, `/root`, `/home`, `/boot` and `/proc/sys` stay exact. A key that is not an absolute path, or that has control characters, globs, brackets, braces, quotes, commas, `#`, `^` or a backslash (characters that change AppArmor's meaning), never becomes a rule; it is listed as left out.
- **BK-AP27.** **Network**: AppArmor rules carry only families and types (`network inet stream,`). Destinations are shown, not enforced here; closing outbound traffic is the egress lock of S-0037.
- **BK-AP28.** **Capabilities**: only those seen.
- **BK-AP29.** **Persistence**: the console saves what it learned (`learn-state.json`) every minute and at shutdown, so a window longer than the collector's log survives restarts; a line replayed after a restart is not counted twice (sequence per tracer). The profile text has no build time: the same learning gives the same bytes and the same hash.

## 7. Applying in enforce (`BK-AP30..AP33`)

- **BK-AP30.** **The console never writes to the server.** It serves the profile file only for the hash the administrator saw, and the command:

  ```
  possessio-tracer enforce --config /etc/possessio-tracer/tracer.json --subject <name> --profile ./possessio.<name> --sha256 <hash>
  possessio-tracer rollback --config /etc/possessio-tracer/tracer.json --subject <name>
  ```

  A request with a hash other than the one built now is refused (`profile_changed`).
- **BK-AP31.** The tracer writes only files named `possessio.*` in the AppArmor directory, and never overwrites one it did not write (it checks its own header).
- **BK-AP32.** **Before loading**, the tracer checks: the file's SHA-256 equals `--sha256`; exactly one profile block, with the header the subject's attachment requires; includes only `<tunables/global>` and `<abstractions/...>`; no `complain` flag; no `->`, `change_profile` or `change_hat`; file permissions only from `r w a m l k` and `ix`; no allow rule for a whole class (`capability,`, `network,` or `file,` with no list, a file rule on `/**`, `/*` or `/{...}`), which a profile edited by hand could carry. Then `apparmor_parser -Q -K` parses it without loading.
- **BK-AP33.** **Confirmation and rollback**: the administrator types the subject's name; the current profile is kept as the rollback copy; the new one is loaded with `apparmor_parser -r`, which replaces the profile of processes already running under it (no restart). A failed load restores the copy. Every result (`applied`, `refused`, `failed`, `rolled_back`) goes to the console. After enforce, AppArmor denials of the subject are the alert `enforce_denied`.

## 8. Service and packaging (`BK-AP38..AP40`)

- **BK-AP38.** The `run` service is root with a bounding set of `CAP_DAC_READ_SEARCH` (read the audit log) and `CAP_SYS_PTRACE` (read `/proc/<pid>/exe` of another account), `NoNewPrivileges`, `ProtectSystem=strict`, writable only in its state directory, low CPU and I/O priority, 128 MiB of memory. The commands that change the host run on the terminal, not in the service.
- **BK-AP39.** `learn-stop` undoes `learn-start` (§3).
- **BK-AP40.** Packaged as `possessio-tracer` (deb, rpm, apk, tar.gz; SysV and OpenRC scripts) like the other optional components. The tracer runs `apparmor_parser` and `auditctl` only from `/sbin` or `/usr/sbin`, with fixed arguments.

## 9. SELinux equivalent on RHEL and CentOS (`BK-AP34..AP37`)

AppArmor is absent on RHEL and CentOS. The same learning is specified with SELinux; the first release learns with **auditd only** there (§4 is unchanged) and reports the SELinux mode as a level.

- **BK-AP34.** **auditd works the same**: same rules (BK-AP04), same preconditions (BK-AP05), same items and alerts. The shell alert under audit only follows BK-AP20.
- **BK-AP35.** **Unconfined subject** (`unconfined_service_t` or `initrc_t`, common for an application started by its own script): learning needs a **new domain** for it (a module with the type of the executable and of the domain, the transition from the service, and the domain marked `permissive` only for itself), a file label (`semanage fcontext` and `restorecon`) and a restart of the application. Since that changes labels and needs a restart, the tracer **prints** the module and the commands and never loads them by itself. Global permissive mode (`setenforce 0`) is refused.
- **BK-AP36.** **Confined subject** (for example `httpd_t`, `tomcat_t`): never made permissive. Learning uses an `auditallow` module for the domain's rules, which logs what the policy already grants and changes nothing. `semodule -DB` (disable every `dontaudit`) is global and is not used.
- **BK-AP37.** **Enforce**: the console builds a module (`.te`) from the AVC records of the window, with the same generalization (BK-AP26), the same person's decisions (BK-AP23) and the same checks before loading (hash, one module named after the subject, no `allow` on types outside the subject's domain, no `typebounds` or `permissive`); the administrator loads it with `semodule -i` through the tracer and removes the `permissive` mark. Rollback removes the module.

## 10. Not done here

- The SELinux module of §9 is specified, not built.
- seccomp drafts, eBPF, fanotify and ptrace levels of S-0031 stay there.
- Outbound destinations are not enforced by this profile (BK-AP27).
- The console does not push or sign commands for the tracer: it is a deliberate departure from point 3 of S-0031 (S-0051).

## 11. Threats

| ID | Threat | Mitigation | Rules | Residual |
| --- | --- | --- | --- | --- |
| ST-580 | An attacker active during the window gets a shell or a write to the web root learned and later allowed | Shells, interpreters, download tools, unexpected writes and running a written file are flagged and need a person's decision with a reason; strong alert at once | BK-AP20..AP23 | Medium |
| ST-581 | The window misses a rare routine and enforce takes the application down on the month's first day | Window and quiet period, scheduled jobs read from the host must be seen running, early command only with a reason and a warning, rollback command | BK-AP15..AP19, BK-AP33 | Medium |
| ST-582 | Attachment by path confines every service of a shared runtime | Refusal when other accounts run the executable; attachment by unit; the enforce header must match the learning attachment | BK-AP03, BK-AP32 | Low |
| ST-583 | Learning weakens a confinement in force | Refused for subjects under another profile or label, or mixed; never global permissive; confined SELinux domains use `auditallow` | BK-AP02, BK-AP35, BK-AP36 | Low |
| ST-584 | A modified or crafted profile file is applied (a transition to unconfined, a foreign include, a second profile) | Hash shown by the console and checked by the tracer; structural checks; parse without loading first | BK-AP30, BK-AP32 | Low |
| ST-585 | The tracer overwrites a profile of the distribution or of the customer | Only `possessio.*` files, never one it did not write | BK-AP31 | Low |
| ST-586 | Audit rules fill the backlog and, in panic mode, stop the kernel | Refusal in panic mode without explicit consent; rules filtered by uid and by write mode; no `-S all` | BK-AP04, BK-AP05 | Medium |
| ST-587 | A lost level or dropped items make the window look complete | Levels reported, silence never presumed over, interruptions count against readiness | BK-AP07, BK-AP14, BK-AP17 | Low |
| ST-588 | Hostile paths or names in logs become rules or markup | Strict parsing, keys with special characters never become rules, the console writes only text | BK-AP11, BK-AP26 | Low |
| ST-589 | Secrets in command lines leave the server | Redaction before sealing, size limit | BK-AP13 | Medium |
| ST-590 | Forged or replayed tracer envelopes poison the profile | Own key and chain, pinned collector, sequence per tracer in the console | BK-AP08, BK-AP29 | Low |
| ST-591 | A console operator, or someone with a stolen session, approves a malicious item or generates the command early | Only administrators decide and generate; reasons required; audit trail; the command still needs root on the server and the typed name | BK-AP19, BK-AP23, BK-AP33 | Medium |
| ST-592 | The privileged service is abused through its parsers | The service reads logs only, with two capabilities, no listening socket, no command from the network | BK-AP38 | Low |
| ST-593 | The application is restarted by the tool and fails at an inconvenient time | Possessio never restarts it; `pending_restart` shown | BK-AP06 | Low |
| ST-594 | Enforce fails half way and leaves the application without a profile or with a broken one | Parse before load, rollback copy, restore on failure, result reported | BK-AP33 | Low |
| ST-595 | A profile that allows too much is taken as hardening | Positive profile, children only `ix`, `audit deny` for dangerous programs, network enforced elsewhere and said so | BK-AP25, BK-AP27 | Medium |
| ST-596 | Learning state lost on a console restart resets the window, or replays count twice | Saved every minute and at shutdown, sequence per tracer | BK-AP29 | Low |
| ST-597 | The profile on screen differs from the one in the command | Deterministic text, hash in the download and in the command, refusal of a different hash | BK-AP29, BK-AP30 | Low |
| ST-598 | Too many items or alerts exhaust the collector or the console | Caps per page, per key, per cycle; drops counted | BK-AP14, BK-AP20, BK-AP24 | Low |
| ST-599 | On RHEL/CentOS someone sets the whole system permissive to learn | Refused by specification; the tracer prints a per-domain module and never loads it | BK-AP35 | Medium |

## 12. Tests

| Test | What | Rules |
|---|---|---|
| NT-126 | A shell started by the runtime, seen by audit, raises the alert at once; the command line is redacted | BK-AP12, BK-AP13, BK-AP20 |
| NT-127 | AppArmor complain messages read from `kern.log`; children of the profile attributed to the subject | BK-AP11, BK-AP20 |
| NT-128 | Writes outside the declared directories are flagged; running a written file is an alert | BK-AP12, BK-AP22 |
| NT-129 | Aggregation merges counters and access letters and counts drops beyond the cap | BK-AP14 |
| NT-130 | Audit rules per architecture by uid, never control rules; refusal for audit off, locked or panic | BK-AP04, BK-AP05 |
| NT-131 | The learning profile is complain; an enforce profile with a transition, a foreign include, a second block, complain, the wrong attachment or a rule that allows a whole class is refused | BK-AP03, BK-AP32 |
| NT-132 | Subject state from `/proc` labels; other accounts on the same executable counted; scheduled jobs read and redacted | BK-AP06, BK-AP16 |
| NT-133 | Hostile or broken log lines are refused, never guessed; `FuzzParseLine` and `FuzzAssembleEvents` in the fuzz lane: no panic, output bounded by the input | BK-AP11, BK-AP12 |
| NT-134 | `learn-start` needs root, refuses other profiles, shared executables and foreign files, loads rules and profile | BK-AP01..AP06, BK-AP31 |
| NT-135 | `enforce` applies only the file with the console's hash, after the checks and the typed name; rollback restores | BK-AP30..AP33 |
| NT-136 | The daemon starts at the end of the logs, pages every 5 minutes, alerts at once, reports levels | BK-AP06, BK-AP14, BK-AP20 |
| NT-137 | The collector turns `learn_*` envelopes into capped lines with alarms | BK-AP07, BK-AP20, BK-AP24 |
| NT-138 | Readiness: window counted only in complain, routines, decisions and alerts | BK-AP15..AP18, BK-AP23 |
| NT-139 | Profile text: positive, generalized, `ix`, `audit deny`; the same bytes at any time; no path for a unit subject | BK-AP03, BK-AP25..AP29, BK-AP32 |
| NT-140 | Hostile keys never become rules; many files collapse | BK-AP26 |
| NT-141 | The console's learning survives a restart and a replay; collector lines, saved state and request bodies go through the strict parser (duplicates, trailing data, invalid UTF-8, unknown members in requests) | BK-AP24, BK-AP29 |
| NT-142 | Golden profile: built by the console and accepted by the tracer's checks (one file used by both modules) | BK-AP32 |
| NT-143 | Console routes: decisions need an administrator and a reason, the command refuses another hash and needs early with a reason before readiness, download only for the hash shown, audit lines | BK-AP19, BK-AP23, BK-AP30 |
| NT-144 | Laboratory, proposed: Ubuntu 16.04 with AppArmor and auditd, a JVM application started by its unit; a request that runs `sh -c id` is an alert within one cycle; enforce after the window denies it | BK-AP03, BK-AP20, BK-AP33 |
| NT-145 | Laboratory, proposed: CentOS 7 with SELinux enforcing; learning with auditd only; `learn-start` never changes the SELinux mode | BK-AP34..AP36 |

## 13. Implementation

Branch `feat/sensor-learn`: `go/sensor/internal/learn` (parsing, classification, rules, host state), `go/sensor/cmd/possessio-tracer`, the `learn_*` events in `possessio-collector`, `go/console/learnprofile` and the console's **Learned profile** screen. NT-126..NT-143 run with `go test`; NT-144 and NT-145 need laboratory machines and were not run.

### Local textual profile comparison

In the console's learned-profile view, select an earlier generated profile for the
same subject to compare it with the displayed candidate (whose SHA-256 is shown).
The file is read as UTF-8 in the browser and is never uploaded. This is a textual
comparison only: it does not parse permissions or establish policy equivalence,
and it does not approve or apply the profile.

Added lines belong to the candidate; removed lines belong to the earlier file.
Repeated lines count once per occurrence. Changes in the order of shared lines
are reported separately. CRLF line endings and blank lines are normalized;
indentation, comments and includes remain literal. Inputs are limited to 2 MiB
of UTF-8 and 25,000 lines, including blank lines. Each added/removed list shows
at most 100 examples while keeping its full count. Files without a single
`profile possessio.<subject>` declaration matching the selected subject, or
without a closing brace, are refused. These checks are not AppArmor validation.

Run the focused comparison tests from the repository root:
`bun test go/console/profile-diff.test.cjs`.
