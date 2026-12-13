# Shirudo on the legacy web server: learn first, then refuse (`BK-SL`)

**English** · [Português (Brasil)](shirudo-legacy.pt-BR.md)

Extends [protected-base.md](protected-base.md) §6 (S-0053) and applies the rules of the learned profile
([sensor-profile.md](sensor-profile.md), S-0031; [sensor-learn.md](sensor-learn.md), S-0051) to kernel containment.
Code: `go/sensor/internal/shirudo`, `possessio-tracer shirudo`. Lab: `lab-dvwa/falhas-2026/SHIRUDO-LEGADO.md`.
Where the two languages differ, English prevails.

## 1. Why

Possessio puts the edge in front of the legacy web server, but two paths skip the edge: a request that reaches the
server directly (an address left reachable, a VPN, a neighbour on the same network) and the moment after an exploit,
when the web worker is already running the attacker's code. The edge machine already refuses what an exploited
process does next (BK-PB). This document gives the legacy server the same refusal, built from what the application
was seen doing instead of a list written by hand, and locks the application port so that only the edge reaches it.

Nothing here may break the application. Every part starts in observation, which records what it would refuse and
changes nothing; refusal comes only after the promotion rules of the learned profile, and one command undoes it.

## 2. What is refused, by class and by profile

The policy has a fixed part, the same for every web worker and independent of any CVE, and a learned part.

| Rule | Hook (Tetragon) | Fixed or learned | Block refuses with |
|---|---|---|---|
| The worker and its descendants execute only the worker and the programs of the profile | `security_bprm_creds_for_exec` | learned (exec list) | `Sigkill` of the process that execs: the forked child, never the worker (the hook cannot fail) |
| No write under a web root | recorded at `security_file_permission` (`MAY_WRITE`, resolved path); refused at `openat` for write or creation and at `renameat2` into the root | fixed (the web roots are declared) | `EPERM` at the syscall |
| No SCTP socket, no AF_ALG socket | `socket` (before the kernel autoloads their modules) | fixed | `EPERM` |
| No kernel module load | `finit_module`, `init_module`; autoload requests recorded at `security_kernel_module_request` | fixed | `EPERM` |
| Outbound IPv4 only to loopback and the destinations of the profile, TCP and UDP (port 53 left to the resolver) | `connect` | learned (destinations) | `EPERM` |
| Only loopback, the edge and the administrative sources reach the application ports | netfilter table, observed by `inet_csk_accept` | edge and admin declared; sources seen are learned | `drop` |

Block refuses at the syscall with `EPERM` where the kernel lists the syscall for error injection (the kernels tested
list `openat`, `renameat2`, `socket`, `connect` and the module syscalls; the LSM hooks are not listed): the call
fails and the process lives, so a single-process worker (node, ruby) is never killed. Where a syscall is not listed,
block only records that reason, and the probe says so. The one hook that kills is exec, and the process it kills is
the child about to become the forbidden program.

The worker classes are `nginx` (nginx, openresty), `httpd` (httpd, apache2, lighttpd; PHP under mod_php is this
class), `php-fpm` (php-fpm, php-cgi), `node`, `ruby` (ruby, puma, unicorn) and `python` (python, gunicorn, uwsgi).
The worker is recognised by its executable path and Tetragon's `followChildren`, so everything it starts is covered.

## 3. Rules

| ID | Rule |
|---|---|
| BK-SL01 | `possessio-tracer shirudo` is part of the optional, privileged tracer (S-0051). The sensor stays unprivileged and without eBPF (S-0026). |
| BK-SL02 | A profile names one subject, its class (§2), its worker executables (at most 8, each of its class), the programs it may execute (at most 64), its web roots (at most 8, never `/`), its outbound destinations (IPv4, at most 64, prefixes /8 or longer) and, optionally, its ingress lock (ports, edge, admin). |
| BK-SL03 | **Probe, from files only.** Kernel ≥ 5.8, `/sys/kernel/btf/vmlinux` and the Tetragon agent and `tetra` present give the `ebpf` level; anything else is `fallback` with its reasons (`kernel_below_5.8`, `no_btf`, `no_tetragon`, `no_tetra_cli`). The error-injection list (`/sys/kernel/debug/error_injection/list`) decides per hook whether block refuses with `EPERM` or kills. A `fallback` host is told in one sentence that post-exploitation containment is not in its kernel and that it stays with the sensor and the fence; only the netfilter ingress lock applies there. |
| BK-SL04 | **Learning is observation.** The observation policies fire only on what the current profile would refuse, so an empty profile in observation records every exec, write to a web root, outbound connection and accepted connection of the worker. `shirudo learn` reads the Tetragon JSON export, only events of the subject's own policies (by name), from the observation start on; lines that do not parse are counted, never guessed. |
| BK-SL05 | The profile holds only what was seen. Its file is strict JSON (`possessio-shirudo-legacy/1`): duplicate keys, unknown members, trailing data and invalid UTF-8 refused. Lists are sorted on write, so the same learning gives the same bytes. |
| BK-SL06 | Paths in a profile are absolute, clean and limited to `[A-Za-z0-9._/+@-]`, at most 255 bytes: nothing that changes the meaning of the policy. |
| BK-SL07 | **Never learned by itself** (as BK-N191 and BK-AP21): a shell, an interpreter or a download tool started by the worker, a public destination, a write under a web root, a source outside the lock, an SCTP or AF_ALG socket, a module load, and any program run by a shell or interpreter (the payload of `sh -c`). They are flagged with a count and enter the profile only by a person's edit. |
| BK-SL08 | A learning pass that adds an item records `last_new`; it counts against the quiet period (BK-SL21). |
| BK-SL10 | Two modes. **Observe**: `Post` actions only and the netfilter table only logs and counts; it can never change what the application is allowed to do, so it may be loaded without waiting for anyone (BK-N180). **Block**: the actions of §2. |
| BK-SL11..SL16 | The policies of §2, one per reason, named `possessio-legado-<subject>-<reason>-<mode>`. |
| BK-SL17 | The set of a profile and a mode has a SHA-256 over names and bytes; generation is deterministic. |
| BK-SL20 | **Window**: block needs 35 days since observation started. |
| BK-SL21 | **Quiet**: block needs the last 14 days without a would-be refusal and without a new item. |
| BK-SL22 | **Rare routines**: every routine declared in the profile must be marked seen running. |
| BK-SL23 | **Early block** is the operator's, on the server: `apply --mode block --early --reason TEXT`. The reason is required, recorded in the tracer's state with `early: true`, and shown by `apply`. Early skips the waiting, never the observation: without a recorded observation start, block is refused even with `--early`. |
| BK-SL24 | Block reads the would-be refusals from the export since the observation start; without `--events`, block is refused unless it is early. |
| BK-SL25 | New policies are loaded before the policies of the other mode are removed; a failure removes what the run added and keeps the previous state. The state (mode, previous mode, hash, level, policies, ingress backend, observation start, early and reason) is kept per subject. |
| BK-SL26 | **One-command rollback**: `shirudo rollback --subject S` takes block back to observation with the profile last applied; `--all` (or from observation) removes every policy and the ingress lock. |
| BK-SL30 | **Ingress lock.** Only loopback, the edge and the administrative sources reach the application ports; other sources are logged and counted in observation and dropped in block, established connections included. HTTP content is never inspected in the kernel; that stays with the edge. |
| BK-SL31 | The lock is netfilter at both levels: an `nft` table `possessio_legado_in_<subject>` (base chain on the input hook, priority -10, loaded atomically with `nft -f`), or `iptables`/`ip6tables` chains `PSL-<SUBJECT>-<port>` jumped from the first position of `INPUT` where `nft` is absent. On the `ebpf` level Tetragon observes the accepted connections with their peer (`inet_csk_accept`); it cannot drop a packet. |
| BK-SL32 | The lock never touches ports 22, 3389, 5985 and 5986, nor any port outside the profile, nor any table or chain it did not create. |
| BK-SL33 | **Never cut the edge.** Block is refused unless the edge was seen connecting during observation, or has an established connection to a locked port in the namespace at apply time (a pooled connection opened before observation never shows an accept); `--accept-unseen-edge` overrides it on purpose. The edge address is required in the profile. |
| BK-SL34 | The administrative sources (the operator's SSH origin, monitoring) are declared, never learned: a source that appears is flagged, never allowed by itself. |
| BK-SL35 | The lock and the fence (S-0017) have their own tables; one never removes the other's. |
| BK-SL41 | The tracer writes only policies whose name starts with `possessio-legado-<subject>-` and whose file it wrote (its header), runs only `tetra`, `nft`, `iptables` and `ip6tables` by absolute path without a shell, and touches only its state directory. |

## 4. Threats

| ID | Threat | Mitigation | Rules | Residual |
| --- | --- | --- | --- | --- |
| ST-746 | An exploited web worker on the legacy server opens a shell or runs a dropped tool | Exec outside the learned profile refused for the worker and its descendants | BK-SL11 | Medium: code that stays in the worker's memory (PHP, Node, Ruby, Python) runs without exec; a program in the profile can be abused through its arguments |
| ST-747 | The exploited worker writes a web shell or changes a page under the web root | Writes under the web roots refused | BK-SL13 | Medium: a relative path opened from inside the root, a hard link and the legacy `open`/`creat`/`rename` syscalls are recorded, not refused; an upload directory inside the web root must be moved out of it |
| ST-748 | The exploited worker reaches a kernel flaw through SCTP, AF_ALG or a module it makes the kernel load | Socket and module rules of the class, independent of CVE | BK-SL14, BK-SL15 | Low for these families; other socket families stay open |
| ST-749 | The exploited worker calls out (reverse shell, second stage, exfiltration) | Outbound TCP only to the learned destinations | BK-SL16 | Medium: IPv6 and port 53 are not filtered by this policy; a learned destination is still reachable |
| ST-750 | An attacker reaches the legacy application directly, skipping the edge | Ingress lock: only the edge, loopback and declared admin sources | BK-SL30..SL32 | Low: a host on an allowed source (the edge itself, an admin network) still reaches it |
| ST-751 | Block cuts the edge or the operator's access and takes the application down | Edge required and seen before block; SSH and remote-administration ports never locked; one-command rollback | BK-SL26, BK-SL32, BK-SL33 | Low |
| ST-752 | A rare path not seen in the window (month close, backup, error page) is refused in block | Observation first; 35-day window, routines seen, 14 days quiet; rollback | BK-SL20..SL22, BK-SL26 | Medium: an untested error path can still be refused (it gets `EPERM`; an unexpected exec kills only the child) |
| ST-753 | An attacker active during the window gets a shell or a public destination learned | Shells, interpreters, download tools, programs they run, public destinations and web root writes never learned by themselves | BK-SL07 | Medium: a private destination the attacker reaches during the window is learned (in the lab, the attacker's listener on the internal network was); learning must read only a window the operator trusts, and every `added` line is reviewed |
| ST-754 | A crafted profile or export line widens the policy (a glob, a quote, a whole network) | Strict JSON, closed path charset, prefix length floor, export events read only for the subject's policy names | BK-SL04..SL06 | Low |
| ST-755 | The tracer removes or replaces a policy or firewall rule it did not create | Name prefix and own header; own nft table and iptables chains | BK-SL31, BK-SL35, BK-SL41 | Low |
| ST-756 | A host without eBPF is believed contained after the lock is applied | The probe names the level and says, in the command output, that post-exploitation containment is not in that kernel | BK-SL03 | Medium: the sensor detects but does not refuse there |
| ST-757 | Root on the legacy host stops Tetragon or flushes the table | Out of scope as ST-622; the sensor reports the policy and the lock missing | — | High, as on any provisional base |

## 5. Acceptance criteria

1. Policies for the four lab groups (nginx, PHP under Apache, Node, Ruby): observation has `Post` only; block refuses
   with `EPERM` at the syscalls the probe allows, `Sigkill` only on exec, and records the rest; exec allow list = worker and profile; the same
   profile gives the same hash (`go/sensor/internal/shirudo`).
2. Learning from an export: a program and a private destination enter; a shell, a public destination, a web root
   write, an SCTP socket and a source outside the lock are flagged; the edge's connection is not a would-be refusal.
3. Block before 35 days, with a would-be refusal in the last 14 days, with a routine unseen, or with the edge never
   seen is refused; early needs a reason and is recorded; rollback goes back to observation; `--all` removes everything.
4. In the lab, on the colima VM's kernel with Tetragon: learning with normal traffic, then the post-exploitation
   step run directly in the vulnerable container (shell from the worker, web shell write, SCTP, outbound connection)
   is recorded in observation and refused in block, and the application keeps answering through the edge; a direct
   connection skipping the edge is logged in observation and dropped in block.

## 6. Limits

- Kernels below 5.8 or without BTF (CentOS/RHEL 7, Ubuntu 16.04 and 18.04, Debian 9 and older): no eBPF containment;
  the sensor, the fence and the netfilter ingress lock only (§3 BK-SL03).
- RHEL/Rocky/Alma 8 (4.18 with BTF backports): not yet verified with Tetragon; treated as `fallback` by the version
  rule until a load test is recorded.
- `Override` depends on `CONFIG_BPF_KPROBE_OVERRIDE` and on the syscall being in the error-injection list; where it
  is not, block records that reason and does not refuse it.
- IPv6 egress and port 53 are not filtered by the policy (as BK-PB07).
- Verified on Ubuntu 24.04 (kernel 6.8, arm64) with Tetragon 1.6.0; other distributions follow the probe.
