# Host containment: closed egress and a web root that heals (`BK-N200..N259`)

**English** · [Português (Brasil)](host-containment.pt-BR.md)

> Draft 0.2.0 · 2026-11-30 · implemented on branch `feat/egress-heal` (§11), NT-90..NT-98 run in containers. Decision: [S-0037](adr/S-0037-host-containment.md) (accepted). Builds on [sensor.md](sensor.md) (S-0016), [fence.md](fence.md) (S-0017), the learned hardening profile (S-0031, on its branch) and the adaptive engine of [output-ceilings.md](output-ceilings.md) (S-0034). Where the two languages differ, English prevails.

## 1. Why

Once an attacker runs code on the legacy host, the edge no longer sees what happens. Two things limit the damage from inside the host without changing the application:

- **Closed egress.** The host can open connections only to the destinations it demonstrably uses. A planted file cannot call the attacker back, a server-side request forgery has nowhere to go, and data does not leave around the edge.
- **A web root that heals.** Under attack, the operator freezes the web server's folders: any new or altered file is quarantined and the legitimate one restored, within seconds.

Both need the sensor on the host and a privileged component. Both are optional, off by default, and follow the fence's discipline: no listening socket, signed pulled commands, simulation before applying, rollback when the host loses contact.

## 2. Components

| Component | Privilege | Role here |
| --- | --- | --- |
| `possessio-sensor` | Unprivileged, read only (S-0016) | Observes outbound connections and name lookups; keeps the file baseline up to date. Enforces nothing and accepts no command. |
| `possessio-fence` | Root (S-0017) | Gains one new, separately enabled capability: `egress` rules. Its rule that it never reads application files stands. |
| `possessio-heal` | Root, new, optional, separate binary | Quarantines and restores files in declared web roots. Same command discipline as the fence (BK-N111..N113, BK-N121, BK-N123). Shares no process, key or state with the sensor or the fence. |

## 3. Learning egress (`BK-N20x`)

| ID | Rule |
| --- | --- |
| BK-N200 | The sensor records each outbound connection of the host: destination address and port, protocol, the name it was resolved from when known, the executable that opened it, and counts per day. Source: the collectors of the hardening profile (S-0031) in their order of preference; where none is available, periodic sampling of the socket table, declared as a sample, not proof of absence (BK-N104). |
| BK-N201 | The adaptive engine (S-0034) runs the cycle on destinations instead of volumes: 30 days of `collect`, then `apply`. There is no margin on destinations; the phases only decide when a destination counts as learned. |
| BK-N202 | A destination is `learned` when seen on at least 3 distinct days, and `established` when first seen 30 or more days ago and seen in the last 30. |
| BK-N203 | Internet destinations are learned by **name** (suffix match on the registered name the operator confirms), not by address, because mail and cloud services change addresses. Internal destinations (RFC 1918, RFC 4193, link-local) are learned by address and port. |
| BK-N204 | Only clean periods teach: connections opened while the host had an open integrity alarm (`web_executable_change`, `bypass_detected`, an unexplained restart) are excluded and listed for review. |
| BK-N205 | The learned set is a proposal until an operator signs it once. After that, additions that the rules below allow are automatic; removals of stale destinations (not seen for 90 days) are automatic, because they tighten. |

## 4. Egress policy (`BK-N21x`)

| Destination | `normal` posture, after learning | `paranoia` posture |
| --- | --- | --- |
| `established` (the database, the long-used mail relay) | Allowed | Allowed |
| `learned`, not yet `established` | Allowed, listed in the console | **Blocked** |
| Internal, never seen | Allowed with the alarm `egress.new_internal` | **Blocked**, with alarm |
| Internet, never seen | Blocked | Blocked |
| Cloud metadata addresses (169.254.169.254, fd00:ec2::254 and the provider list) | Always blocked, unless the operator declares the host needs them | Always blocked |
| Name lookups to anything but the configured resolvers | Always blocked | Always blocked |

| ID | Rule |
| --- | --- |
| BK-N210 | The table above is the policy. The maintainer's first proposal allowed the whole internal range under attack; this spec blocks unseen internal destinations in `paranoia` because lateral movement happens inside that range. The ADR records it as a variant the maintainer can reverse. |
| BK-N211 | The fence applies egress in its own table or chain on the output hook (`inet possessio_fence_egress`, `POSSESSIO-FENCE-EGRESS`, a `netsh` outbound rule group), separate from the inbound rules, so removing one never touches the other. |
| BK-N212 | Name-based destinations: the fence resolves the allowed names itself, only through the configured resolvers, and keeps an address set with the answers' lifetime (minimum 60 s, maximum 1 h, at most 256 addresses per name). It never takes addresses from the sensor or from the control plane for a name rule. |
| BK-N213 | The fence's own control plane URL, the sensor's collector, the configured resolvers and time servers are always allowed and cannot be removed by a command. Loopback is never filtered. |
| BK-N214 | Scope limits: outbound only; at most 512 destination entries; no rule may reference ports 22, 3389, 5985 or 5986 inbound (BK-N114 stands). Established connections to destinations that become blocked are reset, except in `simulate`. |
| BK-N215 | `simulate` lists the exact backend commands and, from the last 24 h of observations, the connections that would have been blocked, by executable. `apply` must name that plan hash (BK-N115). If the simulation shows that an `established` destination would be blocked, `apply` is refused. |
| BK-N216 | Commit and confirm (BK-N117) and rollback on lost contact or failing health URL (BK-N118) apply unchanged. Availability of the customer's application wins over the block. |
| BK-N217 | Blocked attempts are counted by the firewall's own counters and by a rate-limited log rule (at most 10 lines per second). The sensor ships them: destination, port, executable when known, count, first and last time. |
| BK-N218 | Releasing a destination is loosening: an identified operator, a reason, and in `paranoia` two signatures. Switching the host to `paranoia` egress is one signature and follows the application's posture in the signed bundle. |
| BK-N219 | Limits declared: an attacker with root removes the rule (the fence reapplies it and reports drift, BK-N120; the sensor reports silence); traffic hidden inside an allowed destination (data in mail through the allowed relay, DNS through the allowed resolver) passes. |

## 5. The good list (`BK-N22x`)

| ID | Rule |
| --- | --- |
| BK-N220 | The good list is the file baseline of the declared web roots that the sensor already keeps (BK-N40..N43): path, type, size, mode, owner, SHA-256, and the Merkle root. It lives in the collector, signed, together with a copy of the file contents (the "good copy"), encrypted at rest in the deployment's region. |
| BK-N221 | The list is maintained **before** any attack. The maintainer's first proposal took it when freezing; this spec does not, because a file planted before the freeze would enter the list as legitimate. Recorded as a reversible variant in the ADR. |
| BK-N222 | The list changes only on a **release notice**: a signed manifest from the delivery pipeline (BK-G50) or an operator pressing "this was a release" in the console within 24 h of the change, with a reason. A change without notice never enters the list and stays an alarm, as today. |
| BK-N223 | Folders the application writes at runtime (uploads, sessions, cache, logs) are declared `mutable`. They are never frozen and never restored. |
| BK-N224 | The good copy excludes files above the size limit (BK-N41) and anything the operator marks secret; those are restored by hash check only (quarantine if different, no restore) and listed. |

## 6. Freeze and heal (`BK-N23x`, `BK-N24x`)

| ID | Rule |
| --- | --- |
| BK-N230 | "Freeze now" is available only while the application is in `paranoia`. It is a signed command (BK-N112), one signature by default, two as a local option (BK-N113). |
| BK-N231 | Before freezing, the console shows the difference between the host now and the last good list: added, modified, removed files, with the code indicators that matched (BK-N53). The operator may mark entries as legitimate; they are added to the list for this freeze with the operator's name. |
| BK-N232 | On `apply`, `possessio-heal` moves every file not in the list to quarantine and restores every listed file whose hash differs, in the declared web roots, excluding `mutable` folders. `simulate` reports exactly what would move and be restored, with a plan hash that `apply` must name. |
| BK-N233 | While frozen, `possessio-heal` repeats BK-N232 on every change event (where the host offers change events) and at least every 10 s, and reports each action. |
| BK-N234 | While frozen, `mutable` folders must not execute code. `possessio-heal` does not edit the web server's configuration; it checks that the server already denies execution there (a probe file the collector requests through the gate) and, where it does not, reports `mutable_executable` and quarantines files classified `executable` (BK-N50) that appear there. |
| BK-N235 | Quarantine is a directory outside every web root, owned by root, mode 0700, on the same filesystem (a rename, never a copy across devices). Files keep their content and get a record: original path, hashes, times, owner. Quarantine is never emptied automatically; it is evidence. |
| BK-N236 | `possessio-heal` writes only inside the declared web roots and its quarantine. It refuses a root that is `/`, a home directory, or a system path, and never follows symbolic links (it restores a link as a link). It runs nothing it restores and nothing it quarantines. |
| BK-N237 | Restores are verified: after writing, the file is re-hashed; a mismatch is reported and retried once. Mode and owner come from the list. |
| BK-N240 | Unfreezing needs two signatures, like leaving `paranoia`. Leaving `paranoia` while frozen is refused. |
| BK-N241 | A release during a freeze goes through the release notice (BK-N222) first; the new list is then applied by a new signed command. A deploy without notice is undone, by design, and the console says so before the freeze is confirmed. |
| BK-N242 | If `possessio-heal` loses the control plane for three cycles it keeps the freeze (unlike the fence, a frozen web root does not threaten availability by itself) and reports at the next contact. A local break-glass command (`possessio-heal thaw`, run by root) ends the freeze and is reported. |
| BK-N243 | Limits declared: only declared web roots; code that lives only in memory is not caught; an attacker with root can stop `possessio-heal` (the sensor's silence alarm, BK-N64, is the signal); a frozen application cannot be updated without the notice. |

## 7. Console (`BK-N25x`)

| ID | Rule |
| --- | --- |
| BK-N250 | Per protected host the console shows: egress mode and since when; every rule in force with its origin (learned, declared, fixed); blocked attempts with count, destination, executable and last time; the state of the good list (last release notice, pending differences); freeze state; quarantine contents. |
| BK-N251 | Every operator action there (sign a learned set, release a destination, mark a release, freeze, unfreeze) is an audit event to the SIEM with the operator, the reason and the command id (S-0019). |

## 8. Threats

| ID | Threat | Mitigation | Rules | Residual |
| --- | --- | --- | --- | --- |
| ST-330 | An egress rule cuts something vital (the database, the identity provider) and the application stops | Simulation against 24 h of observations, refusal when an established destination would be blocked, commit and confirm, rollback on failing health | BK-N215, BK-N216 | Medium |
| ST-331 | An attacker already on the host teaches its own destination during learning | Periods with open integrity alarms do not teach; first learned set needs a signature; internet names confirmed by the operator | BK-N203..N205 | Medium |
| ST-332 | Exfiltration through an allowed destination (mail relay, DNS resolver, the database host) | Declared limit; resolvers pinned; volume alarms belong to the edge and the SIEM | BK-N219 | High (accepted) |
| ST-333 | DNS answers are forged to put the attacker's address in an allowed name's set | The fence resolves only through configured resolvers; address cap per name; suffix confirmed by the operator | BK-N212 | Medium |
| ST-334 | A compromised panel or stolen operator key releases a destination or thaws the host | Signatures and thresholds live in the host's local configuration; two signatures to loosen under attack; audit | BK-N113, BK-N218, BK-N240 | Medium |
| ST-335 | The good list or good copy is poisoned: a malicious file enters as legitimate | List kept before the attack, changes only with a release notice, difference shown before freezing | BK-N221, BK-N222, BK-N231 | Medium |
| ST-336 | `possessio-heal` is a root process that writes files: a defect in it, or a forged command, plants or destroys files | Separate optional binary, signed commands, plan hash, writes only in declared roots, no symlink following, never executes, strict parsing, standard library only | BK-N232, BK-N236 | High |
| ST-337 | A legitimate deploy during a freeze is undone and the application breaks | Shown before confirming the freeze; release notice path; local thaw | BK-N241, BK-N242 | Medium |
| ST-338 | The attacker uses the freeze to deny service: floods the web root with files so healing consumes the host | Work budget per cycle, rename-only quarantine, quarantine quota with alarm, change events coalesced | BK-N233, BK-N235 | Medium |
| ST-339 | The good copy in the collector leaks the application's source and embedded secrets | Encrypted at rest, deployment region, secret-marked files excluded, access audited | BK-N220, BK-N224 | Medium |

## 9. Not done here

- Protecting the database, or segmenting the customer's network beyond this host's own egress.
- Inspecting the content of allowed outbound traffic.
- Healing anything outside the declared web roots; replacing an antivirus or an endpoint agent.
- Editing the web server's configuration.
- Windows support for `possessio-heal` in the first version (the egress capability follows the fence's platforms).

## 10. Laboratory tests proposed

| ID | Test | Pass when |
| --- | --- | --- |
| NT-90 | Plant a file that connects out to an unseen internet address | Blocked; the console shows destination, executable and count |
| NT-91 | Simulate a policy that would block the database | `apply` refused |
| NT-92 | In `paranoia`, connect to an unseen internal address | Blocked with `egress.new_internal` |
| NT-93 | Allowed mail relay changes address | Still reachable after the next resolution; an address outside the resolvers' answers is not |
| NT-94 | Freeze, then plant a web shell and alter an existing script | Shell in quarantine and original restored within 10 s; both reported |
| NT-95 | Web shell planted **before** the freeze | Shown in the pre-freeze difference; quarantined on apply |
| NT-96 | Symbolic link planted in the web root pointing outside | Quarantined as a link; nothing outside the root is touched |
| NT-97 | Deploy during a freeze, with and without the release notice | With: applied. Without: undone and reported |
| NT-98 | Forged, expired and replayed `heal` commands | Each refused with its reason |

## 11. Implementation (2026-11-30)

Implemented on branch `feat/egress-heal` in `go/sensor` (standard library only, `go 1.20` module, the tiers of BK-N11): `internal/outbound` and `internal/sockowner` (learning), `internal/fence` (`egress.go`, `egress_backend.go`), `internal/dnsq`, `internal/signed`, `internal/heal` and `cmd/possessio-heal`; the reference collector serves the heal queue and the good lists (`-heal-dir`) and raises the alarms of §7. `possessio-heal` is built for the Linux tiers only (`modern`, `legacy-linux`), as §9 says; the egress capability follows the fence (iptables, nft, netsh).

Where this specification left a choice open, the implementation took the more conservative option:

| Rule | Decision |
| --- | --- |
| BK-N200 | Without the collectors of S-0031 (not implemented), the source is the sampled socket table (`/proc/net/tcp`, `/proc/net/tcp6`), TCP only, declared as a sample. The executable is named only when the process is readable (the sensor's own account; every process for the root fence); otherwise it stays unknown. The sensor never resolves or guesses a name: internet destinations come in the proposal with `needs_name`. |
| BK-N201, BK-N202 | The phases and states are computed on the sensor (the adaptive engine of S-0034 is not implemented): `collect` for 30 days, `learned` at 3 distinct days, `established` when first seen 30 days ago, seen in the last 30 and on at least 3 days. The proposal is shipped at start and once a day (`egress_learned`). |
| BK-N204 | The sensor accepts no command, so it cannot be told an alarm is closed: after an integrity alarm it raises itself (`web_executable_change`, `bypass_detected`) the period is not clean for 7 days (`alarm_open_days`, 1 to 30). |
| BK-N205 | Every change of the set is a signed command carrying the whole set (posture and destinations with their states); nothing is added on the host automatically. |
| BK-N203, BK-N214 | A destination needs a port; internet destinations only by name; internal ones by address or prefix no wider than /24 (IPv4) or /64 (IPv6); ports 53 and 853 are never destinations (only the local resolvers). |
| §4 | Metadata list: 169.254.169.254, 169.254.170.2, fd00:ec2::254, 100.100.100.200 and 168.63.129.16, plus `metadata_extra`; `allow_metadata` only in `normal`. DNS over TLS (853) is treated as a name lookup. Replies of inbound connections pass (`--ctdir REPLY`, `ct direction reply`); outbound connections already open to a destination that becomes blocked are reset. |
| BK-N212, BK-N213 | The fence asks A (and AAAA when IPv6 is filtered) itself, over UDP with TCP fallback, only to the configured resolvers. The control plane, collector and health URL are resolved at start; when egress is on and one of them does not resolve, the fence does not start. A resolver failure keeps the previous set for one more minimum lifetime. |
| BK-N215, NT-91 | Apply is refused when a destination marked `established` in the signed set would be blocked (no address from the resolvers), and also when the fence's own observation (it learns as the sensor does, as root) rates a destination `established` that the policy would block. |
| BK-N217 | Logging goes through one chain per kind (`block`, `meta`, `dns`, `newint`) at 1 line per second, burst 5, so both families together stay under 10 lines per second; the sensor reads the lines from the logs listed in `firewall_logs` and ships `egress_blocked` with the account (`--log-uid`, `flags skuid`). Counters are the firewall's own. |
| BK-N218 | Loosening (a destination allowed that was not, or `paranoia` to `normal`) needs a reason, and `required_loosen` signatures (default 2) when the active or the new posture is `paranoia`; removing egress under `paranoia` too. With one operator key the host can tighten but not loosen under `paranoia`; `clear` stays local. |
| BK-N211 | iptables: the new chain is built under `POSSESSIO-FENCE-EGRESS-NEW`, jumped to first, the old jump removed, then renamed: the host is never without a policy during a change. nft: the table is replaced in one transaction. netsh: block rules by address only (Windows block rules win over allow rules); ports of allowed destinations are not enforced there. |
| BK-N220 | The good copy is kept on the host, in the healer's root-only state directory, by SHA-256, and checked on every restore; the list itself is served by the collector (`/v1/heal/lists/<sha256>`) and checked against the signed hash. The encrypted copy in the collector of BK-N220, and the mitigations of ST-339 there, are pending. |
| BK-N222, BK-N241 | A release notice is a signed command naming the list hash and its source (`pipeline` or `operator`) with a reason. The good copy is taken from the files on disk that match the list; during a freeze a deploy is undone before its notice is read, so the notice also takes content with the listed hash from the quarantine. The 24 h window of the operator's notice is not checked on the host. |
| BK-N230, BK-N240 | The healer cannot read the application's posture: freeze and its simulation must say `posture: paranoia` in the signed body. Refusing to leave `paranoia` while frozen belongs to the control plane and is pending there. The healer needs two operator keys and `required_thaw` of at least 2. |
| BK-N233 | Polling every `cycle_seconds` (1 to 10, default 10); change events (inotify) are not used. Hashes are reused while device, inode, size, mtime and ctime are unchanged. |
| BK-N234 | The probe through the gate is not implemented; the operator declares `mutable_executable` per root, and executables that appear in a mutable folder are then quarantined. |
| BK-N235, BK-N236 | The quarantine is created 0700, root-owned, refused on another file system; every path is reached from `/` with `openat` and `O_NOFOLLOW`, so a link or a swapped directory can never redirect a write; roots must be their real path. ST-338: at most `max_actions` actions per cycle (default 1000) and an alarm every `quarantine_quota_files` moves (default 1000). |

Not run on a real system: `nft` and `netsh` egress backends, `ip6tables` (the container kernel has no IPv6 filter table), real legacy kernels (2.6.32), Windows. The console page of §7 is not built; the collector's JSON lines carry its fields.

### 11.1 Results (2026-11-30)

| Test | Result |
| --- | --- |
| Unit, agent, CLI and battery tests (`BAT-CON-01..05`) on Go 1.27.4 with `-race`, 1.23.12 and 1.20.14; `go vet` for Linux (amd64, 386, arm64, arm) and Windows | green |
| NT-90..NT-93 (`test/egress.sh`): `legacy-linux` fence in `centos:6` with `NET_ADMIN`, real `iptables` 1.4.7 from the Oracle Linux 6 package (signature checked, files mounted read-only), reference collector, laboratory resolver. Simulate listed the open connection to the attacker's address with its executable; after apply the database (established), the relay (by name) and an unseen internal address (normal) answered, the attacker's address and the metadata address were refused, the connection opened before the apply was cut, inbound replies passed, a lookup to a foreign resolver was dropped, each logging chain counted; NT-91 refused; `paranoia` blocked the learned relay and lateral movement and kept the database; leaving it took two signatures and a reason; a deleted jump came back as drift; the relay moved address within one TTL and the old address was refused; an unconfirmed `paranoia` rolled back to the confirmed `normal`; `clear` while running removed everything once | see the README |
| NT-94..NT-98 (`test/heal.sh`): `legacy-linux` healer as root in `centos:6`, reference collector with `-heal-dir`, web root owned by the web account; `LinuxFS` tests as root in the same image (link swapped for an outside directory, write through a link, root reached through a link, content not matching its hash, quarantine lookup) | green (the first run found the NT-97 defect fixed in `ec7b80f`) |
