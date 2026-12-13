# Longevity: the protection running for years on the same server without becoming a bottleneck

**English** · [Português (Brasil)](longevity.pt-BR.md)

> Decision: [S-0055](adr/S-0055-longevity.md). Continues [operations.md](operations.md) (S-0047). Code: `go/internal/rotfile`, `go/ops` (`longevity.go`, `dbmaint`, `trend`, `osinfo`), `deploy/sql/maintenance.sql`, `deploy/hardening/os-support.txt`, `deploy/container/host-prepare.sh` and the Long term box on the console's Start screen.

## 1. Why

Possessio sits in front of legacy systems that will stay published for many years, and the suite tends to stay for years on the same server. Over that span, what takes a service down is rarely an attack. The usual causes are a disk filling slowly, a table that is never cleaned, a certificate that expires on a Friday night, a drifting clock, an operating system leaving support, a process leaking memory for months, or a hung gate taking the whole legacy system offline. Since the gate is fail-closed by design (gate down means refuse, BK-E32), each of these problems becomes legacy downtime. This document lists the long-term problems, what already prevented them and what was implemented.

## 2. Map: problem, what existed, what was implemented

| # | Long-term problem | What already existed | Implemented now | Still missing |
|---|---|---|---|---|
| 1 | Disk filled by logs, pcap and transactions | Per-kind quotas with rotation and final reserve, trail untouchable before 400 days (S-0047); Docker `json-file` with `max-size` 10m × 5; collector `-out-max-bytes`; trail in 64 MiB segments | The gate's decision log and history feed rotate on their own (BK-LG02). Before, each was a single file growing forever that the quota could not rotate, since it never removes the active file. Also a projection of the day the disk reaches the reserve (BK-LG20) | — |
| 2 | System disk filled by the journal | Nothing | The journal is capped at 1 GiB, keeps 4 GiB free and holds at most 400 days (BK-LG03) | — |
| 3 | Rotation removing database files | The `postgres` and `redis` quotas existed, unprotected | `measure_only` kinds: measured and alarmed, never rotated nor used to give space (BK-LG01). A misconfigured quota would corrupt the database | — |
| 4 | Inodes exhausted (a disk "with space" that refuses files) | Nothing | Alarm below 10 % and 5 % free inodes (BK-LG32) | — |
| 5 | Database growing forever: one binding observation per request, never cleaned | Nothing (the table only received INSERT) | Daily maintenance with its own `possessio_maint` role, which reads only `id` and `at` and only deletes observations. It removes those older than 90 days, in batches of 5000, with `lock_timeout` and a time budget per pass. It also measures each table and projects when the database outgrows its quota (BK-LG10..LG12, LG23) | The registry's chained audit (`possessio_audit`) grows without bound and cannot be deleted without breaking the chain: it needs a cut with a signed checkpoint |
| 6 | Redis bloating | `maxmemory 400mb` with `volatile-ttl`; the jti cache writes with a TTL (`SET NX PX`) | — | Redis memory alarm (the agent would need a read-only Redis credential) |
| 7 | Slow memory leak in a process running for months | Memory and pids limits per container; OOM kills and `restart: unless-stopped` brings it back | Available-memory trend: alarm when it loses 20 points of total memory in 30 days (BK-LG21) | Memory and descriptors per container (read each container's cgroup) |
| 8 | Latency degrading slowly (p99 creeping up week by week) | Absolute p99 alarms (500 ms and 2 s, S-0047) | The last 7 days' p99 compared with the 30 before: alarm from 1.5x (BK-LG22) | — |
| 9 | Gate or edge hung but alive, taking the legacy down | Compose healthcheck, and restart only when the process dies | The agent restarts a gate or edge that has not answered for 5 minutes, through the stack executor. At most 3 per hour, never during an update and never the protected application; past the limit, a critical alarm asks for a person. The protection is never switched off (BK-LG40, option A) | Decision on an emergency mode with two administrators (§4) |
| 10 | Certificate or key expiring unnoticed | `pki.Inventory` with 60, 30 and 7-day alarms (BK-A41..A43), but only as a library: nothing ran it on the host | The agent runs the inventory over the configured certificates, with a mandatory owner, and alerts by e-mail and on the console. It refuses a file that holds secret key material (BK-LG30) | — |
| 11 | Stale CRL (revocation stops applying) | Nothing on the host | Alarm when the next update is less than 1 hour away, and critical once it has passed (BK-LG31) | — |
| 12 | Clock drift (DPoP, signatures and tokens start failing, or windows open) | The installer checks NTP only at install time | The skew is measured every round from the probes' `Date` header: warning from 30 s, critical from 2 min (BK-LG33) | — |
| 13 | Operating system leaving support | The installer refuses an already expired system, but only on install day | The installer's own table (`os-support.txt`, checked by a test against `install.sh`): warning at 180 days, critical at 30 (BK-LG34) | — |
| 14 | Update channel silently stopped (no new version arrives for months) | Update with canary and rollback (S-0012, S-0047) | Alarm when the same version has been running for 90 days (BK-LG35) | — |
| 15 | Dependencies gaining CVEs over the years | CVE gate in updates (S-0012) and the dependency lane in CI | — | — |
| 16 | Learned models growing (flows, routes, CSP, WAF) | `MaxKeys` in the flow monitor, 1000 routes in the console, device history limited to 24 h | — | Check the limits of adaptive CSP (S-0054) and virtual patches |
| 17 | Trail checkpoint key used for years | — | — | Rotation of the trails' checkpoint key |

## 3. Requirements (`BK-LG`)

| ID | Rule |
|---|---|
| BK-LG01 | Kinds listed in `measure_only` (default `postgres`, `redis`) are measured and have a quota alarm, but rotation never removes their files, not even to defend the final reserve. A measure-only kind cannot be in the give order. |
| BK-LG02 | The gate's decision log and history feed rotate on their own: by size (default 64 MiB) or age (default 24 h), tunable with `POSSESSIO_DECISION_LOG_MAX_BYTES`/`_MAX_AGE` and `POSSESSIO_HISTORY_FEED_MAX_BYTES`/`_MAX_AGE` (0 disables). The current name stays the same and the old file becomes `NAME.YYYYMMDDTHHMMSS.nnnnnnnnnZ`. Rotation happens only between lines, and the follower (`ingest.Tail`) reads the rest of the old file before moving on to the new one. The hash chain continues from one file to the next. If rotation fails, writing goes on in the same file. |
| BK-LG03 | Host preparation caps the system journal (`SystemMaxUse=1G`, `SystemKeepFree=4G`, `MaxRetentionSec=400day`). |
| BK-LG10 | Once a day (tunable) the agent deletes binding observations older than their retention (default 90 days, 1 to 400), in batches of 5000. Each pass has a time budget, a 30 s `statement_timeout` and a 2 s `lock_timeout`, so it never holds the table the gate writes to. What does not finish in one pass continues in the next. |
| BK-LG11 | Maintenance uses the `possessio_maint` role (`deploy/sql/maintenance.sql`), which can only read `id` and `at` of observations and delete them. The chained audit, devices, used keys and CRL numbers are out of its reach. A test pins the grant list. |
| BK-LG12 | The pass measures each suite table and the whole database. A connection or delete failure becomes an alarm and does not stop the other checks. |
| BK-LG20 | The agent keeps a daily summary (min, max, sum and count) of free disk, available memory, p99 and database size for up to 400 days in `trend.json` (0600). With at least 7 days, it projects in how many days free disk reaches the final reserve: warning below 30 days, critical below 7. |
| BK-LG21 | With at least 14 days, it compares the median available memory of the first and last week of the last 30 days. A drop of 20 points or more of total memory raises a possible-leak warning. |
| BK-LG22 | With at least 14 days, it compares the median p99 of the last 7 days with that of the 30 before. From 1.5x, it raises a latency-degrading-over-time warning. |
| BK-LG23 | It projects when the database outgrows the `postgres` quota: warning below 60 days, critical below 7. |
| BK-LG30 | Certificates configured in `longevity.watch` go through the expiry inventory (`pki.Inventory`): warning at 60 and 30 days, critical at 7 days and once expired. Each item requires an owner. A file holding secret key material is refused when read, and a path with "key" in its name is refused in the configuration. |
| BK-LG31 | Configured CRLs: warning when the next update is less than 1 hour away, critical once it has passed. |
| BK-LG32 | Free inodes on the data filesystem: warning below 10 %, critical below 5 % (tunable). |
| BK-LG33 | Clock skew is measured from the probes' `Date` response header, corrected by half the latency: warning from 30 s, critical from 2 min (tunable). |
| BK-LG34 | The OS end of support comes from the installer's own table (`deploy/hardening/os-support.txt`, equal to `install.sh`'s `OS_TABLE` by test), read with the host's `os-release` mounted read-only. Warning at 180 days, critical at 30, and an alarm for a system not in the table. |
| BK-LG35 | The update guard records since when the current version has been running. From 90 days (tunable), it warns that the update channel may have stopped. |
| BK-LG40 | A gate or edge probe on the side in service may name the compose service behind it. The protected application is never restarted, and doing so is refused in the configuration. With 3 failed probes in a row for 5 minutes (tunable) and no update in progress, the agent asks the stack executor for a `restart` of that service (request file, as for version switches, BK-OP35). At most 3 requests per hour per service; after that, a critical alarm until the service answers again. Each request goes to the audit trail. |
| BK-LG50 | Each check above becomes an alarm through S-0047's path (e-mail with reminders, recovery and an hourly cap) and enters the daily report under "Long term". |
| BK-LG51 | The console's Start screen shows the Long term box: expiries, OS end of support, clock, inodes, version age, projections, database and automatic restarts. |

## 4. Open decision: what to do when the gate goes down

Option A is implemented: the gate stays fail-closed, and the agent restarts a hung gate or edge, with a limit and an alarm. Option B, not implemented and awaiting the maintainer, adds an emergency mode. In that mode, traffic goes straight to the legacy, monitor-only, for at most 4 hours, signed by two administrators and ending on its own. It keeps the legacy up, but opens a window without protection.

## 5. Threats

| ID | Threat | Mitigation | Residual risk |
|---|---|---|---|
| ST-660 | The decision log, a single file, fills the disk within months | BK-LG02, quotas (S-0047) | low |
| ST-661 | Quota rotation removes a Postgres file and corrupts the registry | BK-LG01 | low |
| ST-662 | The observations table grows until it exhausts the disk or slows queries | BK-LG10, LG12, LG23 | low |
| ST-663 | The maintenance role is used to erase evidence or the registry | BK-LG11 | low: the credential only deletes observations; whoever holds it could delete recent observations, which the decision log and the trail also record |
| ST-664 | A certificate or CRL expires unnoticed and breaks mTLS or revocation | BK-LG30, LG31, LG50 | low: depends on listing the files under `watch` |
| ST-665 | The operating system leaves support and stops getting fixes | BK-LG34 | low |
| ST-666 | The clock drifts and tokens, DPoP and signatures fail, or windows open | BK-LG33 | low |
| ST-667 | A slow memory leak or p99 degradation goes unnoticed until the outage | BK-LG21, LG22 | medium: the trend covers the whole host, not each container |
| ST-668 | A hung but alive gate keeps the legacy down indefinitely | BK-LG40 | low |
| ST-669 | An attacker triggers hangs to cause restart loops, or restarts hide the cause | BK-LG40: at most 3 per hour, then a critical alarm; never during an update; every restart audited | low |
| ST-670 | Exhausted inodes make the disk refuse files while space remains | BK-LG32 | low |
| ST-671 | The system journal fills the root disk | BK-LG03 | low |
| ST-672 | The update channel stops silently and the version ages with CVEs | BK-LG35 | low |
| ST-673 | A key file is pointed at as a certificate and the agent reads secret material | BK-LG30: refused in the configuration and when read | low |

ST-674 to ST-679 stay reserved for this work.

## 6. Configuration

The `longevity` section of `ops.json`. The full example is in [`deploy/hardening/ops/ops.example.json`](../../deploy/hardening/ops/ops.example.json). To check the system, the agent needs the host's `/etc/os-release` mounted read-only. For database maintenance, it needs a 0600 file with the URL of the `possessio_maint` role. To restart services, it needs the `update` section (switch directory) and the `service` field on the gate and edge probes.

## 7. Acceptance criteria

1. The gate writes 30 lines to a log capped at 100 bytes: the follower reads all 30 whole lines, in order, through more than 5 rotations, and no file ends in the middle of a line (BK-LG02).
2. A `postgres` kind over its quota, with the disk below the reserve, loses no file (BK-LG01).
3. With 250 days of observations, a pass with 90-day retention deletes the oldest in batches and keeps the recent ones; a delete failure is reported and tables are still measured (BK-LG10, LG12).
4. With certificates at 5 and 25 days, a stale CRL, the system 20 days from end of support and the clock 3 minutes behind, one round raises critical, warning, critical, critical and critical alarms (BK-LG30..LG34).
5. A gate that does not answer gets 2 restart requests (with a limit of 2 per hour) and then a critical alarm that clears when it comes back. No restart happens during a canary, and an application probe with a service is refused (BK-LG40).
6. With 30 days of series, losing 1 GiB of disk a day above the reserve, 4.5 GiB of memory and with p99 tripled in the last week, the disk (critical), memory, p99 and database alarms fire (BK-LG20..LG23).
