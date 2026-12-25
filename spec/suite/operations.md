# Protection host operations: capacity, disk quotas, alerts and update with automatic rollback

**English** · [Português (Brasil)](operations.pt-BR.md)

> Decision: [S-0047](adr/S-0047-operations.md). Code: `go/ops` (`capacity`, `quota`, `alert`, `rollout`), `go/cmd/possessio-ops`, `deploy/hardening/capacity.conf`, `deploy/container/install.sh` (`detect_capacity`) and the console's Start, Storage and Updates screens. Complements [continuous-update.md](continuous-update.md) (S-0012) on the server side.

## 1. Why

A protection that hangs because the disk filled up, that does not fit on the machine when the new version has to run next to the current one, or that updates and takes the protected application down without anyone noticing, becomes the incident it was meant to prevent. This document covers four answers:

1. the installer and the operations agent compute, with the same arithmetic, whether the host can hold the stack, the data quotas and a whole-stack canary at once; if not, they refuse and say how much is missing;
2. each kind of stored data (trail, transactions, WAF, logs, pcap, history, deception vault, collector) has its own disk quota and rotates its oldest files; the console shows the date of the oldest record still present and warns when space or recording time runs short;
3. alarms and reports go out by e-mail (SMTP with STARTTLS, SMTPS or an internal relay);
4. the server-side update brings up a canary, watches real health (protected application, gate, edge, errors, latency) and rolls back on its own when it degrades; a version that had to be rolled back is marked bad and never installed again.

## 2. The `possessio-ops` agent

Its own process on the protection host. Every round (default 1 minute) it:

1. measures CPU, memory, load and disk;
2. enforces the per-kind disk quotas (§4);
3. runs the health probes: protected applications through the real path (gate and edge), the gate and the edge, on each side (version in service and canary);
4. drives the update guard (§5);
5. computes alarms and e-mails what changed (§6);
6. writes `ops-status.json` (mode 0600), which the console reads (§7).

It never reads request bodies nor record content: only sizes, dates, counts, response times and versions. From the first record of a JSONL file it decodes only the time field (`ts`, `time` or `timestamp`). Every file removal, update decision and e-mail goes to the agent's own audit trail (`go/audit`, chained, checkpoints signed with a key of its own).

Commands:

| Command | Purpose |
|---|---|
| `possessio-ops capacity -conf capacity.conf -compose base.yaml[,extra.yaml] -data-dir DIR [-mode install\|canary] [-services gate,waf] [-json]` | the installer's check, or the canary's |
| `possessio-ops run -config ops.json` | the service |
| `possessio-ops once -config ops.json` | a single round (diagnosis) |
| `possessio-ops mail-test -config ops.json` | sends a test e-mail |
| `possessio-ops report -config ops.json` | sends the report now |
| `possessio-ops resume -config ops.json -version V -digest sha256:…` | releases a held update after a manual fix |

Example configuration: [`deploy/hardening/ops/ops.example.json`](../../deploy/hardening/ops/ops.example.json). Unknown fields are an error; paths must be absolute and clean; the SMTP password comes from a file, never from the configuration.

## 3. Capacity

The profile is [`deploy/hardening/capacity.conf`](../../deploy/hardening/capacity.conf). Memory and CPU per service come from the compose limits; the profile states only what compose does not: the system reserve, minimum cores and the extra during the canary, the shared-state services (Redis, Postgres, telemetry, device history and CSP, which the canary uses without copying, BK-U20), the size of one image version and how many stay on disk (N, N-1, N-2 and the canary), the final disk reserve and the per-kind quotas.

Installation arithmetic with the default profile:

| Resource | Needs | Made of |
|---|---|---|
| Memory | 7.5 GiB (11.5 GiB with Keycloak) | limits of the running version 4.25 GiB + canary limits without shared state (Redis, PostgreSQL, telemetry, device history, CSP) 1.25 GiB + system reserve 2 GiB |
| CPU | 3 cores | stack minimum 2 + 1 during the canary |
| Free disk | 73 GiB | images of 4 versions 6 GiB + data quotas 63 GiB + final reserve 4 GiB |

With active deception, which is on by default when it fits (BK-OP06), the arithmetic goes up to 4 cores, 8.5 GiB of memory (deception asks for 512 MiB, counted twice because of the canary) and 75 GiB of disk (its 2 GiB quota). Below the minimum in the table above, installation is refused. Between the minimum and the arithmetic with deception, the stack installs without it and the installer says what is missing to turn it on. The deception service (`possessio-deceive`) does not ship in the stack yet: until it does, `POSSESSIO_DECEIVE` only records the decision, turns nothing on, and the installer and `possessio-ops capacity` say so.

Before each canary the arithmetic changes: memory available now against the limits of only the services the release changes, plus the reserve; free disk against one image version, plus what each quota may still grow, plus the final reserve.

| ID | Rule |
|---|---|
| BK-OP01 | The installer (`install.sh check/apply`, `detect_capacity`) and `possessio-ops` read the same `capacity.conf` and the same compose limits and compute the same way, with the same messages. The installer test and the `go/ops/capacity` test check the same numbers. |
| BK-OP02 | When CPU, memory or disk is short for the stack, the quotas and a whole-stack canary, the installer refuses (blocking, no override) and says, per resource, how much there is, how much is needed, how much is missing and which terms make up the need. |
| BK-OP03 | Before starting a canary, the update guard recomputes for the services the release changes. When short, it defers the release, states the exact shortfall, audits and e-mails; nothing running changes. |
| BK-OP04 | Every round the agent recomputes a whole-stack canary and the console shows whether it fits; when it does not, a warning goes out before an update needs it. |
| BK-OP05 | The profile is parsed strictly: an unknown key, a repeated key, a number out of range, a minimum retention without a quota, or a kind with minimum retention in the give order is an error. |
| BK-OP06 | Active deception (`possessio-deceive`) is on by default when the host, beyond the stack and its canary, has its cores (`deceive_cpu_cores`), its memory (`deceive_mem_mib`, doubled because of the canary) and the disk for its quotas (`deceive_quotas`). The result goes to `host.env` as `POSSESSIO_DECEIVE=on` or `off` and to `--json` as `"deceive"`. |
| BK-OP07 | The installation minimum is the stack without deception. Below it, installation is refused (BK-OP02). Between the minimum and the arithmetic with deception, installation goes on with deception off, and the installer says, per resource, what is missing to turn it on. |
| BK-OP08 | `--deceive on` requires deception: without room, installation is refused with what is missing. `--deceive off` turns it off without the arithmetic. The default is `auto`. `possessio-ops capacity` answers the same way. |

## 4. Per-kind disk quotas

Kinds in the default profile: `trail` (audit and telemetry trail, minimum retention 400 days), `transactions` (gate decisions), `waf`, `logs`, `pcap`, `history` (device history, including the 24-hour window), `deceive` (deception vault), `collector`, `postgres` and `redis`. Each kind points to a directory in the agent configuration; a kind without a directory on this host (for example an external Postgres) is not rotated.

Rules, in the order they apply:

| ID | Rule |
|---|---|
| BK-OP10 | Each kind removes its oldest whole files until it fits its own quota. The newest file of a kind is never removed, since the component may be writing to it. |
| BK-OP11 | Quotas and minimum retentions live in `capacity.conf`; directories and name patterns in `ops.json`. A configured kind without a quota is an error at start. |
| BK-OP12 | For each kind the status carries usage and quota, file count, the oldest record still present (read from the first record, or the file date, marked as approximate), the daily write rate and how many days the quota holds at that rate. Below the kind's minimum (its minimum retention, or 7 days by default, adjustable per kind) the short-recording alarm fires. |
| BK-OP13 | The final disk reserve is never used by quotas. When free space drops below it, the disposable kinds give up their oldest files, in the profile order (`give_order`: pcap, logs, waf, collector, transactions, deceive, history), even below their own quota, until the reserve is back. |
| BK-OP14 | A kind with a minimum retention (the trail, 400 days) never loses a file younger than that, neither for its quota nor for the reserve. Over its quota it grows into the other kinds' unused share, with an alarm. After 400 days it rotates like the others. |
| BK-OP15 | If free space is still below the reserve after giving way, the agent creates the packet-capture pause file (the pcap writer stops while it exists) and raises critical alarms for retention at risk and reserve threatened. Capture resumes when free space exceeds the reserve by 10%, so it does not flap. |
| BK-OP16 | Only regular files directly inside the kind's directory count. Symbolic links and subdirectories are skipped; removal goes through an `os.Root` of the directory and re-checks that the name is still a regular file. |
| BK-OP17 | Every removal (by quota or by giving way), pause and resume goes to the agent's audit trail with kind, file and size. |
| BK-OP18 | Status and e-mails carry only sizes, dates, counts and kind names: nothing of record content. |

## 5. Update with health guard and automatic rollback

The path to the host is S-0012's: images signed with cosign by the CI identity, a release manifest signed per channel, the server only pulls and checks signature, identity and digest before downloading. The component that fetches and verifies hands the approved release to the guard by writing `offer.json` (version, digest and changed services) in the guard's directory. The guard decides the rest:

```mermaid
flowchart LR
    O["offer.json<br/>verified release"] --> A{"newer than current?<br/>not marked bad?<br/>none in progress?"}
    A -- no --> R["refused<br/>(audited, e-mailed)"]
    A -- yes --> C{"does the canary fit?<br/>(BK-OP03)"}
    C -- no --> D["deferred with the exact shortfall"]
    C -- yes --> S["canary 1 → 5 → 25 → 50 → 100 %"]
    S -- "health degraded" --> V["roll back now<br/>version marked bad"]
    S -- ok --> P["promoted"]
    P --> W{"48 h watch"}
    W -- "health degraded" --> V2["back to N-1<br/>(skips bad ones, then N-2)"]
    W -- ok --> E["stable"]
    V2 -- "no good version<br/>or rollback failed" --> H["held: critical alarm,<br/>waits for an operator"]
```

| ID | Rule |
|---|---|
| BK-OP30 | The guard only takes a release already verified through the signed channel, with a valid `sha256:` digest. It refuses a release not newer than the running one (anti-downgrade), one marked bad (by version or digest), and any offer while another update is in progress or held. |
| BK-OP31 | Traffic moves in stages (default 1, 5, 25, 50 and 100 %) with a minimum time per stage (default 30 min); at the end it promotes and watches for 48 hours before declaring stable. |
| BK-OP32 | Rollback is immediate when, on the canary side (or, while watching, on the promoted version), the protected application, the gate or the edge fail 3 probes in a row. It also rolls back when the probe error rate exceeds the reference by more than 2 points, or when p99 exceeds 1.5 times the reference plus 50 ms, with at least 20 samples. The reference is the side in service measured in the same window; while watching, the baseline recorded before the canary. Probes are the agent's own, through the real path, not metrics published by the version under test. |
| BK-OP33 | After promotion the rollback goes to N-1; if N-1 is marked bad, to N-2. With no good version kept, the guard is held, with a critical alarm, until an operator fixes it and releases it with `resume` (which refuses to declare a bad version as running). |
| BK-OP34 | The version that had to be rolled back is marked bad in `bad.json` (version, digest, reason, evidence, stage) and never installed again. The mark is reported by e-mail at once and recorded as reported. |
| BK-OP35 | The agent runs no program and does not talk to the container runtime: each switch (`canary`, `weight`, `promote`, `rollback`) becomes a request file (`request-SEQ.json`, with values already validated) in the switch directory, and the stack executor answers with `result-SEQ.json`. A refusal or no answer in time (default 10 min) is a failure. If the rollback fails, the guard is held with a critical alarm; it never tries anything else on its own. |
| BK-OP36 | Each decision (refusal, deferral, canary, stage, promotion, stable, rollback, mark, hold, release) goes to the audit trail. Rollback, mark, hold, refusal and deferral are e-mailed at once, outside the alarm rhythm. State and the bad list are written atomically with mode 0600. |

## 6. E-mail alerts and reports

| ID | Rule |
|---|---|
| BK-OP20 | Three modes: `starttls` (STARTTLS required before any command, port 587 or a relay that offers it), `tls` (SMTPS, port 465) and `plain-relay` (no TLS, accepted only for an internal relay: the name must resolve only to loopback or private addresses, and no password is allowed). The password comes from a file; a private CA can be given. |
| BK-OP21 | In `starttls` mode sending never falls back to clear text: without STARTTLS offered, it fails. The server certificate is checked (name and chain, TLS 1.2 or later). |
| BK-OP22 | One message per round, only when something started, got worse or ended; while an alarm stays, a reminder every 6 hours (adjustable). The subject names the server and the severity. |
| BK-OP23 | At most 12 messages per hour (adjustable). What the cap holds back is counted and carried, including what got resolved, in the next allowed message. |
| BK-OP24 | Alarm text cannot inject a header or a recipient: header values lose line breaks and the body is quoted-printable. Sender and recipients are checked at start. |
| BK-OP25 | Alarms: free disk (warning below 15 %, critical below 5 %), available memory (10 % and 5 %), load per core (0.9 and 1.5), p99 latency of protected applications (500 ms and 2 s), application, gate or edge down, probe failures, disk reserve threatened, pcap paused, minimum retention at risk, short recording time, quota exceeded by retention, update held, no room for the next canary, e-mail sending failing, and failure of any agent check. Thresholds adjustable in `ops.json`. |
| BK-OP26 | The status is written every round, partial when a check fails, so the console never shows an old status as current. |
| BK-OP27 | Daily report at the configured hour (UTC): health, alarms, latency, versions, bad versions, machine and, per kind, usage, quota, oldest record and days the quota holds. `report` sends it now; `mail-test` checks the path. |

## 7. Console

| ID | Rule |
|---|---|
| BK-OP40 | The console reads `ops-status.json` read-only (`-ops-status`), with a session. A missing, unreadable or more than 5 minutes old file is shown as such, never as current data. |
| BK-OP41 | Start is the screen after sign-in: environment health, p99 and p50 latency now, probe failures, running version, canary and stage, active alarms, free disk, available memory, load per core, the probe table and the e-mail sending state. |
| BK-OP42 | Storage: per kind, usage and quota, oldest record present, days the quota holds, rate, minimum retention and short-time or over-quota marks; final reserve and free space; paused-pcap notice. |
| BK-OP43 | Updates: running version, versions kept for rollback, phase, room for the next canary, bad versions with reason and whether reported, and recent decisions. |

## 8. Threats

| ID | Threat | Mitigation | Residual risk |
|---|---|---|---|
| ST-510 | Disk filled by logs, pcap or transactions hangs the protection | BK-OP10, OP13, OP15, alarms OP25 | low |
| ST-511 | Attacker generates volume to push the trail and erase evidence before 400 days | BK-OP14 (trail untouchable before its term), OP13 (disposable kinds give way), OP15 (pcap pauses, critical alarm) | accepted: with the disk really exhausted, new capture is lost, never trail within its term |
| ST-512 | Symbolic link in a data directory makes rotation remove a file outside it | BK-OP16 | low |
| ST-513 | A broken or malicious version is installed again after a rollback | BK-OP34, OP30 | low |
| ST-514 | Downgrade to an old vulnerable version | BK-OP30 (anti-downgrade), OP33 (only good N-1/N-2), BK-U42 | low |
| ST-515 | An update takes the protected application down unnoticed | BK-OP32, OP33, OP36 | low |
| ST-516 | The version under test forges its own metrics to pass the canary | BK-OP32: the agent's probes through the real path, not workload metrics (BK-U32) | medium: a version that only fails flows the probes do not exercise passes; probes should cover the critical routes |
| ST-517 | SMTP downgrade to clear text exposes alarms or the password | BK-OP20, OP21 | low |
| ST-518 | Alarm text injects a header or a recipient | BK-OP24 | low |
| ST-519 | A flood of e-mails from a flapping alarm hides what matters | BK-OP22, OP23 | low |
| ST-520 | E-mail stopped going out and nobody knows | BK-OP25 (sending-failing alarm), OP41 (state on the console) | low |
| ST-521 | The console shows an old or forged status as all normal | BK-OP26, OP40 (old status flagged); file 0600 of the same user | accepted: whoever writes to the agent's state directory controls what the console shows |
| ST-522 | Status or e-mail leaks record content or personal data | BK-OP18 | low |
| ST-523 | A small host hangs at the first canary | BK-OP02, OP03, OP04 | low |
| ST-524 | A local process writes `offer.json` with an unverified release | BK-OP30 checks shape, anti-downgrade and the bad list; the guard's directory is 0700 of the agent user | accepted: the signature is checked by whoever fetches the release (S-0012); the guard trusts that component |
| ST-525 | A compromised operations agent commands containers | BK-OP35: it only writes requests; the executor holds runtime access and validates each request | low |
| ST-526 | Active deception turned on in a host without room competes for memory and CPU with the gate and takes the legacy's protection down | BK-OP06, OP07: it only turns on with room for itself and its canary; without room, the stack installs without it | low |
| ST-1193 | After a rollback a service only the rejected version had keeps running, with its access to logs and secrets, outside any version in use | BK-OP60 | low: a failed removal is written in the executor's output and the container stays |

ST-527 to ST-529 stay reserved for this work.

The agent in the default installation (§12):

| ID | Threat | Mitigation | Residual risk |
|---|---|---|---|
| ST-1180 | The agent now runs on every host, close to root, and reads every data directory: whoever takes it over reads logs and the signed trail | BK-OP55: no network listener, only `CAP_DAC_READ_SEARCH`, IP sockets only, no devices, no privileged system calls, file system read-only except its own directories, 128 MiB; binary from the signed bundle; it reads names, sizes, dates and the time field of the first record | low |
| ST-1181 | A service switched on by an update deletes records the operator kept | BK-OP56: measures only; besides the configuration, the unit has no write access to the data | low |
| ST-1182 | The status directory gives the console more than the status: the key of the agent's audit trail or the update state | BK-OP55: separate directory, owned by root, with that single file; the state directory is 0700 and is not mounted | low |
| ST-1183 | The probe raises a false alarm on every installation (route in enforce, certificate of the operator, server that cannot reach its own public address), and the real one is ignored | BK-OP57: 401 and 403 with the gate's JSON body are the gate alive, any other refusal is down; direct mode probes the local edge trusting its certificate | medium: behind a CDN the probe depends on the public path, and an answer of the CDN itself can hide the origin; a probe without proof cannot tell a gate that refuses everyone, or an upstream behind a route in enforce that is down |
| ST-1184 | An update restarts the guard while it waits for the switch it asked for, and the rollback is lost | BK-OP58: with a request pending the restart waits for the next start | low |
| ST-1185 | Turning automatic updates on afterwards by running the installer again erased the secrets directory and the generated edge from `host.env`, and the stack came back without them | BK-OP59: its own command, which touches only its units and `ops.json`; BK-CD80: the installer keeps what is not its own, also its earlier login and signer choices; applying twice gives the same file | low |
| ST-1222 | While a component is being replaced, a request reaches the application without the WAF or the gate | BK-OP61, OP63, OP65: the filters stay fail-closed with one or two instances behind them, the maintenance answer comes from the first filter of the edge, and the second Envoy only gets connections with the same configuration loaded and the gate answering | low |
| ST-1223 | Two gates, or a gate and the next one, write the decision log together: broken chain, false tampering alarm, lost lines | BK-OP62 | low: more than 65,536 decisions waiting in memory are counted as dropped in the next line; a gate removed while still waiting leaves its lines in a file beside the log, which does not go to the SIEM |
| ST-1224 | The maintenance page stays up after an interrupted update, or someone who can write in the runtime directory (the gate) turns it on | BK-OP66: it leaves on every exit, after 10 minutes at most, and at the start of any `start.sh` | low: it only refuses, and the gate can already refuse every request |
| ST-1225 | The redirect to the second Envoy is left behind and the port points to a container that is gone | BK-OP66: the second Envoy keeps answering while the rule exists; both leave together, on every exit and at the next `start.sh`, unless the Envoy of the port is not ready: then both stay, with an alarm. Neither survives a reboot | low |
| ST-1226 | A new version that says it is ready but decides wrongly gets all the traffic in half a minute | BK-OP32, OP54: the guard's probes compare with the reference and roll back, now also without dropping traffic | medium: in Compose there is no 1, 5, 25 and 50 % stage under observation; the ramp only avoids a cold start |
| ST-1227 | Replacing Redis empties the memory of used proofs, and a proof captured seconds before is accepted once more | the page shortens nothing here; it needs the proof and the token captured, and the window ends with the age of the proof (`dpop.maxAgeSeconds`) | medium, the same as any Redis restart |
| ST-1292 | Restarting or updating the Docker of the server, by the system or by hand, stops the stack unit and removes every container: the applications go down until the images are checked again | BK-OP119: the unit wants the Docker and does not require it; `live-restore` keeps the containers | low: stopping the Docker for good leaves the containers running and unmanaged |
| ST-1294 | Updating by hand, by running the installer again, erases the configuration of the gate: the protected route goes back to monitor and accepts a request without proof, and the legitimate user is refused; or the old version comes back over the new one and nobody notices | BK-CD87, BK-CD88, BK-CD89: the configuration stays, and an apply does not loosen unasked; Docker is not restarted for nothing; a failure goes back and ends with an error. BK-OP123: the guard takes over the version installed by hand | low: a route added by hand goes away when its application leaves `apps.env`, with a warning |

## 9. Acceptance criteria

1. On a host with 6 GiB, 2 cores and 50 GiB free, `install.sh check` refuses and says: 1 core missing, 1.5 GiB of memory missing, 23 GiB of disk missing, with the terms (BK-OP02). With 16 GB, 4 cores and 200 GiB it passes with active deception on (BK-OP06). With 7.5 GiB it passes without deception and says 1 GiB are missing to turn it on; with `--deceive on` it refuses (BK-OP07, OP08).
2. A gate canary with full quotas fits; with empty quotas and little disk it is deferred with the exact shortfall (BK-OP03).
3. A trail of 3 segments up to 399 days old, over its quota and with the disk below the reserve, stays whole; pcap and logs give way; with nothing left to give, pcap pauses and the critical alarm fires; with 10% headroom it resumes (BK-OP13..OP15).
4. A symbolic link in a kind's directory does not get its target removed (BK-OP16).
5. The protected application failing 3 probes on the canary causes a rollback, marks the version bad, and the same version offered again is refused, also after the agent restarts (BK-OP32, OP34).
6. While watching, the edge not answering goes back to N-1; with N-1 bad, to N-2; with none, the guard is held until `resume` (BK-OP33).
7. STARTTLS not offered by the server sends nothing; an untrusted certificate fails; `plain-relay` to a public address is refused (BK-OP21, OP20).
8. The console shows Start after sign-in and flags the status as old when it is more than 5 minutes old (BK-OP40, OP41).

## 10. Still to do

- Stages with a fixed share under observation (1, 5, 25 and 50 %) in Compose. Today the replacement is side by side with a 20 s ramp (§13), and the guard judges at 100 %.
- Rotation by quota in the default installation: the agent there only measures (BK-OP56).
- Probes of the gate and of the edge on their own; today one probe per application crosses both.

## 11. Release fetch and switch executor (`deploy/container/update.sh`)

| ID | Rule |
|---|---|
| BK-OP50 | `update.sh fetch` (systemd timer, every 6 h with random delay) finds the newest release through the channel's `/releases/latest` redirect (`POSSESSIO_UPDATE_REPO`, the public repository by default), HTTPS only, no API and no token. A version equal to or older than the running one is not offered. |
| BK-OP51 | The bundle is stored and offered only after `cosign verify-blob` checks the signature: keyless with the release workflow identity (the same regex as the entry command) or, on isolated networks and in the rehearsal, a pinned key (`POSSESSIO_UPDATE_KEY`). Then it checks the tar layout, the inner `SHA256SUMS` and that `POSSESSIO_VERSION` equals the tag. Any failure stores nothing and offers nothing. |
| BK-OP52 | The approved version goes to `/opt/possessio/<version>` with `.release-digest` (SHA-256 of the signed bundle); the offer to the guard is `offer.json` with version and that digest, written atomically, 0600, owned by the guard directory's owner. |
| BK-OP53 | `update.sh exec` (systemd path on the switch directory) serves the guard's requests. In-place strategy: `canary` points `current` at the new version and starts it with its own `start.sh` (which only starts signed and attested images); if it fails, it restores the link, starts the previous one and answers failure. `rollback` does the same for the requested version. It only switches to a stored version with the checked digest; `weight` only accepts 100 %. |
| BK-OP54 | With `update.strategy: in-place` the guard uses a single 100 % stage and judges the new version on the stable-side probes against the reference measured before the switch; a rollback during the canary really switches the stack back. |
| BK-OP60 | After going back to a version (rollback, or a new version that did not start), the executor stops and removes the containers the other version created for services this one does not declare. It decides by the Compose labels: the container was created from the other version's folder and no compose file of the version that stays declares its service. Data directories are not touched. It is not `--remove-orphans`: the project name is the folder's, `compose`, and the option would take containers of any other stack on the host with the same name. |
| BK-OP113 | After answering, `exec` waits for the guard to read the answer (at most 10 s) before it ends: the systemd path unit fires while the switch directory is not empty, and ending at once would fire it several times a second until systemd stopped serving it, leaving the next request, perhaps a rollback, without an executor. The unit has no start limit, an update refreshes it, and a path stopped for that reason is started again. When the version brought a new guard, it is restarted once the answer is read, with no request pending. |
| BK-OP122 | The search offers again a version already verified and kept that is not running, is not bad and has no offer pending, while the guard is `idle`: an offer refused because another update was in progress, or lost, is not forgotten. |
| BK-OP123 | When the running version is newer than the one the guard knows, because it was installed by hand, the search offers the running version itself to the guard. In the next maintenance window, with nothing to replace, the guard observes it and answers for it, with the earlier one as the way back. |

End-to-end rehearsal without publishing anything: `deploy/container/test/update.e2e.sh` (local HTTPS fake GitHub, `bundle.sh` packages signed with a test key, real `update.sh` and `possessio-ops`): N → N+1 on its own, signature from another key refused, tampered package refused, a version that takes the application down rolls back on its own and is marked bad, the same version offered again is refused, an older version is not offered.
- The pcap writer does not exist in the stack yet; when it does, it must honour the pause file.

## 12. Default installation (BK-OP55 to BK-OP59)

The agent runs on the host, not in the stack: it has to say that the stack is down, and it takes nothing from the memory of the containers. `units.sh` installs it on every start, so a host that only updates gets it too.

| ID | Rule |
|---|---|
| BK-OP55 | `units.sh` copies `possessio-ops` from the signed bundle, writes `ops.json` and the `possessio-ops` unit, and starts it, with or without automatic updates. The unit reads the data directories with `CAP_DAC_READ_SEARCH` alone and writes only to its own directories (the update directory only once the guard is on). It runs with uid root because the state and switch directories are root's and the executor trusts them for that; besides reading it holds no root power: IP sockets only (no local socket), no devices, `@system-service` system calls without `@privileged` and `@resources`, kernel, clock and hostname protected. The console mounts read-only a directory with nothing but the status copy (0640, group of the console): `${POSSESSIO_DATA_DIR}/ops`, with the data directory taken as the Compose takes it (environment, then `host.env` or `POSSESSIO_HOST_ENV`; only a clean absolute path). The unit's `-status-dir` and `ReadWritePaths` and the measured kinds and `data_dir` of a new `ops.json` use that same directory. It needs systemd and `install.sh apply --systemd`; without them, or with `POSSESSIO_OPS=off` in `host.env`, the stack starts and the screens say how to turn it on. |
| BK-OP56 | In the installer's `ops.json`, `measure_only` is on: each kind is measured and alarmed, none is removed. Each log already rotates by logrotate or by its own service. |
| BK-OP57 | One probe per application of `apps.env`. With visitors arriving directly, it goes to `127.0.0.1:8443` with the application's name and trusts only the edge's certificate, read at each probe; behind a CDN or proxy, where the edge refuses anyone else, it takes the public path. 401 and 403 count as alive only with the gate's JSON body (`{"error":"<code>"}`): they are the gate refusing a request without proof. A bare 401/403, the WAF's or the edge's plain-text refusal, a 5xx, a refused connection or a timeout count as down. The probe is a `GET /` per minute with the agent `possessio-ops-probe`, and it appears in the gate's log. |
| BK-OP58 | An existing `ops.json` stays the operator's: only the probe line and the empty kinds that the installer wrote are refreshed. A new binary or configuration restarts the agent, never with a switch request pending. |
| BK-OP59 | `sudo /opt/possessio/current/deploy/container/units.sh auto-update` turns automatic updates on in an existing installation: signed fetch, executor and guard. Without the guard (no `possessio-ops` in the bundle, or `POSSESSIO_OPS=off`) it refuses and writes no unit. The Updates screen shows the running version and this command while they are off. To turn them off: `sudo systemctl disable --now possessio-update-fetch.timer`. |
| BK-OP112 | Before writing any unit, `units.sh` makes sure that group and account 65532 exist on the server, and creates `possessio-svc` (system, no password, no shell, no home) when they do not: systemd refuses a unit whose `User=` or `Group=` is unknown, even as a number, and the agent, the guard and the log copies would restart forever. A number already in use under another name is kept as it is. If it cannot create them it stops, with the command to run. Units that were failing for this reason start at once, also on an update. |

Checked with the real binary in a container with only that capability, over directories of another owner, and in the update rehearsal. Not checked: the unit under a real systemd, and the probe through a Docker port with `userland-proxy` off.

## 13. Replacing a component without dropping traffic (BK-OP61 to BK-OP68)

`start.sh` replaces what changed with the stack up (`deploy/hardening/compose/rollover.sh`). It serves the automatic update, the rollback, `apps.sh apply` and a run by hand alike. `POSSESSIO_ROLLOVER=off` in `host.env` goes back to replacing in place.

| Component | How | What the visitor sees |
|---|---|---|
| gate, WAF, browser policy | the new one starts beside the old one, traffic moves gradually, the old one leaves | nothing |
| Envoy | a second Envoy takes the new connections while the container of the port is recreated | nothing |
| Redis, PostgreSQL, Keycloak, device enrollment, relays | one instance only: replaced in place | the maintenance page, for seconds |
| console, collector, telemetry, history | outside the request path | nothing |

| ID | Rule |
|---|---|
| BK-OP61 | On SIGTERM the gate, the WAF and `possessio-csp` say they are leaving (gRPC health `NOT_SERVING`, `/readyz` and `/healthz` 503), go on answering for 6 s, end what they have in hand (5 s at most), write what is queued and only then stop. Side by side is only used when both containers carry the label `possessio.handover`, the running one is healthy and the Envoy in use knows how to choose between two. A gate with the passkey registry in a file (`reonboard`) is never run twice at the same time. |
| BK-OP62 | One gate at a time writes the decision log and the history feed, held by an exclusive lock beside the file. The one that arrives keeps its lines in memory, opens the file when the other leaves and continues the same chain. A lock nobody gives up in 5 minutes raises an alarm and the gate writes anyway. |
| BK-OP63 | The maintenance answer is given by the first HTTP filter of the edge, before the limits, the WAF and the gate: 503, `Retry-After: 10`, `no-store`; a page in English, Portuguese and Spanish for whoever accepts HTML, JSON (`unavailable.MAINTENANCE`) for the others. It is turned on by a runtime key that only the host writes, `possessio.maintenance.percent`; any other state is off. With it on, no request reaches the application. |
| BK-OP64 | The edge checks the health of the gate, the WAF and `possessio-csp` every second and only sends requests to who is ready. A new instance stays out of the count, panic included, until it passes its first check; then it starts with 5 % of its share and reaches the whole in 20 s. `/readyz` only comes up once the port of the filter is open and its certificate loaded. With a single instance, failing the check changes nothing: the filters go on calling it and go on failing closed. |
| BK-OP65 | The second Envoy starts from the same service (image, profiles, networks), without a published port. With it answering and the gate healthy for it, a marked iptables rule sends the new connections of port 8443 to it; the open ones stay where they are. The first one is asked to close its connections as answers end, the container of the port is recreated, the rule leaves and the second one drains and leaves. Blocks by fail2ban keep applying. It needs root, Docker with iptables and `nsenter`; without them (Podman, Docker with nftables) the Envoy is recreated in place, with the port closed for about a second. Connections over IPv6 or from the host itself through `localhost` also see that second, because they enter through Docker's own proxy. |
| BK-OP66 | The new one that does not get ready, fails once while it is watched or is not yet picked by the Envoy of the port is removed and the old one stays, untouched; `start.sh` fails and the executor goes back (BK-OP53). The same when `start.sh` dies in the middle (systemd timeout, Ctrl-C): its exit removes the new one. Page, redirect and second Envoy are cleared on every exit and at the start of the next run, except when the Envoy of the port is not ready: the redirect and the second Envoy, which passed the check, then stay with an alarm, or the port would close. The page also leaves by itself after 10 minutes. |
| BK-OP67 | When something in the request path has to be replaced in place, everything that changed is replaced at once under the page, which leaves only after the registry is ready. An Envoy that does not know the page yet has no page: the replacement is as it was before. Right after a new edge, the one that the running Envoy read is what counts. The device enrollment and the jail are outside the path of the applications: they are replaced at the end, without the page, and refuse during those seconds. |
| BK-OP68 | An edge generated by a version without the page is generated again from the same answers (`apps.sh refresh`) and enters with the replacement of the Envoy. If that fails, the edge in use stays. |
| BK-OP125 | Two gates never answer side by side with different rules. `possessio-gate.json` is mounted as a single file, so a running gate keeps reading the file that existed when it started, even after the file is replaced. When the file was written at or after the running gate's start (or either time cannot be read), the gate is replaced in place, under the maintenance page, instead of side by side. `apps.sh apply` does not rewrite an identical `possessio-gate.json`, so a repeated apply still replaces the gate side by side. |
| BK-OP119 | Stopping or restarting the Docker does not stop the stack: `possessio-stack.service` starts after it (`Wants=` and `After=`) but does not depend on it (`Requires=`), which would run `start.sh --down` before the Docker stops and remove the containers that `live-restore` keeps running. An installation with the old unit has it corrected at the next start. |

The rollover is measured with real containers and continuous traffic by `deploy/hardening/test/rollover.real.sh` (root and Docker; not in CI). One run, 60 requests per second from another network and from the host, HTTP/1.1 and HTTP/2, reused and new connections:

| Replaced | Requests | Answered as usual | Maintenance page | No answer or refused |
|---|---|---|---|---|
| gate, side by side | 2,340 | 2,340 | 0 | 0 |
| WAF, side by side | 2,340 | 2,340 | 0 | 0 |
| Envoy, side by side, with 3 s requests in progress | 864 | 864 | 0 | 0 |
| gate that does not start | 623 | 623 | 0 | 0 |
| Redis | 1,002 | 165 | 837 (8 s) | 0 |
| gate, in place (for comparison) | 749 | 732 | 0 | 17 |
| Envoy, in place (for comparison) | 414 | 381 | 0 | 33 |

The gate ran with the laboratory profile (memory instead of Redis and PostgreSQL) and without AppArmor; the edge, the WAF, seccomp and mTLS are the production ones.
