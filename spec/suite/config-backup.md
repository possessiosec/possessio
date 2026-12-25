# Backup (`BK-BKP`)

**English** · [Português (Brasil)](config-backup.pt-BR.md)

Decision: [S-0072](adr/S-0072-config-backup.md). Code: `go/backup`, `go/cmd/possessio-ops/backup.go`, `go/console/backup.go`, `deploy/container/backup.sh`. Tests: `go/backup/backup_test.go`, `go/backup/data_test.go`, `go/cmd/possessio-ops/backup_test.go`, `go/console/backup_test.go`, `deploy/container/test/backup.test.sh`.

## 1. What it is for

Losing the server means redoing applications, modes, certificates, console operators and passkeys by hand, and asking every user to enrol the device again, with the protected applications exposed or down meanwhile. The server makes encrypted copies of the configuration, the database, the local Vault, the audit trail and the logs by itself, without stopping anything, and restores one with one command.

It is **not** an image of the machine. The memory of Redis stays out: it holds short-lived sessions and anti-replay marks that any restart already clears, and putting old ones back would revive ended sessions. The containers' output kept in the system journal and the recordings of remote support stay out too.

## 2. What goes in

| Part | Folder | Left out |
|---|---|---|
| `config` | `/etc/possessio` | `backup/` (the server's half of the keys), `seccomp/` (comes with the release) |
| `console` | `<data>/console` | `audit/` (an older trail over a newer one would erase evidence), `sessions.json` (a restore must not sign anyone in) |
| `install` | `/var/lib/possessio-install` | nothing |
| `vault` | `<data>/vault` (sealed storage and unseal key) | the Vault's own logs and temporary files |
| `db` | a dump of every PostgreSQL database and its roles: enrolled devices, revocations and server-side sessions | nothing |

The audit trail (`console/audit`, the gate's decision log) and the logs (WAF events, sensor events) grow without end, so they go in separate files, `possessio-audit-*.pbk` and `possessio-logs-*.pbk`, that hold only what is new since the last run.

## 3. Rules

| Rule | Text |
| --- | --- |
| BK-BKP01 | A copy holds the parts of §2 with owner, mode and SHA-256 of every file. A file that changes while being read is read again. Limits: 10,000 entries, 32 MiB per file, 256 MiB for the database, 384 MiB in all, database included; past the total the run fails, it does not cut. |
| BK-BKP02 | Links, devices and sockets are not followed or copied; they, files that are too large and unreadable files are listed as left out in the status and on the screen. |
| BK-BKP03 | Every copy is encrypted with HPKE (MLKEM768-X25519, HKDF-SHA256, AES-256-GCM) to a recovery public key. The server keeps only the public half and cannot open its own copies. The clear header holds date, suite version, reason, counts and key id: no host name, address or file name. |
| BK-BKP04 | Every copy is signed by the server with the composite ML-DSA-65 + Ed25519 key over the whole file. The recovery key carries the fingerprint of that signing key, so verification needs nothing from the server. A changed, cut or extended file, or one signed by another key, is refused before anything is opened. |
| BK-BKP05 | A run every hour copies when the configuration changed or 24 hours (configurable, 1 to 168) passed since the last copy. A console sign-in (counter and last use of a passkey) is not a change. |
| BK-BKP06 | Retention: the newest 24 always, the last of each day for 30 days, the last of each month for 12 months. The newest ones stay whatever their date, so a wrong clock never empties the folder. |
| BK-BKP07 | Old copies are removed only after a run that ended well. A run that fails writes the reason in `status.json` and keeps every copy; the next good run clears it. |
| BK-BKP08 | `init` leaves the recovery key in `/root/possessio-recovery.key` (0400). `key-saved` deletes it only when the operator gives the same key back. While it is on the server, the status, the screen and the command say so. |
| BK-BKP09 | Optional second folder: receives every copy with the same retention. A folder on the same disk as the first one is refused, which also catches a volume that is not mounted. |
| BK-BKP10 | A restore first shows a plan: what is created, changed, kept and what exists only here. Files outside the copy stay. Files are written beside their place and renamed only after all of them are on disk. |
| BK-BKP11 | A copy, even with a valid signature, cannot write outside the known parts: absolute paths, `..`, repeated names, links, unknown parts and wrong hashes are refused. |
| BK-BKP12 | A copy of another suite version is refused unless asked for (`--other-version`). On another machine, `host.env` of the machine stays. Database passwords, the Vault token and the gate's public key already in use here also stay. The passwords come from the copy when the database is restored with them (BK-BKP23); the token and the public key are issued again when the stack starts. |
| BK-BKP13 | `install.sh apply --systemd` creates `/srv/possessio/backup` (0750, root and the console's group) and, when the package carries `possessio-ops`, the keys and `possessio-backup.timer`. `backup.sh enable` and `disable` do it by hand; `disable` keeps the copies. The unit has no network, no new privileges and a read-only system. |
| BK-BKP14 | The timer never creates keys: without them it fails and the console warns. A key nobody was told about would produce copies nobody can open. |
| BK-BKP15 | `backup.sh settings` changes interval, retention and second folder in `/etc/possessio/backup.env`, runs once with them and puts the previous file back if they are refused. At least 3 recent copies always stay. |
| BK-BKP16 | `backup.sh restore`: plan, question, copy of the current state, stop the stack, write, start the stack. Nothing is written if the copy of the current state fails or the stack does not stop. The stack stops even when the certificates are gone. Restoring the copy made just before undoes the restore. When the internal CA changes, the local Vault gets a new certificate. |
| BK-BKP17 | `backup.sh new-key` replaces the keys. Older copies open only with the older key, and each copy names its key. It is refused while the previous recovery key is still on the server. |
| BK-BKP18 | `backup.sh` uses the `possessio-ops` of its own package, covered by the package's signature, and refuses one that has no backup. An update keeps the binary beside the new version. |
| BK-BKP19 | The console shows situation, last copy, schedule, second folder, what is in and out, the list of copies and the commands. It reads the folder of copies read-only, has no key that opens them and changes nothing on the server. |
| BK-BKP20 | Every console screen shows a notice when there is no copy, the last run failed, the hourly run stopped for more than 3 hours, the second folder is not receiving, the recovery key is still on the server, or the status cannot be read. |
| BK-BKP21 | Only an administrator downloads a copy, by a name the backup itself gives. The audit trail records operator, name, size and SHA-256 before the bytes leave. |
| BK-BKP22 | The local Vault and the database go in the same copy as the configuration, because passwords and keys must match. The dump is made inside the database container over its local socket, with no password on a command line or in a file. A change in the database or in the Vault makes a copy at the next hourly run. |
| BK-BKP23 | On the same server a restore keeps the database and the Vault in use, and brings them back only with `--with-data`, because older data undoes enrolments and revocations. On another server they come back unless `--without-data`. When the database is restored, its roles, their passwords and the password files all come from the copy, and what was created after the copy leaves. The restore is one operation: everything is written next to its place first, each database loads in its own transaction, the passwords change last and the files take their places at the end. If any step fails, the ones before it are undone, and roles that only the copy had are dropped. A marker (`.restore-half` in the configuration folder) is written before the load and removed on success or on a complete undo; while it exists `start.sh` starts nothing but the database, so a crash or power loss in the middle cannot bring the stack up with database and passwords from different copies. If the undo fails too, the command says so and the stack stays stopped; repeating the command finishes the restore. A database with no rows on the same server, as after a lost volume, does not come back by itself: the plan warns and prints the exact `--with-data` command, and the Vault in use stays. A server without a machine id counts as the same server. |
| BK-BKP24 | The Vault folder is restored as a whole, and what exists only here is removed: mixed storage does not open. A Vault folder that is gone comes back even without `--with-data`. |
| BK-BKP25 | A database that does not answer, or that does not fit in a copy, never stops the copy of the configuration: the copy is made without it, the part is marked with the reason, the command ends with code 3 and the console warns. A restore that loads the database refuses to start if the current one cannot be copied first, even when the part is turned off, or if the disk has no room for it. |
| BK-BKP26 | The trail and the logs go in incremental encrypted and signed segments, following rotation, of at most 64 MiB. A segment is never rewritten. |
| BK-BKP27 | `backup.sh logs` joins the segments in a new, empty folder and reports gaps, refused files and files of another key. It never writes over the trail in use. |
| BK-BKP28 | Segments are kept by days, and logs also by space; only logs are removed for space. A run removes at most 48 segments of each kind, so a wrong clock does not empty the folder at once. Nothing is written when less than 512 MiB would be left on the disk, and the console says so. |
| BK-BKP29 | Each part has a switch (`DATABASE`, `VAULT`, `AUDIT`, `LOGS`), all on by default. The audit trail is kept for 400 days (400 to 3650: the copy never keeps less than the trail itself), logs for 30 days (1 to 3650) and 2048 MB (64 to 1048576). A part that is off appears as off in the console. A command waits up to 2 minutes for a copy in progress. The hourly run is limited to 2 GiB of memory. |
| BK-BKP30 | The keys are created during the installation, with or without systemd, before any configuration exists, and the wizard does not go on without them. On a terminal the wizard shows the recovery key, never in its log, and deletes it from the server once the operator pastes it back. |

## 4. Commands

| Command (`sudo deploy/container/backup.sh …`) | What it does |
|---|---|
| `run` | copy now |
| `status` | situation, list and next run |
| `key-saved` | proves the recovery key is stored elsewhere and deletes it here |
| `settings COPY_DIR=/mnt/backup` | second folder; also `EVERY_HOURS`, `KEEP_RECENT`, `KEEP_DAILY`, `KEEP_MONTHLY`, `DATABASE`, `VAULT`, `AUDIT`, `LOGS`, `AUDIT_DAYS`, `LOGS_DAYS`, `LOGS_MAX_MB` |
| `verify KEY COPY` | checks signature, key and content, writes nothing |
| `logs KEY NEW_FOLDER [audit\|logs]` | joins the copied trail and logs in a new folder |
| `restore KEY COPY [--with-data\|--without-data]` | restores, with the plan first |
| `new-key`, `enable`, `disable` | key replacement and timer |

## 5. Threats

| ID | Threat | Mitigation | Rules |
| --- | --- | --- | --- |
| ST-1130 | A copy that leaks (second folder, download, stolen disk) gives away certificates, keys and passwords of the suite | Encrypted to a key that is not on the server; the clear header names nothing. On the server a copy is 0640, root and the console's group, in a 0750 folder, so the console can offer the download (BK-BKP21): the group reads ciphertext only. The mirror in the second folder is 0600 | BK-BKP03 |
| ST-1131 | Someone who writes to the copies changes one, or makes one with the public key, to plant configuration at the next restore | Composite signature over the whole file; the signer is pinned in the recovery key. **Residual:** root on the server signs what it wants from then on; copies made earlier and kept outside stay good | BK-BKP04 |
| ST-1132 | A crafted copy writes outside the configuration during a restore | Relative paths inside the known parts only; confined root; hashes checked before any write | BK-BKP11 |
| ST-1133 | A taken-over console plants a link in its folder so the root run copies another file of the server | Links are not followed; the folder is opened confined | BK-BKP02 |
| ST-1134 | The recovery key stays on the server: an intruder opens every copy, or the server is lost with it and none opens | Notice on every screen until the operator gives the key back; deleted only then | BK-BKP08, BK-BKP14 |
| ST-1135 | A wrong clock, a full disk or repeated failures make rotation delete the good copies | The newest always stay; rotation only after a good run; limits on the settings | BK-BKP06, BK-BKP07, BK-BKP15 |
| ST-1136 | The second folder is an unmounted share: copies go to the same disk and are lost with the server | A folder on the same disk is refused and shown | BK-BKP09 |
| ST-1137 | A restore leaves the protection broken or down | Plan and question; copy of the current state first; stack stopped before writing; files that belong to data outside the copy stay; undone by restoring the copy made just before; database, passwords and files change together or not at all, and the stack does not start with a mismatched pair. **Residual:** a power loss in the seconds of the swap leaves the restore halfway; repeating the command finishes it | BK-BKP10, BK-BKP12, BK-BKP16, BK-BKP23 |
| ST-1138 | After an update the timer runs an older or missing program and copies stop without anyone noticing | The program comes from the package in use; the console warns after 3 hours without a run | BK-BKP18, BK-BKP20 |
| ST-1139 | A taken-over operator account downloads copies, or asks for another file of the server | Administrator only; names in the backup's own format, regular files only; trail line with the hash before the bytes; the content stays encrypted | BK-BKP21 |
| ST-1140 | Restoring an old database brings a revoked device back, or erases devices enrolled later | On the same server the database and the Vault stay unless asked for, and the plan says what is loaded; the current state is copied first. **Residual:** on a new server the revocations made after the copy are lost and must be redone | BK-BKP23, BK-BKP24 |
| ST-1141 | The database stops being copied and nobody notices, or its failure also stops the copy of the configuration | The rest is copied anyway; the part shows its error, with a notice on every console screen | BK-BKP22, BK-BKP25 |
| ST-1142 | Whoever took the server removes or alters pieces of the copied trail, or a restore erases the evidence in use | Each segment is signed and numbered; the join reports gaps and refuses altered files; it writes only to a new folder. **Residual:** root on the server can remove segments kept only there; the second folder is what survives | BK-BKP26, BK-BKP27 |
| ST-1143 | A flood of attacks grows the logs until the disk is full and the copies or the database stop | Space limit for logs; free space is checked before writing | BK-BKP28, BK-BKP29 |
| ST-1144 | A clock far in the future makes the retention erase the whole trail | At most 48 segments of each kind leave per run | BK-BKP28 |

Not covered: an intruder with root deletes the copies on the server and in a folder mounted on it. Keep a downloaded copy, or a second folder whose own system keeps versions, out of the server's reach.
