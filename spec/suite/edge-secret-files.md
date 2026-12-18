# Fake sensitive files: a request for `.git`, `.env`, a dump or a backup lands in the cage (`BK-TRAP13..TRAP20`, `BK-TRAP22..TRAP23`)

**English** · [Português (Brasil)](edge-secret-files.pt-BR.md)

> Draft 0.1.0 · implemented on branch `feat/atoleiro-arquivos` (on top of `feat/isca-subdominio`). Decision: [S-0066](adr/S-0066-edge-trap.md). Builds on [edge-trap.md](edge-trap.md) (decoy subdomain, same cage), [deceive.md](deceive.md) (S-0013) and [attack-cost.md](attack-cost.md) (labyrinth and tarpit, S-0036/S-0056).

## 1. Why

A request for `/.git/config`, `/.env`, `/backup.zip`, `/dump.sql` or an SSH key is never from a legitimate visitor: no page, app or API points at those paths. Whoever asks is hunting for a leftover secret. The deception zone's tarpit already drips slowly and has a cap, but these requests reached the real application, and a lone scan is blocked as noise, not caged.

Instead of refusing, the edge sends these paths to the same cage as the decoy subdomain, **before the WAF, the gate and the application**, and the cage serves what the hunter expects to find, only fake, slow and marked:

- a `.git` repository that dumping tools (git-dumper and the like) really rebuild, with a `.env` that "leaked" in an old commit and was deleted later, so the hunter digs the history;
- `.env`, `wp-config`, cloud credentials (`.aws/credentials`, `.npmrc`, `.git-credentials`, `.pgpass`), `.htpasswd` and an SSH key that look real;
- a `.sql` dump (and `.sql.gz`) and a `.zip` or `.tar.gz` backup with the dump and the `.env` inside.

Every credential is a traceable decoy: it starts with a token only the install's deception key recognizes, attributed to the session that received it. If the fake key is used later, the cage names the session.

On top of that, the first rows of the fake dump carry a real PBKDF2 `password_hash` of a password shaped as "common wordlist word + per-session digit suffix": a wordlist plus a digit mask cracks it, but the recovered text is unique per attacker. Whoever spends the hours to crack it and comes back using that password against the real application identifies themselves — the recovered plaintext maps straight to the session that received the dump. The cracking time (hours, say) is only approximate: it depends on the attacker's hardware and wordlist, so it is not a guarantee.

**Not a bomb.** A file built to fill the disk of whoever extracts it, or an endless recursive zip, damages the equipment of whoever decompresses (including a researcher, a crawler or a shared IP), is hard to undo and carries legal exposure — and it knocks the robot down and releases it, the opposite of holding it. So a compressed body (`.gz`, `.zip`) is about the size of its content, within a cap. A transport-only bomb (a compressed response with a hard cap that inflates only in the memory of a client that chooses to decompress) would be off by default and is the product owner's call.

## 2. Components

| Part | Where | What it does |
| --- | --- | --- |
| `go/deceive/zone` (`secrets.go`) | library | Classifies the path, builds the fake `.git` (objects, index, refs, logs), `.env`, dumps, backups, cloud, SSH, `.htpasswd`; a canary in every credential; `UsedCanary` for reuse. |
| `possessio-trap` | `go/cmd/possessio-trap` | Enables the fake files in the cage (`EnableSecrets`), with the same canary mint as the tactics. |
| `apps.sh` | `deploy/container/apps.sh` | `POSSESSIO_EDGE_SECRET_FILES` in apps.env: the sensitive-file route on each application virtual host and, in `jail`, the cage cluster and `POSSESSIO_TRAP=on`. |

## 3. Rules

| ID | Rule |
| --- | --- |
| BK-TRAP13 | The sensitive paths are a single expression (RE2, whole path without query): version-control directories (`.git`, `.svn`, `.hg`, `.bzr`), `.env` and variants, `.aws/*` and `.ssh/*`, `id_rsa`/`id_ed25519`-style keys, `.htpasswd`, `.git-credentials`, `.npmrc`, `.pgpass`, `.DS_Store`, PHP config copies (`wp-config.php.bak`, `config.php~`...) and backups/dumps with a common name (`backup.zip`, `www.tar.gz`, `db.sql`, any root `*.sql`/`*.sql.gz`). `POSSESSIO_EDGE_SECRET_FILES=off` (default) \| `jail` (to the cage) \| `notfound` (the edge's own 404). |
| BK-TRAP14 | The session's fake `.git` is rebuildable by a real git client: `HEAD`, `config` (with `remote origin`), `description`, `index` (version 2), `packed-refs`, `info/refs`, `logs/HEAD`, `refs/heads/main` and loose objects (blob, tree, commit) zlib-compressed with the right SHA-1 id. Four commits; the second brings a `.env` with the credentials and the third removes it (the classic leak, visible only in history). `git fsck` passes. |
| BK-TRAP15 | `.env`, `wp-config`, cloud, `.htpasswd`, SSH key, `.sql`(`.gz`) dump and `.zip`/`.tar`(`.gz`) backup look real and open for real (the zip and the tar extract), but nothing is real: values from the reserved ranges (`BK-Z25`), with the "world" (project, fake `.internal` domain, people, database) seeded by the session — the same session sees the same world, another session another. No real host, address or secret. |
| BK-TRAP16 | The path expression is the same in Go (`SecretPathPattern`) and in `apps.sh` (`SECRET_RE`), checked byte for byte by a test: one place decides what a sensitive path is. |
| BK-TRAP17 | Each file waits a little (0.8 to 4 s, varied per file), drips slowly (384 bytes/s by default) and has a body cap (the least of the byte cap, what fits in the maximum drip time, and what remains of the session's character budget). At most 300 files per session; beyond that, "not found". The per-source and total caps are the zone's capacity and admission, as in the rest of the tarpit. |
| BK-TRAP18 | Every fake credential (password, key, token) is a zone canary, attributable to the session that received it. `UsedCanary` looks for the canary in headers (`Authorization`, `Cookie`, `X-Api-Key`...) and in the query, even after a format prefix (`npm_`, `base64:`), and returns the session. The request indicator reads `secret_file:<kind>`. |
| BK-TRAP19 | The edge diverts the sensitive path ahead of each application's routes (after the cheap L7 refusals), with `ext_proc` and `ext_authz` disabled on that route: it never reaches the WAF, the gate or the application. In `jail` it goes to the `possessio_trap` cluster (the decoy's), with the address rewritten in `possessio-trap-client`; in `notfound` the edge answers 404. Checked by `envoy --mode validate` and by `check-edge-tls`. |
| BK-TRAP20 | No recursive bomb and nothing built to fill the disk of whoever fetches the file (harm to a third party, legal exposure, knocks down instead of holding). A compressed-file body (`.gz`, `.zip`) is about the size of its content, within the cap. |
| BK-TRAP22 | Transport-only compression bomb (owner-approved): a `Content-Encoding: gzip` response whose few-KiB body inflates to a fixed cap (default 8 MiB, 1 to 64 MiB) **only in the memory** of a client that decompresses gzip by itself. It is not recursive (one gzip pass, a fixed byte cap), writes nothing to disk and vanishes when the attacker's process closes; a client with a decompression cap stops at its own cap. Only for a session already in the cage and only when the client advertised gzip; **off by default** (`POSSESSIO_DECEIVE_SQUEEZE_MIB`, 0 = off). The compressed body is computed once and constant (~a few KiB per response for us); the per-source and total caps are the zone's capacity. |
| BK-TRAP23 | The first `CrackRows` rows (default 2) of the fake dump carry a real PBKDF2-SHA256 `password_hash` in Django format (`pbkdf2_sha256$it$salt$b64`, `CrackIterations` default 600000, per-row deterministic salt) of a password that is a common wordlist word (`crackWords`) plus a per-session numeric suffix (`CrackSuffixDigits` default 7, about 3.2·10^8 candidates with the word list): crackable by wordlist + digit mask, but unique per attacker. The plaintext served is kept in a bounded ledger (text → session, at most 200 000 entries) persisted in the trap's state directory (`crack-ledger.jsonl`, 0600), reloaded and compacted on start, so a password cracked hours later still points to its session after a restart; entries expire after `-crack-ttl` (`POSSESSIO_DECEIVE_CRACK_TTL`, default 90 days). `AttributeCracked` (and `UsedCanary`) return the session when the cracked password is reused against the application, after a pre-filter (known wordlist word + exactly `CrackSuffixDigits` digits) that keeps arbitrary login guesses from being attributed. Only `CrackRows` rows are hashed (the PBKDF2 is costly on purpose) and each row's hash is memoized; the remaining rows keep the cheap filler. `CrackRows=0` turns it off. The cracking time is approximate, hardware-dependent, not guaranteed. |

## 4. Flow

1. Console or apps.env: `POSSESSIO_EDGE_SECRET_FILES=jail` (or `notfound`).
2. Server: `apps.sh apply apps.env`. In `jail`, the edge gains the sensitive-file route on each application, the `possessio_trap` cluster comes in (even without a decoy subdomain) and `POSSESSIO_TRAP=on` starts the service.
3. A robot asks for `https://app.example.com/.git/config`. The edge sends it to the cage, which drips a fake `.git`. The robot runs git-dumper, rebuilds the repository, finds the `.env` leaked in history, uses the key. On the next request with that key, `UsedCanary` names the session.

## 5. Threats

| ID | Threat | Mitigation | Rules | Residual |
| --- | --- | --- | --- | --- |
| ST-980 | A legitimate path is classified as sensitive (false positive) and goes to the cage or becomes a 404 | List only of paths no visitor asks for; default `off`; the same expression on both sides, checked by a test | BK-TRAP13, BK-TRAP16 | Low |
| ST-981 | The fake `.git` is inconsistent and the dumping tool breaks or spots the trap | Valid objects, index, refs and logs; `git fsck` passes; the test rebuilds with a real git | BK-TRAP14 | Low |
| ST-982 | The fake credential is not traceable (no way to know who took it) | Every password, key and token is an attributable HMAC canary | BK-TRAP15, BK-TRAP18 | Low |
| ST-983 | The fake backup or dump does not open (invalid zip/tar) and gives the trap away | Valid, openable `.zip`, `.tar` and `.gz`, checked by a test | BK-TRAP15 | Low |
| ST-984 | A flood of requests for sensitive files exhausts the cage or the CPU | Wait, drip, cap on bytes, time and files per session; zone capacity and admission (per source and total); cluster circuit breakers | BK-TRAP17 | Medium |
| ST-985 | A sensitive-file request reaches the WAF, the gate or the application | Diverted ahead of the routes, `ext_proc`/`ext_authz` disabled, to the cage or 404; never an application cluster; checked by `envoy --mode validate` and `check-edge-tls` | BK-TRAP19 | Low |
| ST-986 | The attacker recognizes the fake files (obvious data, identical across installs) | Values from the reserved ranges, world seeded by the session and the install key; `.env` leaked in history, plausible. **Accepted:** catches the common hunter, not the very careful one | BK-TRAP15 | Medium (accepted) |
| ST-987 | The fake credential used back is not detected (comes with a format prefix, in a header or query) | `UsedCanary` checks headers and query, even after a prefix (`npm_`, `base64:`), and attributes the session | BK-TRAP18 | Low |
| ST-988 | The fake file becomes a weapon: a recursive bomb or one that fills the disk of whoever fetches it | **Decision:** no recursive or disk bomb; the compressed-file body is the size of its content, within the cap. Only the capped in-memory transport bomb is built (BK-TRAP22), off by default | BK-TRAP20, BK-TRAP22 | Low |
| ST-994 | The transport bomb hits a legitimate client that decompresses | Only for a session already in the cage (confirmed attacker), only to a client that advertised gzip, off by default; a fixed inflation cap; a client with a decompression cap stops at its own cap | BK-TRAP22 | Low |
| ST-995 | The transport bomb becomes recursive or endless | One gzip pass, a fixed inflated-byte cap (1 to 64 MiB); a constant compressed body, computed once; never writes to disk | BK-TRAP22 | Low |
| ST-996 | The transport bomb costs us CPU or bandwidth | A few-KiB compressed body, computed once and resent; per-source and total caps from the zone's capacity | BK-TRAP22 | Low |
| ST-997 | The crackable credential never cracks (too strong) or cracks instantly (too weak), defeating its purpose | Word from common wordlists plus a digit mask; cost tuned by `CrackIterations` and `CrackSuffixDigits` (default 7 digits, at least 3·10^8 candidates, checked by test); the ledger survives restarts (state directory, 90-day expiry) so the returning attacker is still attributed. **Accepted:** the cracking time is approximate, hardware- and wordlist-dependent, not a guarantee | BK-TRAP23 | Medium (accepted) |
| ST-998 | A legitimate user's real password matches the fake shape and is falsely attributed to a session | The ledger holds only plaintexts actually served to a session, and the lookup returns nothing for one never served; a pre-filter requires a known wordlist word and exactly `CrackSuffixDigits` trailing digits before the lookup | BK-TRAP23 | Low |
| ST-999 | The costly PBKDF2 hashing is turned against us (CPU) by flooding requests for the dump | Only `CrackRows` rows (default 2) are hashed and each row's hash is memoized per session; the drip, the caps (bytes, time, files per session) and the zone's admission bound the requests; `CrackRows=0` disables it | BK-TRAP23 | Low |
| ST-989 | The indicators written per sensitive-file request fill the disk | They share the cage's indicator file, which rotates once at 64 MiB | BK-TRAP17 | Low |
| ST-990 | The fake `.git` points at real internal hosts or addresses (remote url, deploy.sh) | All names stay under the session's fake domain (`*.internal.<fake domain>`); nothing real | BK-TRAP15 | Low |
| ST-991 | The sensitive-path expression is expensive or a ReDoS | RE2 (no backtracking), path capped at 1024 characters before matching | BK-TRAP13 | Low |
| ST-992 | The edge and the cage disagree on what a sensitive path is (the edge diverts what the cage treats as normal, or the reverse) | The same expression on both, checked byte for byte by a test | BK-TRAP16 | Low |
| ST-993 | The sensitive file blows the session's character budget and leaves the session without the rest of the tarpit | The body respects what remains of the budget (`left`); the per-session file cap limits the total | BK-TRAP17 | Low |

## 6. Out of scope here

- A transport bomb with `br` (Brotli) besides `gzip`: only `gzip` for now (standard library); `br` would need an extra library.
- A dedicated console screen to turn the diversion on (for now it is one line in apps.env; the `POSSESSIO_EDGE_SECRET_FILES` key is already accepted by the console).
- Wiring the sensitive-file indicators to the telemetry collector (they go through the cage's indicator file, like the rest of the zone).
- Not proven: a real git-dumper against a real server (the test uses a real git client, but on a repository assembled by hand from the responses).

## 7. Tests

- `go/deceive/zone/secrets_test.go`: classification (what is and is not sensitive), the `.git` rebuilt by a real git with `fsck` and the `.env` leaked in history attributable, `.env`/cloud/PHP with a canary, `.zip`/`.tar.gz`/`.sql.gz` that open and fit the cap, the caps (bytes, budget, files per session), the `secret_file:<kind>` indicator, the same expression as `apps.sh`, and the crackable credential (the dump's `password_hash` is a real PBKDF2 in Django format, recomputable from the word+suffix plaintext; `AttributeCracked`/`UsedCanary` map the reused password to the session; the pre-filter rejects arbitrary guesses; `CrackRows=0` disables).
- `deploy/container/test/installer.test.sh`: `apps.sh` diverts the sensitive paths to the cage (`jail`) or a 404 (`notfound`), the cage cluster comes in once even without a decoy subdomain, the base without the key has no diversion, an invalid value is refused, and the generated edge passes `check-edge-tls`.
