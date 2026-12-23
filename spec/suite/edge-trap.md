# Decoy subdomain: a name only attackers reach, sent straight to the deception zone (`BK-TRAP01..TRAP12`, `BK-TRAP21`)

**English** · [Português (Brasil)](edge-trap.pt-BR.md)

> Draft 0.1.0 · implemented on branch `feat/isca-subdominio`. Decision: [S-0066](adr/S-0066-edge-trap.md) (proposed). Builds on [edge-ban.md](edge-ban.md) (S-0052), [cloudflare.md](cloudflare.md), [deceive.md](deceive.md) (S-0013), [attack-cost.md](attack-cost.md) (labyrinth, S-0036/S-0056) and [console.md](console.md) (S-0041).

## 1. Why

Nobody legitimate has a reason to reach a DNS name that no page, app or document links to. Whoever arrives there found it in Certificate Transparency logs, a DNS brute force or a wordlist: a scanner or an attacker. That makes a decoy name a detector with almost no false positives, and a cheap one.

With Cloudflare in front, the same integration that bans at Cloudflare (S-0052) can create the name, and the edge already decides the client address and writes the line fail2ban reads. So one request to the decoy can:

- go straight to the deception zone (labyrinth, fake base, tactics), never to the protected application, the WAF or the gate;
- put the address under a short Cloudflare **challenge** on the protected names (or on every name of the zone with `POSSESSIO_BAN_CF_SCOPE=zone`, [edge-ban.md](edge-ban.md) BK-BAN33), so the same scanner is slowed down when it tries the real names.

A challenge, not a block: a carrier (CGNAT), VPN or office address carries innocent people, and a person passes a managed challenge.

## 2. Components

| Piece | Where | What it does |
| --- | --- | --- |
| `go/ban` (`trap.go`) | library | cloudflare-trap.env rules, the decoy name rules, the DNS client (zone name, records of one name, create, replace, remove), the decoy jail in ban.env. |
| `possessio-cfban trap` | `go/cmd/possessio-cfban` (console image) | `check`, `apply`, `status`, `off`, with `-apps` to check that the edge serves the same name. |
| `cloudflare.sh trap` | `deploy/container/cloudflare.sh` | Server side: `token trap`, `trap apply`, `trap status`, `trap off`. |
| `apps.sh` | `deploy/container/apps.sh` | `POSSESSIO_EDGE_TRAP_HOST` and `POSSESSIO_EDGE_TRAP_MODE` in apps.env: the decoy virtual host, the jail destination and the decoy log line; `POSSESSIO_TRAP` in host.env. |
| `possessio-trap` | `go/cmd/possessio-trap`, image target `trap` | The deception zone for the decoy: session from the client address, install key, indicators. |
| `compose.trap.yaml` | `deploy/hardening/compose` | Optional service and the `trap` network, added by `start.sh` only with `POSSESSIO_TRAP=on`. |
| console | Attacker blocking screen | Prepares ban.env, apps.env and cloudflare-trap.env; every screen keeps the decoy lines of apps.env. |

## 3. Rules

| ID | Rule |
| --- | --- |
| BK-TRAP01 | cloudflare-trap.env holds only `POSSESSIO_TRAP_ZONE`, `POSSESSIO_TRAP_HOST` and `POSSESSIO_TRAP_TARGET`, each once, values in `[A-Za-z0-9._/:,-]`; nothing is executed. The zone is 32 lowercase hex characters. |
| BK-TRAP02 | The decoy name is a lower-case DNS name with at least three labels, no wildcard, at most 253 characters, and its first label has none of the words that give the bait away (trap, honey, decoy, canary, isca, armadilha, possessio, deceive, engano, jail, jaula, tarpit, bait, fake). It is not the public name of any protected application. The same rule is in `go/ban`, `apps.sh` and the console. |
| BK-TRAP03 | The integration owns exactly one DNS record, recognised by the comment `possessio:trap`. A record of any type under the decoy name without that comment stops `apply` and is never changed; `off` removes only records with the comment; two records with the comment under the name stop `apply`. The name must be under the token's zone (checked against the zone name Cloudflare returns). |
| BK-TRAP04 | The record is type A, proxied, TTL automatic, pointing at the public IPv4 address of the edge (never private, loopback, CGNAT or reserved). `apply` is idempotent and puts back what someone changed in the dashboard (proxy off, other address, other type); `status` says `missing`, `ready` or `wrong: …` and exits 0 only when ready. |
| BK-TRAP05 | Order: the edge first, the record after. `cloudflare.sh trap apply` refuses while `POSSESSIO_EDGE_TRAP_HOST` in apps.env is not the same name. The DNS token is its own file, `/etc/possessio/secrets/cloudflare-trap.token` (root, 0600), custom token with Zone · DNS · Edit on this zone only, written by `cloudflare.sh token trap` without echo; it is never the ban token, never on a command line, in a URL, in a file the integration writes or in the console. A name change removes our record of the old name first. |
| BK-TRAP06 | The edge writes one line `possessio-edge trap ip=… peer=… code=… rid=…` to the refusals log for every request of the decoy virtual host (CEL `xds.virtual_host_name == 'possessio_trap'`; `"false"` when there is no decoy). The jail `possessio-trap` reads it with `maxretry = 1`, `findtime = 600`, the same `ignoreip` as the other jails, and only the Cloudflare action. It cannot be listed as an existing jail. |
| BK-TRAP07 | A decoy ban is always `managed_challenge`, whatever `POSSESSIO_BAN_CF_MODE` says, for `POSSESSIO_BAN_TRAP_BANTIME` seconds (900 by default, 60 to 86 400). There is no local ban for the decoy. `POSSESSIO_BAN_TRAP=on` needs Cloudflare on and is refused when the zone serves a mobile app API (`POSSESSIO_BAN_APP_API=on`: a native app cannot solve a challenge); then the decoy only feeds the deception zone. |
| BK-TRAP08 | The decoy virtual host answers only the exact name (and `:8443`), turns off ext_proc and ext_authz, keeps the cheap L7 refusals (405, 413) and sends everything else to the cluster `possessio_trap` (mode `jail`, route timeout 120 s, circuit breakers) or answers a plain 404 page from the edge (mode `static`, for a server without room for the deception zone). It never routes to an application cluster and never appears in the gate's routes. |
| BK-TRAP09 | The edge writes the address it decided in `possessio-trap-client` with `OVERWRITE_IF_EXISTS_OR_ADD`. `possessio-trap` drops that header and every `possessio-deceive-*` header the client sent, answers 404 without a valid address, and gives the zone a session id and a source id that are HMAC-SHA-256 of the address under the install key: the zone never sees the address, a client cannot choose its session and the same client keeps the same labyrinth. |
| BK-TRAP10 | `possessio-trap` runs only from `compose.trap.yaml`, which `start.sh` adds only with `POSSESSIO_TRAP=on` (written by `apps.sh apply` when the decoy is in mode `jail`). It is on the internal network `trap` with the edge and nothing else (never edge, core, kms, ops or console), read-only, all capabilities dropped, user 65532, limits 1 CPU, 512 MiB, 64 processes. Its only writable place is the state directory (0700, 65532): the install key (32 random bytes, 0600, created once with `O_EXCL`, refused if loose or of another size) and the indicators file, rotated once at 64 MiB. It only listens. |
| BK-TRAP11 | The console's Attacker blocking screen prepares ban.env with the decoy jail, apps.env with the decoy lines (the applications stay) and cloudflare-trap.env with the commands. A body without `trap_host` keeps the decoy of the current apps.env; the apps, front and setup screens keep it too. Refused: a name that gives the bait away, the name of an application, a private or IPv6 target, an unknown mode. Warnings: decoy jail without a name, decoy without Cloudflare in front. |
| BK-TRAP12 | The decoy record is the only DNS change of the Cloudflare integration (exception to cloudflare.md §1). The DNS token is needed only for `apply`, `status` and `off`: the record stays when the token is revoked, and revoking it after `apply` is the recommended practice. |
| BK-TRAP21 | The decoy name is suggested after recognising the niche and the language of the protected applications: `cloudflare.sh trap suggest` reads apps.env, asks each application (from the server, with the Host it expects, never following a redirect or a link to another host) for its first page and up to 4 of its own links, and optionally the OpenAPI; the niche and language come from the same detector the deception zone uses for its fake base, and the `lang` attribute of the pages wins when most pages agree. Names come from a list per niche and language (pt, es, en) mixed with the application's own words plus a "forgotten" suffix (`pedidos-antigo`), in an order of its own per domain; every name passes the name rules (no giveaway word), is never an application host and, with the DNS token, is never a name the zone already has (a failed lookup stops the suggestion). The console shows a preview from the application names alone, since it never talks to the applications. Nothing is written. |

## 4. Flow

1. Console, Attacker blocking: turn on the decoy, type the name (for example `admin`, `staging`, `api-old` under the zone), the public IPv4 of the edge and the challenge time. It prepares three files.
2. Server: `apps.sh apply apps.env` (the edge gets the decoy virtual host and, in mode `jail`, the `possessio-trap` service starts); `ban.sh apply ban.env` (jail `possessio-trap`).
3. Server: `cloudflare.sh token trap` (DNS token), then `cloudflare.sh trap apply cloudflare-trap.env`. The record goes up with proxy on.
4. A scanner reads the certificate in CT logs or guesses the name, requests `https://admin.example.com/.env`. Cloudflare proxies it to the edge; the edge sends it to the deception zone and writes the decoy line; fail2ban creates a `managed_challenge` rule at Cloudflare for 15 minutes; the scanner's next request to `www.example.com` gets a challenge.

## 5. Threats

| ID | Threat | Mitigation | Rules | Residual |
| --- | --- | --- | --- | --- |
| ST-960 | A legitimate visitor reaches the decoy (typo, a security scanner the customer hired, a search crawler) and is challenged on the real names | Name not linked anywhere; challenge, never block; 15 minutes by default; the ban time is capped at one day | BK-TRAP06, BK-TRAP07 | Low |
| ST-961 | A shared address (carrier CGNAT, VPN, office) touches the decoy and innocent people behind it are challenged | Challenge only, short; no local ban; refused when the zone serves a native app API | BK-TRAP07 | Medium |
| ST-962 | The attacker recognises the decoy (name, page, CT logs pattern) and avoids it | **Accepted:** the decoy catches the noisy majority, it does not stop a careful attacker; names that give the bait away are refused; the fake base is flavored per install | BK-TRAP02, BK-TRAP10 | Medium (accepted) |
| ST-963 | A forged X-Forwarded-For on the decoy makes fail2ban challenge a third party | The decoy line carries the address Envoy decided (X-Forwarded-For only from Cloudflare's ranges in `cloudflare` mode); Cloudflare and private ranges are never banned; the console warns when the edge is not set to Cloudflare | BK-TRAP06, BK-BAN14 | Low |
| ST-964 | A flood on the decoy exhausts the jail, the edge or the zone's rule list | Capacity and admission of the zone, circuit breakers on the cluster, the L7 limits of the edge, short ban time; rule count bounded by active bans; reconciliation every 15 minutes | BK-TRAP08, BK-TRAP10 | Medium |
| ST-965 | A request to the decoy reaches the protected application or the gate (Host trick, case, port, misroute) | Exact domains; the decoy virtual host routes only to `possessio_trap` or a direct 404; validated with `envoy --mode validate` and on a real Envoy | BK-TRAP08 | Low |
| ST-966 | An exploit in the jail reaches data, keys or the application | Own internal network with the edge only, read-only, no capabilities, no outbound, no secret but its own key | BK-TRAP10 | Low |
| ST-967 | A client chooses its session or sends deception headers to steer the zone or land in another client's labyrinth | Edge overwrites the client header; the service drops client headers and derives session and source by HMAC under the install key | BK-TRAP09 | Low |
| ST-968 | The DNS token is stolen and used to change the real names of the zone | Own token, Zone · DNS · Edit on one zone, root 0600, never the ban token; revoke after apply (the record stays). **Residual:** Cloudflare cannot scope a token to one record; while it exists it can edit every record of the zone | BK-TRAP05, BK-TRAP12 | Medium |
| ST-969 | The integration overwrites or deletes a real DNS record | Ownership by comment; a foreign record stops apply; off removes only ours | BK-TRAP03 | Low |
| ST-970 | The record ends up without proxy and publishes the edge address | Apply always sets proxied and puts it back; status reports `wrong: proxy is off` | BK-TRAP04 | Low |
| ST-971 | A taken-over console prepares a decoy that points at the attacker's server (a convincing name under the real domain) or reuses an application name | The console only prepares; the admin sees the diff and confirms on the server; application names, private targets and giveaway names are refused. **Residual:** the admin must read the target address | BK-TRAP11, BK-TRAP05 | Medium |
| ST-972 | Indicators written for each attacker request fill the disk | One file in the state directory, rotated once at 64 MiB | BK-TRAP10 | Low |
| ST-973 | The decoy answers give the defense away (same page everywhere, a header that names it) | Static mode answers a generic not-found page; the jail's labyrinth and fake base come from the install key; no header names the product | BK-TRAP08, BK-TRAP10 | Medium |
| ST-974 | A decoy name that does not fit the application (an insurer with a shop's name, English names on a Portuguese site) is recognised as bait | Suggested names follow the niche and language recognised from the pages, routes and OpenAPI; the admin still chooses | BK-TRAP21 | Low |
| ST-975 | Every install of the same niche gets the same decoy name, so a scanner learns it once | Order of its own per domain, the application's own words in the list | BK-TRAP21 | Low |
| ST-976 | The suggestion offers a real name (an application host, a record the zone already has) and the decoy takes it over | Application hosts never offered; with the token each name is checked in the zone and a failed lookup stops; `apply` still refuses a record it did not create | BK-TRAP21, BK-TRAP03 | Low |
| ST-977 | Reading the pages turns the suggestion into a crawler of the internal network or leaks words of the application | Only the addresses in apps.env, at most 5 requests per application, no redirect followed, links only on the same host, 1 MiB per page, scripts not read; words seen once or only capitalised (names of people and brands) are dropped; nothing is written or sent | BK-TRAP21 | Low |

## 6. What is not done here

- Cloudflare WAF rules for the decoy (a custom rule that challenges at the Cloudflare edge, without the round trip to the origin) belong to stage 4 of cloudflare.md.
- The decoy's events in the device history and the telemetry go through the indicators file; wiring it to the collector is left to the deception zone's own telemetry.
- AppArmor and Tetragon profiles specific to `possessio-trap` (it runs under `possessio-default`).
- Not proven: the real Cloudflare DNS API (tests use an in-memory API), fail2ban 1.0.2 reading the decoy line on a real server.

## 7. Tests

- `go/ban/trap_test.go`: cloudflare-trap.env, name rules, apply/status/off against an in-memory DNS API (ownership, drift, foreign records, zone check), the decoy jail and its mode.
- `go/cmd/possessio-cfban/trap_test.go`: the command, the edge check with `-apps`, no token in URLs.
- `go/ban/trapname_test.go` and `go/cmd/possessio-cfban/trapsuggest_test.go`: niche and language recognised (shop in Portuguese read from its pages, insurer in English, clinic by `lang`), lists without giveaway words, order per domain, application hosts and zone names skipped, only same-host links followed.
- `go/cmd/possessio-trap/main_test.go`: the zone answers with the labyrinth, sessions from the address, forged headers ignored, install key, indicators rotation.
- `go/console/ban_test.go` (`TestBanTrap`): the prepared files, the decoy kept by the other screens, refusals.
- `deploy/container/test/installer.test.sh`: apps.sh renders the decoy virtual host, refuses bad names; cloudflare.sh exposes `trap`.
- By hand on this branch: the rendered edge passed `envoy --mode validate` (Envoy 1.36.13, the pinned version) and, running, sent the decoy to `possessio-trap`, overwrote a forged `possessio-trap-client`, wrote one decoy line per request, and in mode `static` answered the 404 page.
