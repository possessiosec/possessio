# Output guard, content per account (`BK-QC`)

**English** · [Português (Brasil)](output-content.pt-BR.md)

> Draft 0.2.0 · 2026-12-23 · decision [S-0038](adr/S-0038-output-content.md) (**accepted**). Optional in the installation, off by default; when turned on, it observes and blocks nothing until promoted (§10). Implementation in `go/egress` and `go/cmd/possessio-egress`.
>
> **One output guard, two halves.** [output-ceilings.md](output-ceilings.md) (S-0034, accepted) is the volume half: how much each route and device receives (`BK-Q`). This spec is the content half: whose data is in a response (`BK-QC`). They share the subject (BK-Q34: validated device, then bound session; this half never uses the client address, because content needs an account), the modes `monitor` and `enforce`, and the event trail (S-0019). The session binding of BK-QC12 is the "bound session" of BK-Q34. `possessio-egress` is the process on the response path; measure A of BK-Q30 (bytes of one response) belongs there too and is the next step after this half (§8). Method adapted from metamorphic authorization testing (cross-account non-interference, credential necessity, one-sided soundness); here it runs on live traffic instead of paired test executions.

## 1. Why

Everything else in the suite looks at what comes **in**. An attacker who already holds a valid session, or an AI agent driving a stolen one, does not need to send anything a contract or a signature refuses: it asks for `GET /accounts/1001`, then `1002`, then `1003`. The legacy backend has the broken authorization check (IDOR, missing authorization), so every answer is a well-formed `200`. The damage is in the **response**: another customer's data leaves the server.

`possessio-egress` checks the response against the identity the gate already verified. It does not know the application's access policy and never tries to learn it. It checks relations that **every correct policy** satisfies, whatever it is:

| Relation | Holds when | What a violation means |
|---|---|---|
| `cross_account` | A response to account A carries no marker owned by an account other than A | The backend handed A another account's record |
| `credential_necessity` | A response to a request without identity carries no account-scoped marker | Account data leaves without login |
| `owner_field` | In a JSON response, a declared owner field equals A (or one of A's aliases) | The record belongs to someone else |

A marker is a **canary**: a random value the operator plants in one account's record (an extra contact field, a hidden column, a decoy row) and registers as owned by that account. Only Possessio and the operator know it. The backend serves it as ordinary data.

**Soundness is one-sided by construction.** A canary owned by B in a response to A is a proof that B's data reached A, with no false positive as long as the canary is unique and registered to the right owner (the loader refuses a value registered twice or too short, BK-QC21). A response that passes proves nothing: it only means no planted marker was seen. There is no "safe" verdict.

## 2. Who does what

| Layer | Decides on | Sees |
|---|---|---|
| `possessio-waf` | Attack signatures in the request | Request |
| Gate and guard | Identity, possession, request contract | Request |
| **`possessio-egress`** | **Whose data is in the response** | **Response, plus the verified identity of its request** |
| Backend | Authorization and business rules | Request |

`possessio-egress` never changes a request beyond removing `accept-encoding` on covered routes with a relation in `enforce` (BK-QC14), and never edits a response body: it lets it through or replaces it with a refusal.

## 3. Placement and identity (`BK-QC1x`)

```mermaid
flowchart LR
    c["Client"] --> e["Envoy"]
    e -- "ext_proc" --> w["possessio-waf"]
    e -- "ext_authz" --> g["gate + guard<br/>signs possessio-context"]
    e -- "ext_proc: request headers,<br/>response headers + body" --> o["possessio-egress"]
    e --> b[("Legacy backend")]
    o -. "events, no values" .-> t["telemetry"]
```

| ID | Rule |
|---|---|
| BK-QC10 | `possessio-egress` is a separate process, an Envoy `ext_proc` server whose filter comes **after** `ext_authz`, so its request phase sees the headers the gate added. |
| BK-QC11 | Identity comes from the `possessio-context` assertion the gate signed (subject `sub`, device `device_id`), verified with the gate's JWKS, issuer, audience, lifetime and its own replay cache (the `go/pcontext` verifier). Plain `x-possessio-*` headers are never trusted; a request whose context fails verification has no identity. |
| BK-QC12 | For legacy web apps with their own login (no token, no context), identity can come from a **session binding**: the operator declares the login route, the form field with the user name, the session cookie name and the redirect that means success. When a login request gets that success response, `possessio-egress` binds the session cookie (stored only as an HMAC, with a key per application) to the user name, for at most the configured session lifetime (default 8 h, ceiling 24 h). A failed login binds nothing; a new successful login replaces the binding. Context wins over a session binding when both exist. |
| BK-QC13 | The filter is `disabled` in the filter chain and turned on in the virtual host of each covered application, so the others do not call the service at all. In a covered application Envoy sends request headers and response headers (`SEND`). `possessio-egress` asks, with `mode_override` (`allowed_override_modes` limited to the three), for the request body only on the login route (`BUFFERED_PARTIAL`); for the response body as it passes (`STREAMED`) on covered routes whose relations only observe; and for the held response body (`BUFFERED_PARTIAL`) on covered routes with a relation in `enforce`. Other routes pay only the header round trips. |
| BK-QC14 | On covered routes with a relation in `enforce` `possessio-egress` removes `accept-encoding` from the request (the only mutation allowed: `mutation_rules` with `allow_expression: "^accept-encoding$"`, `disallow_system: true`), so the backend answers uncompressed. A covered response that is still encoded (`content-encoding` other than `identity`) is **uninspectable**: refused in `enforce`, passed and counted in `monitor`. In observation the request goes as it came, because the edge has no compressor of its own and the customer would get another answer. The service reads a decompressed **copy** of a `gzip` or `deflate` answer (standard library; `br` is not read, there is no brotli library in the module): at most 1 MiB out (never more than `max_body`) and at most 100 bytes out per byte in. Past either ceiling, or on a stream that does not decode to its end, the answer is uninspectable. The copy is paid from the shared 32 MiB budget; with the budget spent the answer is skipped, not refused. The customer's answer is never touched, and a readable compressed answer counts toward the 1,000 of `promote`. `enforce` never decompresses. |
| BK-QC15 | Response bodies on covered routes are inspected up to 1 MiB (64 KiB..16 MiB accepted). In `enforce` the edge holds the answer, so the limit is the buffer of the edge (64 KiB in the installation); larger is uninspectable (BK-QC14) and refused. **Observation never refuses**: a stream it cannot read, an answer over the limit or an old quarantine passes and is counted, and the filter of that application has `failure_mode_allow: true`. With any relation in `enforce` the application fails closed: `failure_mode_allow: false`, answer 503 without the service. |
| BK-QC16 | Every finding says how the user was known: `verified` (signed context or bound session), `unverified` (a session cookie or a context the guard could not confirm) or `none`. An `unverified` user is never reported as anonymous, and the count of answers to unverified users is shown before a promotion, because `enforce` refuses account data in them. |
| BK-QC17 | `serve -dir` reads one folder per application, `<dir>/<app>/{egress.json,owners.json,mode.json}`, and picks it by the host of the request. `prepare` fills in the issuer, the audience and the origin the gate signs, so nobody types them. Files are re-read every 10 s; an invalid one keeps what is in force and raises an alarm; at start, an application in `enforce` that does not load is an error, not a pass. |
| BK-QC18 | In observation each piece of the answer is let through first and read afterwards. Memory for answers being read is capped at 32 MiB for the process; past it the answer passes unread and is counted as `skipped`. An application whose relations all observe (`open`) turns on a second filter, `possessio.egress_observe`, with `observability_mode: true` and `failure_mode_allow: true`: Envoy sends a copy of the request and the response (`STREAMED`, the only body mode it accepts there, so the request body of every request too) without waiting for the service, and ignores anything it answers, so a hung service adds no latency (`message_timeout` does not apply; `deferred_close_timeout: 5s` bounds the side stream). Each filter sends its own mode as gRPC initial metadata, `x-possessio-egress-mode: observe` (`possessio.egress_observe`) or `enforce` (`possessio.egress`), and only that metadata tells the service the mode of the stream: the label of a finding and whether it may refuse. If `observability_mode` of the `ProcessingRequest` disagrees, the service raises an alarm and the metadata stands. Without valid metadata (missing, repeated or unknown) `observability_mode` decides, with an alarm: `false` (a synchronous stream, which only exists for routes in `enforce`) is refused with 503, fail closed; `true` is read as observation. On an observation stream the service never refuses, holds or labels anything `blocked`, keeps only the login form (up to 64 KiB, from the same budget) and the covered answer, and records everything on it as observation, even a route already promoted while the edge was not yet recreated. An application with a relation in `enforce` (`closed`) keeps the synchronous `possessio.egress`: `message_timeout: 0.5s`, `failure_mode_allow: false`, 503 without the service. |
| BK-QC19 | The session bindings survive a restart. Every 10 s, when they changed, and when the service is told to stop, each application's bindings go to one file (0600, replaced whole): the HMAC of the cookie, the user and the deadline of the login, sealed with AES-256-GCM under a key derived per application. The AAD carries the format, the application and the SHA-256 of the internal CA certificate, which names the installation: a file and its key copied to another installation do not open there. The key (`state.key`, 32 random bytes, 0600 of the container user; the service refuses a key others can read) stays with the configuration, not with the data, and also makes the pseudonyms of the findings stable. A restart never extends a login; a shorter `lifetime` applies to those already kept; expired ones leave the disk at the next write, and the file goes when the application loses its guard or with `egress.sh off`. A file that is missing, altered, sealed with another key or by another installation is ignored whole, with an alarm: the service starts and those users are unverified. A missing key keeps nothing, with an alarm, and the guard still runs (`TestStateFileIsSealed`, `TestStateFileOfAnotherInstallation`). |

## 4. Canaries and owners (`BK-QC2x`)

| ID | Rule |
|---|---|
| BK-QC20 | The owners file (`owners.json`) lists canaries `{ "value", "owners": [...] }`, optional `aliases` per subject (record owner ids that mean the same account, such as a numeric user id), and `privileged` subjects. It is the server's own file, re-read every 10 s; no request input changes it. An unreadable or invalid file keeps the set in force and raises an alarm. |
| BK-QC21 | A canary is 16 to 64 characters of `[A-Za-z0-9]` only, so HTML, JSON and URL escaping never change it. The loader refuses the whole file if a value appears twice, if an entry has no owner, or if a value is shorter than 16 characters. A canary shared by several accounts (a record they legitimately share) lists all of them in `owners`. |
| BK-QC22 | Matching is by whole token: the body is split on every character outside `[A-Za-z0-9]` and each token is looked up in a hash set. Cost is linear in the body size and independent of the number of canaries. |
| BK-QC23 | `possessio-egress canary -owner <subject>` prints a new value: the prefix `pc` and 26 random base32 characters (130 bits), and the line to add to `owners.json`. |
| BK-QC24 | `privileged` subjects (an operator or support role that legitimately reads other accounts) are exempt from `cross_account` and `owner_field` on the routes that list them under `privileged_ok`; never from `credential_necessity`. A route without `privileged_ok` exempts nobody. |
| BK-QC25 | `owner_field` reads simple JSON paths declared per route (`$.account_id`, `$.items[*].owner`) only when the response `content-type` is JSON. A path that is absent is not a violation; a value that is not a string or an integer is compared by its JSON text. |

## 5. Decision, containment and modes (`BK-QC3x`)

| ID | Rule |
|---|---|
| BK-QC30 | A covered route lists the relations it checks. A response violates when any relation fires. In `enforce` the response is replaced by `403` with a fixed body and no detail; in `monitor` it passes and a would-block is recorded. |
| BK-QC31 | Every relation starts in `monitor`, also in a new deployment. Canary relations have no false positive by construction (BK-QC21), but a wrong login declaration or a canary registered to the wrong owner does, and only traffic shows it. The operator moves each family (`canary`, `owner_field`) to `enforce` with the mode file; new routes go back to `monitor`. Modes come only from the server's own file, re-read every 10 s, never from a request. |
| BK-QC32 | **Containment.** A response blocked for `cross_account` or `owner_field` quarantines its holder: the device when the context names one; for a legacy session binding, both the session and the account, so a new login with the same stolen password does not escape. For 15 minutes (1 minute..24 h) every request of that holder on any route is refused at the request headers phase with `403`, without reaching the backend. This turns an enumeration into one leaked attempt. A would-block in `monitor` quarantines nobody. |
| BK-QC33 | The quarantine is per process and bounded (100 000 holders, oldest evicted first). A shared store and the diversion to the deception zone (S-0027) are next (§8). |
| BK-QC34 | Each violation is one log line: `possessio-egress relation=<r> outcome=<blocked|would_block|uninspectable> tx="<x-request-id>" route="<route id>" holder="<hmac>" owner="<hmac>" identity=<verified|unverified|none>`, and the same fields in `egress.jsonl` (8 MiB, one old file kept), which the telemetry takes to the SIEM (BK-T88). `status.json`, written every 10 s, has modes, routes, number of canaries and counts. Never the canary, the subject in clear, the record or any body bytes. |

## 6. Configuration

```json
{
  "routes": [
    { "id": "account-view", "prefix": "/vulnerabilities/conta/",
      "relations": ["cross_account", "credential_necessity"] },
    { "id": "api-accounts", "prefix": "/v1/accounts/",
      "relations": ["cross_account", "credential_necessity", "owner_field"],
      "owner_fields": ["$.account_id"], "privileged_ok": true }
  ],
  "session": { "login_path": "/login.php", "user_field": "username",
               "cookie": "PHPSESSID", "success_location": "index.php", "lifetime": "8h" },
  "max_body": 1048576,
  "quarantine": "15m"
}
```

```json
{ "canaries": [ { "value": "pcQ2R7K4M9X3B6T1V8N5C2Z7H4", "owners": ["gordonb"] } ],
  "aliases": { "gordonb": ["2"] },
  "privileged": ["admin"] }
```

## 7. Threats

| ID | Threat | Mitigation | Rules | Residual |
|---|---|---|---|---|
| ST-340 | An authenticated attacker or AI agent enumerates record ids and reads other accounts through a broken authorization check in the backend | Canary or owner field in the response blocks it; the holder is quarantined after the first leak | BK-QC30..QC32 | Medium: records without a canary or a declared owner field are not covered |
| ST-341 | The attacker asks for a representation that changes the canary (compression, base64 export, image, partial field) | `accept-encoding` removed and encoded answers refused; alphanumeric canaries survive escaping; a transformed value is not matched | BK-QC14, BK-QC21 | Medium: an export that encodes fields is not covered |
| ST-342 | Huge responses or streaming to pass uninspected | Body limit; over the limit is refused in `enforce`; fail closed | BK-QC15 | Low |
| ST-343 | A forged `x-possessio-user` or session cookie makes the guard think the response belongs to the victim | Only the signed context or the bound session counts; the binding is created only from a successful login response | BK-QC11, BK-QC12 | Low |
| ST-344 | A mistaken canary (registered to the wrong owner, shared but listed for one) blocks a legitimate user | Loader refuses duplicates; shared records list every owner; `monitor` per route available to the operator | BK-QC21, BK-QC31 | Medium |
| ST-345 | Canary values leak through logs or telemetry and the attacker learns to avoid them | Logs carry only HMACs; values never leave the owners file | BK-QC34 | Low |
| ST-346 | Memory exhaustion through many sessions or quarantined holders | Bounded tables with eviction | BK-QC12, BK-QC33 | Low |
| ST-347 | The attacker spreads the enumeration over many accounts or devices | Each holder is quarantined at its first leak; costs one account per leaked record | BK-QC32 | Medium |
| ST-348 | A privileged account is taken over and used to read everything | `privileged` is exempt only on routes that say so; never from `credential_necessity`; device quotas of S-0034 | BK-QC24 | High until the device quotas of S-0034 exist |
| ST-1269 | Turning the guard on in observation already changes what the customer receives: answers held, streams broken, large pages refused | Pieces of the answer pass before being read; observation never holds, edits or refuses, and leaves `accept-encoding` alone (`TestObservationAnswerIsByteForByteTheSame`, with a real gzip answer); compressed answers are read from a bounded copy (`TestObservationReadsACompressedCopy`, `TestCompressionBombStopsAtTheCeiling`) | BK-QC13, BK-QC14, BK-QC15, BK-QC18 | Low: a `br` answer is not read while observing |
| ST-1270 | The service stops or cannot read something, and an application that only observes goes down with it | `failure_mode_allow: true` in that virtual host; uncovered applications never call it; nothing depends on it to start | BK-QC13, BK-QC15 | Low: the findings of that period are lost |
| ST-1271 | A user the guard failed to identify is reported as anonymous, the operator promotes, and legitimate customers are refused | Identity named in each finding and counted apart; warning on the screen and in `promote` | BK-QC16 | Medium: a login the service missed is unknown until the next one |
| ST-1272 | A hurried operator, or a damaged file, puts the guard in `enforce` too early or turns it off in silence | `promote` shows what would be blocked and asks for 1,000 answers read; `demote` and `undo`; new routes go back to observation; invalid files keep the previous version, with an alarm | BK-QC17, BK-QC31, BK-CD84 | Low |
| ST-1273 | A failure while the stack starts (certificate, file) takes the filter off the edge, and an application in `enforce` runs without it | A failed preparation leaves the edge as it was; only `POSSESSIO_EGRESS=off` removes the filter, and the start stops if it cannot | BK-CD84 | Low |
| ST-1274 | Someone who reads the console, the logs or the screen of the administrator learns the canaries and avoids them | The folder with the canaries is not mounted in the console; files 0440, root and the group of the container; the commands print counts, never values | BK-QC34, BK-CO49, BK-CD84 | Low: the file the operator wrote is theirs to delete |
| ST-1275 | Many large answers at once exhaust the memory of the service | Fixed budget of 32 MiB, past which the answer passes and is counted | BK-QC18 | Medium: in observation an attacker can use the load to pass unread; the count shows it |
| ST-1276 | The file of logins says who used the application, in a stolen disk or a copy of the data, or keeps it past the deadline | Sealed, with the key outside the data folder; the cookie only as HMAC; expired logins leave the disk; deleted with the guard | BK-QC19 | Low: whoever reads both the data and the configuration of the host opens it |
| ST-1277 | Someone who can write in the data folder binds their own cookie to another customer, and the guard takes them for the owner of the data | Authenticated encryption, bound to the application and to the installation (internal CA in the AAD); no other container mounts the folder or the key (`TestEgressStateIsOnlyInEgress`) | BK-QC19 | Low: putting back an older file of the same application brings back logins still inside their deadline (ST-1280) |
| ST-1278 | The kept file, damaged or without its key, stops the service or makes it trust the wrong user | Refused whole, alarm, start with nobody known; the refused file is kept as evidence (ST-1281) and a new one is written | BK-QC19 | Low: those users are unverified until they log in again |
| ST-1279 | The findings take customer data to the SIEM, or a flood of them hides the one that matters | Pseudonyms and names only, from a closed list; a canary of another customer delivered to an identified user is `alert`, unreadable answers are `notice` | BK-QC34, BK-T88 | Medium: in volume, the queue of the telemetry drops and counts |
| ST-1280 | Someone who can write in the data folder puts back an older file of logins of the same application and installation, and logins already ended come back | Open. To close it: a counter of saves kept outside the data folder (beside the key) and sealed in the file, so an older file is refused. Today the AEAD only binds application and installation, and the deadline still applies | BK-QC19 | Low: only logins still inside their deadline come back, and writing in the data folder already needs root |
| ST-1281 | A refused file of logins is overwritten at the next save, and the evidence of the tampering is gone | The refused file is renamed to `APP.state.recusado` before anything is written, and the alarm names it; it leaves the disk with its application and with `egress.sh off` (`TestRefusedStateFileIsKept`) | BK-QC19 | Low: only the last refused file is kept |
| ST-1282 | A rotation of the internal CA changes the installation in the AAD, and every kept login stops opening | Open. To close it: name the installation by an identifier that survives the rotation (written by the installer beside the key) instead of the CA certificate. Today the file is refused with an alarm (ST-1281) and nobody is taken for someone else | BK-QC19 | Low: users are unverified until they log in again |
| ST-1283 | The file given to `egress.sh owners` changes between the check and the copy, and an unchecked file goes into force | The file is read once into a private copy; the check and the copy use it, and it is removed at the end (`egress.test.sh`: "entra o que foi conferido") | BK-CD84 | Low |
| ST-1284 | `egress.sh undo` fails halfway (disk full, signal) and leaves the guard of an application with files of two versions | Open. To close it: write the three files into a new directory and swap it in one rename. Today each file is swapped atomically and the lock keeps another command out, but not all three at once | BK-CD84 | Low: the next `apply`, `owners` or `undo` puts it right; the service refuses an invalid set and keeps the one in force |
| ST-1285 | In observation the service answers 503 to a message out of order, and Envoy passes it to the customer | The observation filter runs with `observability_mode`, so Envoy ignores any answer, and it sends `x-possessio-egress-mode: observe`, so the service never refuses on that stream (`TestObservabilityStreamOutOfOrder`, `TestStreamModeFromMetadata`) | BK-QC15, BK-QC18 | Low: only the lab with the pinned Envoy proves the edge side |
| ST-1286 | In observation the login form is held in the edge buffer (`BUFFERED_PARTIAL`) until the service answers, and a hung service delays the login | The observation filter sends the request body as `STREAMED` without waiting; the service gathers the login form up to 64 KiB from the shared budget (`TestObservabilityStreamBindsTheLogin`) | BK-QC13, BK-QC18 | Low: in observation the request body of every request goes to the service as a copy; only the lab measures its cost |

## 8. Out of scope and next

- Volume per route and per device is [output-ceilings.md](output-ceilings.md) (S-0034); it covers ST-348 and routes without canaries. Measure A (bytes of one response) goes into `possessio-egress` next.
- Shared quarantine across instances and sending a quarantined holder to the deception zone (S-0027) instead of refusing.
- Generation and planting of canaries from the sensor's view of the database schema.
- Streaming responses (server-sent events, chunked downloads) are read as they pass in observation; in `enforce` a covered route cannot stream, because the answer waits for the verdict.

## 9. Tests

- `go test ./egress ./cmd/possessio-egress` in `go/`: owners file validation, token matching, each relation, privileged exemption, owner fields, session binding (success, failure, replacement, expiry), context verification, quarantine, modes, uninspectable bodies, log lines without values, and the `ext_proc` stream over gRPC.
- Lab `lab-dvwa`, stage 9: a page with a broken authorization check (`/vulnerabilities/conta/?id=N`), the enumeration run as a logged-in user before and after `possessio-egress`, and the user's own record still served.
- Lab `deploy/lab/egress/lab.sh`: the filter written by `apps.sh`, the pinned Envoy, mTLS and an application with a broken authorization check. Observation records and changes nothing the client sees (300 KB page, server-sent events, encoded answer, service down); promotion blocks; demotion releases; without the service, only the application in `enforce` refuses.

## 10. In the installation

Off by default. `egress.sh on` sets `POSSESSIO_EGRESS=on` in `host.env` and starts the service; it enters the edge only in the applications that have a file. Commands: [container-delivery.md](container-delivery.md) BK-CD84. Screen: [console.md](console.md) BK-CO49.

| Question | Answer |
|---|---|
| What it detects | A canary of customer B, or a declared owner field with another value, in an answer to customer A; account data in an answer to someone not logged in |
| Should fire | Ana, logged in, opens `/account/?id=2` and the page carries the canary planted in Bia's record |
| Should not fire | Ana opens her own record; a support user listed in `privileged` on a route with `privileged_ok`; a shared record that lists both owners |
| Expected false positives | Canaries: none while each value is unique and registered to the right owner. Owner fields: depend on the declared path; expect some until it is right, which is why observation comes first. In both, users the guard cannot identify |
| Turn off without a deploy | One application: `egress.sh demote APP` (10 s) or `remove APP`. All: `egress.sh off` |
| Measure the impact | `egress.sh status`, or the screen: answers read, what would be blocked by relation, unidentified users, unreadable answers |

**Cost.** Reading 16 KiB of HTML takes 28 to 37 µs, and 16 KiB of JSON with owner fields 0.8 to 0.9 ms, both after the answer has left (Apple M1 Pro, `BenchmarkObserve`). At the edge, one request at a time with a 16 KiB answer, in a 2-core virtual machine (`deploy/lab/egress/cost.sh`, 1,500 requests per case): 0.56 ms more at the median on an uncovered route of a covered application, 0.72 ms on a covered route in observation (1.0 and 1.5 ms at p95). Applications without a file do not call the service. Limit of the container: 192 MiB, needed only when turned on; the installer then counts them in the minimum memory (BK-CD85). Writing 100,000 bindings, the most an application can have, takes 19 ms, and reading them back 27 ms (`BenchmarkState`).

**Limits.**

- Data of another customer without a canary or a declared owner field passes without a record.
- In `enforce`, a covered answer over 64 KiB is refused, and a covered route cannot stream. Look at the unreadable count and at the size of the pages before promoting.
- A service killed without notice forgets the logins of the last 10 s; those users count as unverified until they log in again and, in `enforce`, account data is refused to them. The quarantine lives in memory and ends with a restart.
- The counts restart with the service.
