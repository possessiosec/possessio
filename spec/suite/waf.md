# `possessio-waf`: signature WAF in front of the gate

**English** · [Português (Brasil)](waf.pt-BR.md)

> Draft 0.1.0 · 2026-11-29 · decision [S-0021](adr/S-0021-waf.md) (**accepted** 2026-11-28: native Go over `ext_proc`, every route, automatic promotion after 3 days). Implementation in `go/waf` and `go/cmd/possessio-waf`; image in `deploy/waf`. Details BK-G15 of [guard.md](guard.md).

## 1. Why

The gate proves possession and identity. `possessio-guard` restricts the shape of what an authenticated caller sends. Neither looks for generic attack content (SQL injection, cross-site scripting, path traversal, protocol abuse, scanners) inside free text, and many legacy routes have no contract. [Coraza](https://coraza.io) runs the OWASP Core Rule Set (CRS) for that, in Go, the language of the gate path (S-0015).

## 2. Who does what

| Layer | Decides on | Sees | Mode |
|---|---|---|---|
| `possessio-waf` (Coraza + CRS) | Known attack signatures in headers, query, path and body | Every request, authenticated or not | `monitor` → `enforce` by readiness (§5) |
| Gate (identity and possession) | Token, DPoP proof, device, mTLS, DBSC, passkey | What reached it through the WAF | per route (S-0003) |
| `possessio-guard` | Positive contract per route, virtual patches, flow | Authenticated requests | per route (S-0014) |
| Backend | Authorization and business rules | What the gate allowed | — |

The WAF never replaces a contract, and a contract never turns the WAF off on its route: a contract checks form (types, lengths, enums), CRS checks content inside fields the contract accepts as free text.

## 3. Placement (`BK-WAF1x`)

```mermaid
flowchart LR
    c["Client"] --> e["Envoy<br/>TLS, XFCC, x-request-id"]
    e -- "ext_proc: headers + buffered body" --> w["possessio-waf<br/>Coraza + CRS 4"]
    e -- "ext_authz" --> g["possessio-gate<br/>+ guard"]
    e --> b[("Backend")]
    w -. "matches, no values" .-> cp["Control plane<br/>possessio-waf evaluate"]
    e -. "access log JSON" .-> cp
    cp -. "mode file" .-> w
```

| ID | Rule |
|---|---|
| BK-WAF10 | `possessio-waf` is a separate process, an Envoy `ext_proc` server, and its filter comes **before** `ext_authz` in every listener that has both. A request the WAF blocks never reaches the gate. Only the diversion lookup of S-0027 and the S-0029 limits, which only refuse, may come before it (BK-WAF18). |
| BK-WAF11 | Envoy sends request headers (`SEND`) and the buffered body (`BUFFERED`); response headers, body and trailers are not sent. `allow_mode_override: false` and `mutation_rules: { disallow_all: true }`: the WAF can only allow or refuse, never change the request. |
| BK-WAF12 | Fail closed: `failure_mode_allow: false` on the filter; the WAF refuses (503) a request it cannot read (missing `:method` or `:path`, a body chunk that is not the whole body, an engine error) in every mode, including `monitor`. |
| BK-WAF13 | `deploy/envoy/envoy.yaml`, the lab and the bench keep these settings; `go/waf/envoy_test.go` checks them; a `doctor` check of deployed copies is next (§8). |
| BK-WAF14 | Proof headers are excluded from CRS: `authorization`, `dpop`, `x-forwarded-client-cert`, `possessio-signature`, `possessio-context`, `secure-session-response`, plus headers an operator adds (lowercase names only; `cookie`, `host`, `user-agent`, `content-type` and `referer` can never be excluded). The gate verifies them cryptographically and refuses a malformed proof. The exclusion is applied once when the rules load (`SecRuleUpdateTargetByTag`), never per request. |
| BK-WAF15 | CRS paranoia level 1, inbound anomaly threshold 5. Paranoia 1..4 and threshold 1..20 are accepted; nothing looser. Local rule ids are 18001 and 18002, outside the CRS range; 18003 is the log id of a body above the limit (refused in enforce, a would-block in monitor); 18020 to 18022 are the refusals of §3.1; 18030 to 18034 are the body-shape rules of §3.2. |
| BK-WAF16 | Request body inspected up to 64 KiB (1 KiB..16 MiB accepted); larger bodies are refused, never passed uninspected. JSON, form and multipart bodies use Coraza's processors. Response bodies are not inspected. |
| BK-WAF17 | The rule set is pinned by Go module versions (Coraza, `coraza-coreruleset/v4`) in `go/go.sum`; a new version is a new release through the canary of S-0012. Build with `-tags no_fs_access`: rules come only from the embedded set, and the image is read-only. |
| BK-WAF18 | The only filters allowed before `ext_proc` are the S-0029 limits (`possessio.l7.identity`, which only writes the internal certificate key, and the token buckets, which only refuse with 429; BK-L7-10) and, immediately before the WAF, the read-only diversion lookup of S-0027 (BK-V18). A route to the deception zone disables `ext_proc` and the main `ext_authz` per route; the divert header is in `internal_only_headers`. A diverted source never sees a WAF refusal while the lookup is up. |
| BK-WAF72 | Methods per application. CRS rule 911100 accepts `GET`, `HEAD`, `POST` and `OPTIONS`. An application that uses more declares them in `apps.env`, `POSSESSIO_APP_n_EXTRA_METHODS` (`PUT`, `PATCH`, `DELETE`, separated by commas); `apps.sh` writes the list as the gRPC metadata `x-possessio-methods` of that application's virtual host and WebSocket route, which the client cannot reach, and the WAF adds it to the list of that request only. Another application keeps its own list, and the content of a declared method is inspected like any other. `-allowed-methods` still changes the list of every application; a declaration adds to it. The console keeps the key and does not edit it. Expected false positives without the key: every `PUT`, `PATCH` and `DELETE` of a REST application, which the readiness window shows as rule 911100 before promotion. To undo, remove the key and apply. |
| BK-WAF73 | A declaration that is not exactly a list of those three methods, each once, is refused by `apps.sh` and the console before anything is written; if one reaches the WAF anyway, or comes twice, it declares nothing and the refusal stays (fails closed). The edge still answers 405 to any method outside its own list (BK-L7-13), so `TRACE` and `CONNECT` cannot be declared. |
| BK-WAF74 | Rule 933180 does not read the path of a file the positive model learned by its exact path: [positive-model.md §11](positive-model.md#11-files-known-by-their-exact-path). |
| BK-WAF75 | A request that only rule 933180 flagged, on such a file, is not a false positive of BK-WAF31: [positive-model.md §11](positive-model.md#11-files-known-by-their-exact-path). |

### 3.1 Backend protocol and local refusals (`BK-WAF40` to `BK-WAF42`, `BK-WAF50`, `BK-WAF69`)

Some static file servers mishandle a request for several byte ranges when one range starts at the end of the file: over HTTP/2 or HTTP/3 they return an extra part read past their buffer, which can carry the server's configuration and keys, and a small part can crash the host (HTTP.sys in IIS is one, CVE-2026-145705). Asking first for the file's 8.3 short name (`/WEB~1.CON`) loads a file the server would never serve into its cache, so that part can carry it. HTTP/1.1 does not take the faulty path. Possessio closes this in two places: Envoy never speaks HTTP/2 or HTTP/3 to a protected application, and the WAF refuses both halves of the request.

| ID | Rule |
|---|---|
| BK-WAF40 | A `Range` or `Request-Range` header with more than one range (a comma after `bytes=`), or more than one `Range` header, is refused: local rules 18020 and 18022, 403 in `enforce`, a would-block in `monitor`. A single range (`bytes=0-1023`, `bytes=1048576-`, `bytes=-500`) passes. Cost: a client that asks for several ranges at once (some PDF viewers do) gets a refusal and must fall back to the whole file. |
| BK-WAF41 | A path with an 8.3 short name (a `~` followed by a digit, after up to three rounds of URL decoding, so `%7e`, `%257e` and `%u007e` are caught) is refused: local rule 18021, same modes. A tilde followed by a letter (`/~user/`, `a~b.txt`) and a tilde in the query pass. |
| BK-WAF42 | Every cluster towards a protected application is HTTP/1.1 only: no `http2_protocol_options`, `http3_protocol_options`, `auto_config`, `use_downstream_protocol_config`, `USE_DOWNSTREAM_PROTOCOL` or ALPN `h2`/`h3`. This holds for the production template, the clusters `deploy/container/apps.sh` writes for each application (the installer's wizard uses it) and `deploy/envoy/envoy.yaml`. Only Possessio's own clusters (`possessio_*`: gate, WAF) use HTTP/2. `go/waf/backendproto_test.go` checks it. |
| BK-WAF69 | The CRS restricted-files list (rule 930130) stays as shipped: `.env` anywhere in the path is refused, 403 in `enforce`, a would-block in `monitor`. This also catches `/static/.env.js` and `/.env.json`, which the diversion to the jail lets through (BK-TRAP24, S-0066): the diversion only decides what goes to deception, not what the WAF accepts. There is no exception on purpose, because a `.env.js` can hold server secrets and scanners look for it. Cost: a front end that publishes its configuration under that name must rename it (`env.js`, `__env.js` and `env-config.js` pass); the readiness window of BK-WAF32 shows the case before promotion. |
| BK-WAF50 | The edge answers only the exact names of each application (its virtual host lists the public name, with and without `:8443`; never `*` nor a wildcard): any other `Host` gets a 404 from the edge and reaches no application. Every route to a protected application rewrites `Host` to a fixed name with `host_rewrite_literal`: the public name by default, or `POSSESSIO_APP_n_BACKEND_HOST` from `apps.env` when the application expects another one. The value the client sent (another case, a port, an internal name) never reaches the backend, and `auto_host_rewrite`, `host_rewrite_header` and `host_rewrite_path_regex` are not used. No `upgrade_configs` turns on `h2c`, so an HTTP/1.1 client never upgrades to cleartext HTTP/2 through the edge (BK-WAF42). Same three configurations as BK-WAF42; `go/waf/backendhost_test.go` checks them. |

These local rules are in the CRS engine, so they follow its mode (BK-WAF30): in `monitor` they only log, with `disruptive=true` so readiness counts what `enforce` would refuse. They are part of the rule set version (`possessio-5`), so a running `monitor` restarts its clock (BK-WAF36).

### 3.2 Body shape (`BK-WAF43` to `BK-WAF46`)

Coraza keeps the first 1000 arguments of a request (query and body together) and drops the rest without inspecting them, so a payload placed after the thousandth argument reached the backend while the same payload as the first argument was refused. PHP's multipart parser failed on many parts, many headers per part or deeply nested field names before any code of the application ran (PHP2Shell, CVE-2026-109618/109619), and the attack sends the body in chunks, without `Content-Length`. Each rule below only adds a refusal and logs no request value.

| ID | Rule |
|---|---|
| BK-WAF43 | A request whose arguments reach the engine's limit is refused (local rule 18030, 413): nothing passes uninspected. `tx.max_num_args` is 255 (local action 18034, CRS's recommended value), so CRS rule 920380 scores a request with more arguments. |
| BK-WAF44 | A field name nested more than 32 levels (`a[b][c]...`, half of PHP's `max_input_nesting_level`) is refused (local rule 18031, 403). |
| BK-WAF45 | A `multipart/*` request without `Content-Length` is refused (local rule 18032, 411). Mobile SDKs send the length of a multipart body they build; a streamed upload of unknown size goes to a route whose WAF settings allow it. |
| BK-WAF46 | A multipart body with more than 600 part headers (two for each of 255 parts, and some room) is refused (local rule 18033, 413). |

Like the other local rules they run in the CRS engine and follow its mode: in `monitor` they log with `disruptive=true`, so readiness counts what `enforce` would refuse. They are part of the rule set version (`possessio-5`). Cost: a form with more than 255 fields is refused in `enforce`; the readiness window of BK-WAF32 shows it as a false positive before promotion.

### 3.3 Control bytes (`BK-WAF67`)

A backend that copies a request value into a C string stops at the first NUL but may keep the original length: nginx builds `root`/`alias` from a variable that way and sends the rest of the buffer back in `$document_root` (CVE-2026-141133, fixed in 1.30.9 and 1.31.11). No signature is needed to stop the whole class: no legitimate request carries a NUL, or most other C0 controls, where the rule below looks.

| ID | Rule |
|---|---|
| BK-WAF67 | A control byte is refused with 400 (local rule 18060) **in every mode**, before the CRS engine, the platform rules, the virtual patches and the positive model: a C0 control (0x00 to 0x1F) or DEL (0x7F), raw or percent-encoded, after up to three rounds of decoding (`%00`, `%2500`, `%25%30%30`) and in the `%uXXXX` form. In the path and in header names every control is refused, TAB, CR and LF included. In the query, in header values and in a body whose `Content-Type` is `application/x-www-form-urlencoded` or JSON (`application/json`, `text/json`, `application/*+json`, also the `\u00XX` escape), TAB, LF and CR pass, because a textarea sends them (a GET form, the `Referer` that carries its URL, a POST form); a raw TAB is the only control a header value may carry. A `multipart/*` body and any other body are not read for this rule (binary uploads). The log line has no request value (BK-WAF22). The edge refuses the same bytes in `:path` before any filter (BK-L7-65), so the path and the query stay covered with the WAF filter removed from the listener, except a control byte whose `%` and digits are themselves encoded (`%25%30%30`), which only the WAF decodes; headers and body need the WAF. |

Unlike §3.1 and §3.2, this refusal does not follow the CRS mode: `monitor` refuses too, because no ordinary client sends these bytes and the readiness window would only count attacks. It is not part of the CRS rule set version. Envoy's own codecs already refuse raw controls in the path, the query and header names and values (raw TAB in a value excepted), and `normalize_path` refuses `%00` in the path; measured with Envoy 1.36.13, HTTP/1.1 and HTTP/2.

### 3.4 Engine.IO long polling (`BK-WAF70`, `BK-WAF71`)

A socket.io client in a browser sends its messages with `POST /socket.io/` and `Content-Type: text/plain`. CRS rule 920420 refuses that type, so every such client was refused in `enforce`, and the edge jail then banned it. Removing the rule on the route would be worse: no body processor reads `text/plain`, so the messages would reach the backend uninspected.

| ID | Rule |
|---|---|
| BK-WAF70 | An Engine.IO v4 polling message is shown to the CRS, the platform rules and the virtual patches decoded, as a JSON body (one object per packet: namespace, data, text of a base64 attachment). It applies only to `POST` on exactly `/socket.io/`, with `EIO=4`, `transport=polling` and an opaque `sid` (`[A-Za-z0-9_-]`, up to 64), each once, one `Content-Type: text/plain` with no parameter but `charset=utf-8`, and no `Content-Encoding`. No CRS rule is removed, the backend receives the request unchanged, and the platform rules and patches also read it as it came. |
| BK-WAF71 | A body outside the grammar keeps its own type, so 920420 refuses it as before: more than 128 packets, JSON that `go/jsonstrict` refuses (duplicate key, more than 16 levels, invalid UTF-8), a control byte, an attachment that is not strict base64 or is not text, a packet only a server sends, or a decoded view above the application's body limit. One such packet refuses the whole body. |

Must fire: `42["search",{"q":"1' UNION SELECT ..."}]` in the first, a middle or the last packet, or in an attachment. Must not fire: `42["message",{"text":"see you at 10"}]`. False positives are those of the CRS on JSON. To go back without a deploy, put the WAF in `monitor`; there is no switch of its own, because without the decoding every polling client is refused. Not covered: Engine.IO 3, another path, binary attachments (still refused) and the frames of a WebSocket, which the WAF does not see (ST-1300). It is part of the rule set version (`possessio-7`), so a running `monitor` restarts its clock (BK-WAF36).

A positive model learned before this rule does not have the `POST` route of `/socket.io/` and refuses polling as `unknown_route` until it is learned again: [positive-model.md §3](positive-model.md#3-requirements).

| ID | Threat | Mitigation | Requirements | Risk |
|---|---|---|---|---|
| ST-1360 | An attack rides in a socket.io polling message, whose `text/plain` body no rule reads, or in a packet or encoding the WAF decodes differently from the backend | The packets are decoded under a strict grammar and every rule reads them; whatever does not decode keeps the refusal of the content type. Residual: a custom Engine.IO path keeps being refused; WebSocket frames are not inspected | BK-WAF70, BK-WAF71 | Medium |

## 4. Logs and request id (`BK-WAF2x`)

| ID | Rule |
|---|---|
| BK-WAF20 | Each match is one line: `possessio-waf rule=<id> severity=<s> disruptive=<bool> tx="<x-request-id>" path="<path without query>"`. |
| BK-WAF21 | The transaction id is Envoy's `x-request-id`, generated by Envoy (`generate_request_id: true`, `preserve_external_request_id: false`); an id outside `[A-Za-z0-9._:-]{1,128}` is replaced by a random one. It joins WAF matches with the access log. |
| BK-WAF22 | No request values in logs: no matched data, no rule message (a rule can expand `MATCHED_VAR` into it), no query string. `SecAuditEngine Off` and `SecDebugLogLevel 0`. |
| BK-WAF23 | The Envoy access log in the reference JSON format has `request_id`, `code`, `flags`, `upstream` and `source`. `source` is an IP address, personal data under LGPD: retention follows the operator's log policy, and the evaluator keeps only counts. In the Compose installation the edge writes this line for **every** request, allowed or not, on its standard output (journal, tag `possessio-edge`), with no path, query or header; the runtime key `possessio.edge_log.readiness` may sample it (default 100 %), which only delays the promotion. |

## 5. From `monitor` to `enforce` (`BK-WAF3x`)

| ID | Rule |
|---|---|
| BK-WAF30 | A new deployment, or a new rule set, starts in `monitor` (`SecRuleEngine DetectionOnly`): every rule runs and logs, nothing is blocked, except the refusals that hold in every mode: a request the WAF cannot read (BK-WAF12), the platform rules (BK-WAF48) and a control byte (BK-WAF67). The mode comes only from the server's own file (`{"mode":"monitor"}`), re-read every 10 s; no request input selects it (BK-X1). An unreadable file keeps the mode in force and raises an alarm. |
| BK-WAF31 | `possessio-waf evaluate` joins the WAF log and the access log of the window. A **false positive** is a request the gate allowed (it reached the backend and `ext_authz` did not refuse it) that the WAF would have blocked (CRS inbound anomaly rule 949110/949111, or a disruptive local rule). Blocks of requests the gate refused, or that never reached it, do not count. |
| BK-WAF32 | Promotion to `enforce` is automatic when all hold: at least 72 h in `monitor`(the floor cannot be lowered), at least 10 000 gate-allowed requests from at least 50 sources, at most 0.1 % false positives (ceiling 1 %), and the same rule set version for the whole window. |
| BK-WAF33 | One source fills at most 5 % of the false-positive budget, so an authenticated attacker cannot hold the WAF in `monitor` by sending allowed payloads (ST-136). |
| BK-WAF34 | `monitor` expires in 30 days and then turns into `enforce` anyway, with an alarm in the last 3 days (S-0003). |
| BK-WAF35 | **No automatic demotion.** In `enforce`, a refusal spike raises an alarm and never switches the WAF back (ST-137). A human demotes by writing the mode file and sets `hold_until` 7 days ahead in the evaluator state, which holds automatic promotion (`ReasonHeld`). |
| BK-WAF36 | A rule set change in `monitor` restarts the clock; in `enforce` it goes through the canary of S-0012 and does not return to `monitor`. |
| BK-WAF37 | Each decision reports the counts and up to 10 CRS rules that contributed most to the false positives, for tuning; never request values. |
| BK-WAF38 | The Compose installation schedules the evaluation (`install.sh apply --systemd`): the root timer `possessio-waf-promote` runs `deploy/container/waf-promote.sh run` every hour. It reads both logs from the journal since `monitor_since`, runs `evaluate` in the image of the running WAF (no network, no capability, read-only, access log streamed) and writes `{"mode":"enforce"}` into the mode file only when the decision is `promote`; `restart` sets the clock and the rule set. Every step goes to `/var/lib/possessio-waf-eval/history.log` and the unit's journal, and a promotion keeps the previous file in `possessio-waf.json.prev`. `waf-promote.sh demote`, or a human writing `monitor` into the mode file, is the demotion of BK-WAF35 (7-day hold). The wizard creates the mode file once and never rewrites it. |
| BK-WAF68 | A person can promote without waiting for the window: `waf-promote.sh now` (root, on the server) runs the same `evaluate`, prints the requests the gate allowed, their sources, the false positives and the ceiling, and asks. `--yes` does not ask and refuses when the false positives are above the ceiling or nothing could be measured; `--force` promotes anyway. The previous mode file is kept as `.prev` and the numbers go to the history. `undo` is the way back of the last `now` or `demote`: it restores the mode file (in place) and the state exactly as they were, so the observation clock and the hold carry on; it refuses when the mode file changed after that command. It does not change the automatic floor of BK-WAF32. |

### Platform rules (`BK-WAF47..49`, `BK-WAF51`)

| ID | Rule |
|---|---|
| BK-WAF47 | An application can be marked with a backend platform (`POSSESSIO_APP_<n>_PLATFORM`; `iis-aspnet` or `php`). The edge sends the mark as gRPC metadata of that virtual host's `ext_proc` stream (`x-possessio-platform`, via `ExtProcPerRoute`); the WAF reads it only from the stream, never from a request header, so a client cannot choose it. An unknown or repeated value is ignored. Applications without a mark are unchanged. |
| BK-WAF48 | A marked application gets its platform's rules in a separate Coraza engine that is always in `enforce`, whatever the CRS mode (`monitor` or `enforce`). The rules only refuse (`deny,status:403`); none allows, skips or changes another rule. Rule ids are local (18040..18049) and their log lines start with `possessio-platform`, so they never count toward the CRS readiness of BK-WAF31. |
| BK-WAF49 | `iis-aspnet` refuses, in the decoded path (`REQUEST_FILENAME`, up to three URL decodings): line and paragraph separators, next line, curly and fullwidth double quotes and CR/LF (18040, a VB.NET statement breaking out of the generated `#ExternalSource` line); a segment of two or more dots followed only by dots or spaces, with `/` or `\` (18041, the legacy `...` traversal); and the same characters in `%uXXXX` form (18042). Ordinary ASP.NET passes: cookieless sessions `(S(...))`, `(X(...)S(...))`, curly quotes in the query string, `WebResource.axd`, file names with `..` inside a segment (ST-723). |
| BK-WAF51 | `php` (a legacy PHP or CGI application that may hand request values to a POSIX shell) refuses, in any request argument (`ARGS`, query and body, decoded once more and lowercased), a shell separator (`;`, `&`, `|`, a newline, a backtick or `$(`), optional spaces or `${IFS}`, an optional absolute path, and a shell command from a fixed list (identity, listing, network tools, interpreters and shells; English words such as `more`, `head`, `find` are left out), followed by the end of the value, a space or another shell metacharacter (18043). CRS paranoia 1 lets `;id` and `&&id` through (CWE-78, found by the legacy battery); free text with `;` or `&` passes (`Tom & Jerry`, `sort=id;desc`). |

## 6. Measurements

Lab `deploy/lab/bench` (profile A, gate, Envoy 1.36.2 with 2 workers, echo backend), 4 vCPU x86 cloud VM, 2026-11-29, allowed `dpop+device` request with a fresh proof, 5 000 requests after 1 000 of warm-up, two rounds (`deploy/lab/bench/measure-waf.sh`). Milliseconds.

| Path | p50 | p99 | req/s, 16 connections |
|---|---|---|---|
| Envoy only (8082) | 1.83–1.92 | 2.38–2.59 | — |
| `possessio-waf` only (8084) | 3.04–3.30 | 4.19–5.13 | — |
| Gate only (8080) | 3.25–3.37 | 4.50–5.22 | 1 435–1 654 |
| **`possessio-waf` + gate (8083)** | **4.41–4.56** | **6.21–6.87** | **833–965** |
| Gate refusal, no token (8080) | 0.48–0.52 | 0.87–0.99 | — |
| `possessio-waf` + gate refusal (8083) | 1.57–1.71 | 2.68–2.94 | — |
| Variant A (wasm) + gate, same lab | 5.19–6.32 | 10.33–10.93 | 530–609 |

The WAF adds 1.0 to 1.3 ms at p50 and 1.0 to 2.4 ms at p99 to an allowed request, and takes about 40 % of the throughput of this 4 vCPU box (Envoy, gate and WAF share it). CPU alone (`go test -bench Inspect`, no network): 0.37 ms for a clean GET and 1.0 ms for a small JSON body. Applying the proof-header exclusion per request with `ctl` instead of once at load cost 1.0 ms per GET (a quarter of the CPU), so the exclusion is a load-time `SecRuleUpdateTargetByTag` (BK-WAF14).

Notes: the bench addresses Envoy by IP, so CRS rule 920350 ("Host header is a numeric IP address") matches and logs on every request, which a real host name does not; the numbers are therefore an upper bound. The variant A row is the `coraza-proxy-wasm` filter (TinyGo, V8, CRS 4.14) measured the same way before it was rejected (S-0021).

## 7. Tests

- `go test -tags no_fs_access ./waf` in `go/`: configuration, inspector (attacks blocked, clean traffic and proof headers allowed, oversize refused, monitor reports would-block, logs without values, fail closed, payload after the thousandth argument, argument count, deep nesting, multipart without length, too many part headers, multi-range and 8.3 short-name refusals in both modes), `ext_proc` over gRPC (headers only, buffered body, streamed body refused, mode swap), readiness (3 days, minimums, false positives, attack traffic ignored, one source capped, rule set change, hold, expiry, no automatic demotion, policy floors) the Envoy drift check, and the HTTP/1.1-only check of every protected application's cluster (production template, `apps.sh`, reference config).
- `deploy/waf/smoke.sh`: real Envoy and `possessio-waf` in enforce, monitor and with the WAF stopped (15 cases).

## 8. Out of scope and next

Response inspection (data leaks) stays out, as in guard.md §2. Next: `doctor` checks of BK-WAF13; differential tests of the WAF's body parsing against the guard's ambiguity check (ST-138); per-route exclusions signed in the policy bundle (BK-R).
