# Browser-side protection: adaptive CSP and script integrity (`BK-CP`)

**English** · [Português (Brasil)](csp.pt-BR.md)

> Draft 0.1.0 · design and code (`go/csp`, `go/cmd/possessio-csp`). Decision: [S-0054](adr/S-0054-csp.md) (proposed). Related: [page-insertion.md](page-insertion.md) (S-0035: the edge only appends to HTML, never script), [waf.md](waf.md), [edge.md](edge.md). Where the two languages differ, English prevails.

## 1. Why

The WAF stops injection on the way in and the gate proves who is asking. Neither protects the browser from what the legacy server sends back. If a file on the legacy server is changed, or a page reflects a script, the browser runs it with the user's session. Nothing in the suite stood between that script and the user.

The edge sees every page and every script on their way out, so it can do two things the legacy application cannot be changed to do:

- **Tell the browser what the page may load and run** (Content Security Policy), learned from the application and approved by an operator, so an injected script is refused by the browser itself.
- **Check each script against the approved version** before it reaches the browser, so a script changed on the server is refused at the edge, even when it comes from the application's own origin, where an origin allowlist would let it through.

Neither changes a byte of the page. CSP is a header; script integrity reads the script and either forwards it untouched or refuses it.

## 2. Where it runs (`BK-CP7x`)

| ID | Rule |
| --- | --- |
| BK-CP70 | `possessio-csp` is an Envoy `ext_proc` server, filter `possessio.csp`, between the WAF and the gate. On the way in it answers the report endpoint before the gate; on the way out it sees the legacy application's response after the gate. |
| BK-CP71 | Out of service means refusal (`failure_mode_allow: false`, 503), as with the WAF. The server asks Envoy for a body only where it needs one (`allow_mode_override`): the report body, the pages of a learning route and the scripts of a checked route. Everything else costs one header round trip. |
| BK-CP72 | The ext_proc hop is mTLS with SPIFFE callers off loopback (BK-H50), as for the WAF and the gate. |

## 3. Policy, versions and approval (`BK-CP0x`, `BK-CP5x`)

| ID | Rule |
| --- | --- |
| BK-CP01 | A policy file lists applications by host, each with routes by path prefix (longest wins). A route has an `enforce` policy, a `reportOnly` policy, or both (the usual step: the current policy enforced, the next one reported). |
| BK-CP02 | The file is read strictly: duplicate keys, unknown fields and unknown directives are refused. |
| BK-CP03 | A policy value is at most 4 KiB of printable ASCII, without commas (a comma starts a second policy) and without stray quotes; each directive once. |
| BK-CP04 | An enforced policy that keeps `'unsafe-inline'`, `'unsafe-eval'`, `'unsafe-hashes'`, `*`, `http:`, `https:`, `data:` or `blob:` as a script source is refused unless the route names an owner and a reason (`unsafeAccepted`). A report-only policy may carry them: it blocks nothing. |
| BK-CP05 | The report destination is a fixed path under `/__possessio/` (default `/__possessio/csp-report`). |
| BK-CP50 | Versions live on the edge machine: `versions/<n>.json` (never rewritten), `current`, and `history.jsonl`. |
| BK-CP51 | `possessio-csp approve -by -reason` validates a file and stores it as the next version, which goes into force within 5 s. The number written in the file is replaced. |
| BK-CP52 | `possessio-csp rollback -by -reason` returns to the version in force before the current one. Approvals push, rollbacks pop: two rollbacks walk back two versions. |
| BK-CP53 | Each history line carries the SHA-256 of the version and of the previous line. The server applies a version only if it is the top of the replayed history and its file still has the approved digest; otherwise it keeps the version in force and raises an alarm. At start, with no valid version, it does not start. |
| BK-CP54 | `serve` only reads the store. It is written by the operator (`approve`, `rollback`) and by `possessio-csp auto` under BK-CP80..CP92, each version with its author and reason. |

## 4. The headers (`BK-CP1x`)

| ID | Rule |
| --- | --- |
| BK-CP10 | The edge appends `Content-Security-Policy` and `Content-Security-Policy-Report-Only`; it never replaces or removes the application's own. Browsers enforce every policy present, so the edge's can only tighten. |
| BK-CP11 | Each policy gets `report-uri` and `report-to` towards the edge, unless it already names its own, and the response gets `Reporting-Endpoints`. With `report-to`, Chromium uses only the Reporting API, which delivers only over HTTPS; the edge is always HTTPS in production. |
| BK-CP12 | Headers go only on HTML documents (`text/html`, `application/xhtml+xml`), any status (an error page can reflect a script too). Scripts started as workers get no policy from the edge. |

## 5. Reports (`BK-CP2x`)

| ID | Rule |
| --- | --- |
| BK-CP20 | `POST /__possessio/csp-report` on any host the edge serves is answered by the edge (204) and never reaches the gate or the legacy application. Other methods get 405. |
| BK-CP21 | Limits: body up to 16 KiB, at most 20 reports per Reporting API batch, 20 reports in a burst per client address refilled at one every 2 s, 400 in a burst for all. Over the limit: 413 or 429 and a `csp.report.dropped` line. The reference Envoy has its own route for the endpoint with a 16 KiB buffer, so a larger body is refused before it reaches `possessio-csp`, with or without `content-length`. The body is read only by the strict parser (`jsonstrict`), never by `encoding/json`: duplicate or unknown members, wrong types, trailing data and invalid UTF-8 refuse the report (400). Other report types in a Reporting API batch are skipped without reading their body. The event log, the state files and the store are read the same way. |
| BK-CP22 | Minimization: the query string and fragment are dropped; a foreign URL keeps only its origin, a same-origin URL its path; the script sample, referrer, copy of the policy and user agent are never kept. Reports about hosts the edge does not protect are not recorded. |
| BK-CP23 | A report is a signal anyone can forge. It never authorizes a source and never changes a policy. |
| BK-CP24 | A violation is written once; repeats are counted and written as one summary a minute (`csp.violation.repeat`). The table is bounded; past it, new violations are counted as dropped. |

## 6. Learning and the candidate (`BK-CP4x`)

| ID | Rule |
| --- | --- |
| BK-CP40 | On routes with `learn`, the edge reads each HTML page with the Go team's tokenizer, without changing it, and records what it loads or runs: external scripts, hashes of inline scripts and styles, stylesheets, images, frames, form actions, objects, `<base>`, inline event handlers, `javascript:` links and a `<meta>` policy. |
| BK-CP41 | Pages and scripts are read up to `maxScriptBytes` (default 2 MiB). Over that, the inventory of the page is marked partial. |
| BK-CP42 | `possessio-csp candidate` turns the log into one candidate per route: a strict baseline (`default-src 'self'`, `object-src 'none'`, `base-uri 'self'`, `frame-ancestors 'self'`…) plus each source actually observed, with where it came from (page or report), how many times and since when. |
| BK-CP43 | A candidate is a proposal. `candidate -as-policy` prints the version in force with each candidate as the route's report-only policy; the operator reviews and approves it like any version. Promotion to `enforce` is always an approval. On routes with `promote: manual` this is the only way to `enforce`. |
| BK-CP44 | `'unsafe-inline'`, `'unsafe-eval'`, `'unsafe-hashes'` and wildcards are never proposed. Inline event handlers, `javascript:` links and style attributes are reported as notes: enforcing the policy breaks them, and the operator decides (styles are a lower risk than scripts). |
| BK-CP45 | A script path seen with more than one digest while learning is listed as a conflict, not proposed: a compromised server may have been serving a changed script during the learning window. |
| BK-CP46 | Contamination: an item enters the inventory only after `learnClients` distinct client addresses (default 2) received it, and a piece of the page whose text came from the request target (path and query, decoded) is never learned. A reflected injection, seen by the attacker alone and copied from the URL, does not become an approved hash. |

## 7. Script integrity (`BK-CP3x`)

| ID | Rule |
| --- | --- |
| BK-CP30 | Per route, `scripts.mode` is `off`, `monitor` or `enforce`, with `approved` mapping a script path (without query) to one or more SHA-256 digests of its content. |
| BK-CP31 | In `enforce`, Envoy holds the whole script (buffered) and the edge forwards it only if its digest is approved. The route that serves scripts needs a buffer of at least `maxScriptBytes`. |
| BK-CP32 | In `monitor` the script is read as it streams and forwarded untouched; differences are recorded. |
| BK-CP33 | A changed script (`script.changed`), an unlisted one (`script.unlisted`, unless `unlisted: "allow"`) and one the edge cannot read in full (`script.unverifiable`) are refused with 403 in `enforce`, and recorded in both modes, once per path, digest and version. |
| BK-CP34 | The digest is over the decoded content. The edge reads identity, gzip and deflate, and on checked or learning routes narrows the request's `Accept-Encoding` to those, so the legacy application does not answer with brotli or zstd. |
| BK-CP35 | Several digests per path are allowed while a new version of the application rolls out; the old one is removed with the next approval. |
| BK-CP36 | Script integrity is the defence against a changed file on the legacy server. CSP alone cannot stop it: the file comes from the application's own origin, which every useful policy allows. |

## 8. Visibility (`BK-CP6x`)

| ID | Rule |
| --- | --- |
| BK-CP60 | Events (JSONL, file `0600`, rotated at `-events-max-bytes`): `csp.violation`, `csp.violation.repeat`, `csp.report.dropped`, `csp.inventory`, `script.seen`, `script.changed`, `script.unlisted`, `script.unverifiable`, `script.denied`, `csp.route.clients`, `csp.policy.version`, `csp.policy.alarm`. |
| BK-CP61 | The console shows the version in force and its history, the routes and their modes, violations by route and blocked source, scripts refused or changed, the candidate, and the automatic promotion and the subscription (BK-CP84, BK-CP93). It never approves: approval runs on the edge machine. |

## 9. Automatic promotion and the subscription (`BK-CP8x`, `BK-CP9x`)

How a route leaves report-only: by itself after a clean window, at once when the deployment is under attack, or by an operator on routes marked `manual`. What the edge discovers about compromised items is shared with the subscribers' central, as a subscription service.

| ID | Rule |
| --- | --- |
| BK-CP80 | Each route has `promote`: `auto` (default) or `manual`. `possessio-csp auto` is a separate process with write access to the store; `serve` keeps read-only access. Every automatic version goes into the history with the author `possessio-csp auto` and its reason, and is undone with `rollback` like any other. |
| BK-CP81 | Clean window, outside an attack. A learning route goes to `enforce` when (a) its learning, counted from the first event of the route in the logs read, has lasted `auto.minDays` (default 14, minimum 7), (b) the candidate has not changed, with no new source and no new script digest, for `auto.quietDays` (default 7), and (c) at least `auto.minClients` distinct client addresses (default 50) loaded its pages (`csp.route.clients`). No standard fixes this window: the usual practice is to keep report-only until the reports stop showing legitimate resources. Two weeks cover two weekly cycles (weekly pages, jobs and reports); a deployment with monthly pages raises `minDays` to 35. Logs lost to rotation shorten what is read and only delay the promotion. |
| BK-CP82 | Outside an attack a route is not promoted while enforcing would break something: inline event handlers or `javascript:` links in its pages, or a script seen with more than one version. It shows "needs an operator". Reflected pieces never count (BK-CP46), so a crafted link cannot hold a route back. |
| BK-CP83 | Under attack (the posture of the possessio-l7 runtime layer is `paranoia`, read with `-posture-root`), every automatic route still learning is promoted in the first round, with only what was first seen before the start of the attack minus `auto.attackLookbackMinutes` (default 60; 0 allowed). What appeared later is left out and listed. A route with nothing learned gets the same-origin baseline. Breakers do not hold the promotion back under attack. The promoted version stays after the attack ends; the operator undoes it with `rollback`. |
| BK-CP84 | Each round writes `<state>/auto-status.json`: the version, whether the deployment is under attack and since when, the state of each route (promoted, waiting with the earliest date, needs an operator, manual, enforced) and the subscription. The console shows it. |
| BK-CP85 | `possessio-csp auto` reads the event log incrementally and across rotation; a partial line waits for the next round. |
| BK-CP90 | Indicators of compromise, classified by the edge itself: an approved script whose content changed (`script.changed`), a script on the central's list served by the legacy server (`script.denied`), and a foreign origin blocked at least 5 times by an enforced policy on script, connect, frame or form directives. Report-only violations and extension schemes never count. An indicator carries only kind, value (the script's SHA-256 or the origin), directive, reason, count and first and last time: no application, route, path, page or client. |
| BK-CP91 | Indicators are a subscription service. With a license token (`-license-file`, the token kept by the license manager), `possessio-csp auto` classifies them and sends them by POST to `-central-url`, over mTLS with the sync certificate and the token in the `possessio-license` header; the central checks the entitlement (BK-LC33). Without a token nothing is classified, kept or sent, and the protection itself does not change. Unsent indicators wait in `<state>/indicators.pending.json` (at most 10 000). |
| BK-CP92 | The central's list. `-feed` names a file `{"v":1,"deniedScripts":[…]}` delivered by the signed channel of the control plane. New digests become a version with `deniedScripts`, and a script with one of them is refused (403) on every route that checks scripts, in `monitor` as in `enforce`. While the list is not empty, `monitor` routes buffer scripts like `enforce`. Only with the subscription. |
| BK-CP93 | The console shows whether the subscription is on, how many indicators were sent and how many wait, and how many scripts of the list are refused. |

## 10. Threats

| ID | Threat | Mitigation | Rules | Residual |
| --- | --- | --- | --- | --- |
| ST-640 | A script changed on the legacy server runs in every user's browser | Digest of each script checked at the edge; refused in `enforce` | BK-CP30..CP36 | Low on checked routes; High where `scripts.mode` is off |
| ST-641 | A reflected or stored injection runs a script in the page | Approved CSP without `'unsafe-inline'`; inline scripts allowed only by hash | BK-CP04, BK-CP10 | Medium (script gadgets in allowed code, pages left in report-only) |
| ST-642 | An injected script sends data out | `connect-src`, `img-src`, `form-action` to observed destinations only | BK-CP42 | Medium (CSP does not close every channel, such as navigation) |
| ST-643 | The learning window is poisoned so the attacker's script is proposed | Distinct-client threshold, reflection filter, conflicts not proposed, operator approval, notes for what is never proposed | BK-CP43..CP46 | Medium (a stored injection seen by many clients during learning needs the operator's review) |
| ST-644 | Report flood fills the disk or hides real reports | Size and rate limits, dedup with counts, bounded tables, rotated log | BK-CP21, BK-CP24, BK-CP60 | Low |
| ST-645 | Forged reports push a source into the policy | Reports are signals; candidates are proposals; approval by a person | BK-CP23, BK-CP43 | Low |
| ST-646 | Reports leak personal data (tokens in URLs, script samples) | Minimization before writing | BK-CP22 | Low |
| ST-647 | A policy breaks the application | Report-only first, candidate from the application's own pages, approval, rollback in one command | BK-CP43, BK-CP52 | Medium |
| ST-648 | A policy file edited in place, or a `current` pointing elsewhere, weakens protection silently | History chained by SHA-256, digest checked before applying, alarm and the version in force kept | BK-CP53 | Low (root on the edge machine can rewrite everything; host hardening, S-0053) |
| ST-649 | The edge stops forwarding scripts (unverifiable encoding, size, failure) | Encodings narrowed, size limit with its own route buffer, `monitor` first, 503 on failure like the WAF | BK-CP31, BK-CP34, BK-CP71 | Medium (in `enforce` an unverifiable script is refused on purpose) |
| ST-650 | The tokenizer becomes a target for crafted HTML | Read only, size cap, fuzzed in CI; the page is forwarded whatever happens | BK-CP40, BK-CP41 | Low |
| ST-651 | Header injection through a policy value | Printable ASCII, no comma or stray quote, known directives only | BK-CP03 | Low |
| ST-652 | A patient attacker feeds the clean window so the automatic promotion carries their source | Two weeks, a week without change, 50 distinct clients, distinct-client threshold per item, reflection filter, conflicts and breakers wait for an operator, history and rollback | BK-CP46, BK-CP81, BK-CP82 | Medium (a stored injection seen by many clients for weeks; `promote: manual` on the most sensitive routes) |
| ST-653 | The promotion under attack breaks the application or carries the attacker's script | Only what was seen before the attack minus the lookback; the rest is listed; rollback | BK-CP83 | Medium (breakage accepted under attack; an injection older than the lookback) |
| ST-654 | A forged posture forces the promotion, or keeps it off | The posture comes from the operator's runtime layer, written by the verified sync (BK-O10), never from requests; a missing or unreadable file counts as attack, which only tightens | BK-CP83 | Low |
| ST-655 | Indicators leak the customer's data to the central or to other subscribers | Only a digest or an origin, never application, path, page or client; mTLS; only with the subscription | BK-CP90, BK-CP91 | Low (an origin shows a third party the customer's page was made to load) |
| ST-656 | A poisoned central list refuses the application's own scripts | Digests only, never origins or paths; delivered by the signed channel; one version per change, with history and rollback; refusals counted on the console | BK-CP92 | Medium (a compromised central can deny the scripts it lists) |

## 11. Not done here

- **Rewriting pages to add a nonce** to trusted inline scripts. It would change the bytes of the page, which S-0035 forbids for anything but appended comments, links and hidden inputs, and a nonce added to every script would authorize the injected ones too. Inline scripts are allowed by hash instead. What is lost: an inline script whose text changes on every response (a token, a user name, a timestamp written into it) has no stable hash, so that page cannot reach `enforce` without the application moving the script to a file or the operator accepting `'unsafe-inline'`; and without nonce or hash on external scripts `'strict-dynamic'` is not available, so the policy lists origins, which a script gadget on an allowed host can bypass. Against a compromised server a nonce would not help: the server issues it.
- **Subresource Integrity attributes** in the page, for the same reason. Script integrity at the edge covers the application's own scripts. What is lost: third-party scripts loaded from another origin (a CDN, an analytics or chat provider) are limited by origin only; if that provider is compromised, the browser runs the changed script. The central's list (BK-CP92) refuses known compromised digests only when the script passes through the edge. Against a compromised server SRI would not help either: the attacker changes the page and the hash together.
- **`'strict-dynamic'` and Trusted Types**: possible later, per application, once the chain of trust of its scripts is known.
- **Workers**: the edge adds no policy to worker scripts.
- **Injections in request bodies** (stored through a POST): the reflection filter reads the request target only; the distinct-client threshold and the operator's review remain.

## 12. Laboratory

`deploy/lab/csp/lab.sh` runs a deliberately vulnerable legacy page (reflected injection, and a switch that changes its script the way an intruder would), `possessio-csp`, Envoy and Chromium:

| Step | Passes when |
| --- | --- |
| A. Learning in report-only | Nothing is blocked; the injected script runs and its report arrives; the injected script is not learned |
| B. Candidate approved in `enforce` | The legitimate page works (its script and its inline script run); the injected script and the injected event handler are blocked; the enforcement report arrives |
| C. Script changed on the legacy server | The edge refuses it with 403; the cookie-reading code never runs; `script.changed` recorded |
| D. Rollback | The previous version is back in force within 5 s |
| E. Under attack | With the posture in `paranoia`, `possessio-csp auto` promotes the learning route in the first round; the legitimate page keeps working and the injected script and handler are blocked |
