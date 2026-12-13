# Page insertion: decoys, form tickets and signed receipts (`BK-Y`)

**English** · [Português (Brasil)](page-insertion.pt-BR.md)

> Draft 0.2.0 · decoys (§2, §3) implemented in `go/decoy` and `possessio-decoy`, on by default, diverting to the zone (§10); form tickets and receipts (§4, §5) still design only. Decision: [S-0035](adr/S-0035-page-insertion.md) (accepted). Related: [deceive.md](deceive.md), [guard.md](guard.md), [web-and-passkey.md](web-and-passkey.md) (step-up bound to the operation, BK-W12, BK-W30), [bot-score.md](bot-score.md) §8. Where the two languages differ, English prevails.

## 1. Why

Three things the legacy application cannot be changed to do, and that the edge can do for it because every page and every form passes through it:

- **Decoys.** Plant things in the real pages that no person ever touches. Whoever touches one is an attacker, with certainty, without a signature or a threshold.
- **Form tickets.** Accept a form submission only from someone who actually opened the form. A ready-made exploit that fires the request directly fails, whatever the flaw.
- **Signed receipts.** Let a high-value action (password change, e-mail change) reach the legacy application only when the device signed that exact request, and keep the proof.

Without this, the suite forwards the legacy response untouched. The maintainer allowed one exception: the edge may **add** content to HTML responses. It never replaces or removes, and it never adds script.

## 2. The insertion engine (`BK-Y1x`)

| ID | Rule |
| --- | --- |
| BK-Y10 | Insertion happens only in responses with `Content-Type: text/html`, status 200, on routes where the operator turned it on. Default is off per route. |
| BK-Y11 | Insertion only appends nodes: HTML comments, `<a>` elements, and `<input type="hidden">` inside an existing `<form>`. It never changes, reorders or removes a byte the backend sent, and never inserts `<script>`, `<style>`, event attributes, `<iframe>`, `<img>` or anything that loads a resource. |
| BK-Y12 | The engine decompresses, inserts and recompresses with the encoding the client accepted, and rewrites `Content-Length`. `ETag` is weakened (`W/`) on responses it changed. Responses with `Content-Security-Policy` need no change, because nothing inserted executes or loads. Responses with integrity metadata covering the whole document (signed exchanges) are passed through. |
| BK-Y13 | The HTML is tokenized by a strict streaming tokenizer with limits (document up to `maxBytes`, default 2 MiB; nesting up to 512). On any doubt (limit reached, malformed form, unknown encoding, tokenizer error) the original response is forwarded byte for byte and `insert.passthrough` is recorded with the reason. Insertion never fails a request. |
| BK-Y14 | Insertion runs in the response path of `ext_proc`, after the backend and before the output guard measures the response ([output-ceilings.md](output-ceilings.md) BK-Q30 counts the backend's bytes, not the inserted ones). Added latency budget: 1 ms p99 for a 200 KiB page. |
| BK-Y15 | Inserted values are derived from a per-deployment key, the session and the route with a keyed MAC; the gate recognizes them without storing them. The key rotates with the policy bundle; the previous key is accepted for the ticket lifetime. |
| BK-Y16 | Responses the engine changed are marked `Cache-Control: private` when the backend allowed shared caching, because inserted values are per session. A route whose pages must stay shared-cacheable cannot have insertion. |
| BK-Y17 | Every inserted field and parameter is removed from the request before it reaches the backend. The backend never sees a ticket or a decoy. |

## 3. Decoys (`BK-Y2x`)

| ID | Kind | How it appears | What trips it |
| --- | --- | --- | --- |
| BK-Y20 | Hidden link | An `<a>` outside the visible area, `aria-hidden="true"`, `tabindex="-1"`, `rel="nofollow"` | A request for that path |
| BK-Y21 | Commented route | An HTML comment that mentions an administrative path that does not exist | A request for that path |
| BK-Y22 | Tempting parameter | A hidden input with a tempting name and value (for example a disabled administrator flag) | The field coming back with a **different** value |
| BK-Y23 | Fake credential | A comment with a fake access key | The key appearing anywhere in any request |

| ID | Rule |
| --- | --- |
| BK-Y24 | A decoy trips only on a deliberate act. A hidden field that returns with its original value trips nothing: password managers, autofill and assistive technology read and resend hidden fields. |
| BK-Y25 | Decoy paths, names and values vary per session (BK-Y15) and are drawn from the operator's vocabulary plus names learned from the application's own routes, so they look native. No decoy path may collide with a real route: the generator checks the route table and the sensor's file map when present. |
| BK-Y26 | A tripped decoy marks the session, device and address as a high-confidence signal: the session is diverted to the deception zone (BK-V10), its traffic stops teaching (BK-Q20), and `decoy.tripped` goes to the SIEM with the kind and the hashed subject. |
| BK-Y27 | Exception list: origins and devices declared by the operator (contracted penetration test, monitoring) trip decoys in record-only mode. The list is in the signed bundle, each entry with an owner and an expiry. |
| BK-Y28 | Decoys are served only on authenticated routes behind the gate, so search engine crawlers never see them. |
| BK-Y29 | Decoys inside the legacy database are out of scope (maintainer's decision: nothing is changed in the legacy system). |

## 4. Form tickets (`BK-Y3x`)

| ID | Rule |
| --- | --- |
| BK-Y30 | In each `<form method="post">` of a route with tickets on, the engine appends a hidden input `possessio-ticket` whose value binds: session, device when there is one, the form's resolved action URL, issue time, and a nonce. |
| BK-Y31 | On submission the gate checks the ticket (MAC, binding, age up to `ticketMinutes`, default 30, single use through the shared `jti` cache) and removes it (BK-Y17). |
| BK-Y32 | Without a valid ticket, in `enforce`, the submission is refused with `403` `ticket.MISSING`, `ticket.EXPIRED`, `ticket.REPLAYED` or `ticket.MISMATCH`. An expired ticket on an otherwise clean session gets a page that reloads the form instead of a bare refusal. |
| BK-Y33 | Modes per route: `off`, `monitor`, `enforce`. In `monitor` the gate counts submissions that would be refused. Promotion to `enforce` is automatic after 14 days with zero would-be refusals from clean sessions and at least 100 clean submissions; otherwise the route stays in `monitor` and `doctor` lists it. |
| BK-Y34 | Routes called directly by partners or by the application's own scripts are declared `direct` and never get tickets. |
| BK-Y35 | Multiple tabs and the back button work: several tickets per session may be live at once, each single use. |
| BK-Y36 | In `paranoia`, every route with a form the engine could read goes to `enforce`, including those still in `monitor`. |

## 5. High-value actions and signed receipts (`BK-Y4x`, `BK-Y5x`)

| ID | Rule |
| --- | --- |
| BK-Y40 | Discovery: reading the forms that pass, the engine marks as candidates the `POST` forms with an `<input type="password">` or `<input type="email">`. |
| BK-Y41 | Classification by shape: one password field with a user field is `login`; two or three password fields are `password-change`; an e-mail field on a page served to an authenticated session is `email-change`. |
| BK-Y42 | Where the page is built by script and no form passes, discovery uses the field names of the request (`password`, `senha`, `passwd`, `email`, `e-mail` and operator additions) on `POST`, `PUT` and `PATCH`. |
| BK-Y43 | Discovered `password-change` and `email-change` routes enter `monitor` by themselves and are listed in the console. The operator can add routes by hand (transfer, payee registration) and remove a wrong classification. Discovery never puts a route in `enforce` by itself outside `paranoia`. |
| BK-Y44 | `login` routes do not get a receipt: possession proof already covers them. Discovery of the login route is used to apply the `sensitive` class limits of S-0029 to it. |
| BK-Y50 | A request to a high-value route in `enforce` is held, and the gate asks the client for a receipt over a digest: route, method, account, a salted hash of the canonical field names and values, and a nonce. Secrets (passwords) enter only as a salted hash; the receipt never contains them. |
| BK-Y51 | Native app: the SDK signs with the device key after user verification. Browser: a WebAuthn assertion whose challenge is the digest (BK-W12). The gate verifies, recomputes the digest from the held request, and only then forwards it. |
| BK-Y52 | Without a valid receipt the request is not forwarded: `403` `receipt.REQUIRED` with the challenge, or `receipt.MISMATCH`. |
| BK-Y53 | An account with no enrolled device and no passkey cannot sign. It follows the existing first-enrollment path before a high-value action. `doctor` reports how many accounts are in that state before a route goes to `enforce`. |
| BK-Y54 | The receipt ledger records account, device, route, time, digest and signature for `receiptDays` (default 90), append-only, written only by the gate. It holds no content in clear. It is personal data and follows the retention and region rules of the audit trail (S-0019). |
| BK-Y55 | In `paranoia`, the discovered routes still in `monitor` go to `enforce`. |

## 6. Visibility (`BK-Y7x`)

| ID | Rule |
| --- | --- |
| BK-Y70 | Events: `insert.passthrough`, `decoy.tripped`, `ticket.refused`, `highvalue.discovered`, `receipt.issued`, `receipt.refused`. |
| BK-Y71 | The console lists: routes with insertion and the share of pass-through; active decoy kinds and who tripped them; routes with tickets, their mode and would-be refusals; discovered high-value routes with their classification; the receipt ledger searchable by account and device. |

## 7. Threats

| ID | Threat | Mitigation | Rules | Residual |
| --- | --- | --- | --- | --- |
| ST-310 | Insertion breaks a page or a form | Append only, strict tokenizer, pass-through on doubt, per-route opt in, `monitor` first for tickets | BK-Y11, BK-Y13, BK-Y33 | Medium |
| ST-311 | The insertion engine becomes a parser target (huge or malformed HTML from a compromised backend) | Limits, streaming tokenizer, fuzzing in CI, pass-through never fails the request | BK-Y13 | Medium |
| ST-312 | A legitimate user or tool trips a decoy (autofill, assistive technology, crawler, contracted test) | Deliberate act only, hidden from assistive technology, authenticated routes only, exception list | BK-Y24, BK-Y27, BK-Y28 | Low |
| ST-313 | The attacker learns to recognize decoys and avoids them | Per-session values, native-looking vocabulary, several kinds | BK-Y25 | Medium (accepted: avoiding decoys still constrains the attacker) |
| ST-314 | Inserted per-session values are served to another user from a shared cache | `Cache-Control: private` on changed responses; no insertion on shared-cacheable routes | BK-Y16 | Low |
| ST-315 | A ticket is stolen or replayed (cross-site script in the legacy page reads the hidden field) | Bound to session, device and action; single use; short life | BK-Y30, BK-Y31 | Medium (a script running in the page acts as the user: outside this spec) |
| ST-316 | An attacker opens the form first and then fires the exploit with a valid ticket | Tickets stop ready-made and blind exploits only; contracts, WAF and path signal still apply | BK-Y32 | High (accepted) |
| ST-317 | Discovery misclassifies a form and a receipt blocks a normal action, or misses a high-value one | `monitor` first, console review, operator overrides | BK-Y41, BK-Y43 | Medium |
| ST-318 | The receipt ledger leaks who changed what and when | Digests only, append-only, gate-only writer, retention | BK-Y50, BK-Y54 | Low |
| ST-319 | The user is led to sign a receipt for an operation they do not understand | The prompt shows the operation in words; the digest binds route, account and values; the server recomputes | BK-Y50, BK-Y51, BK-W30 | Medium |

## 8. Not done here

- Inserting script, or any behavioral library, into legacy pages ([bot-score.md](bot-score.md) §8 stands).
- Rewriting or removing backend content, encrypting identifiers in pages.
- Pages built entirely by script in the browser: no form passes through the edge, so decoys of kind BK-Y22 and tickets do not apply; BK-Y42 covers discovery only.
- Decoys in the legacy database.

## 9. Laboratory tests proposed

| ID | Test | Pass when |
| --- | --- | --- |
| YT-01 | Replay the 657 real browsing profiles with insertion on every page | Zero decoys tripped, zero ticket refusals, pages render identically (visual diff) |
| YT-02 | Run the lab's attack scripts, which post directly | Every direct post is refused by the ticket in `enforce` |
| YT-03 | Run the offensive agent against the lab | At least one decoy trips before the first real finding |
| YT-04 | Feed malformed and oversized HTML from a stub backend | Original bytes forwarded, `insert.passthrough` recorded, no crash (fuzz target) |
| YT-05 | Password change with and without a receipt | Forwarded only with a valid receipt; the ledger has the digest and no secret |
| YT-06 | Password manager and screen reader on a page with decoys | No decoy trips |

## 10. Implementation of the decoys (`go/decoy`, `possessio-decoy`)

What exists, and the choices the rules above left open.

**Where it runs.** `possessio-decoy` is an Envoy `ext_proc` server of its own, listed after the deceive lookup and before `possessio-waf`. On the way in it sees the request before the WAF, so a request that touches a decoy can be sent to the zone the same way the lookup does it (S-0027): it sets the internal `possessio-deceive-divert` header and asks Envoy to pick the route again. On the way out it is the last filter to touch the response, so the output guard counts only backend bytes (BK-Y14, BK-Q30). It does not change the deceive package, the gate or the telemetry catalog: its events are JSON lines on standard output (`decoy.tripped`, `decoy.diverted`, `insert.passthrough`); wiring them to the catalog is a follow-up.

**Tokens without state (BK-Y15).** Every link path, comment route and fake key ends in a 26-character token: kind, day, a 5-byte keyed tag of the subject the page was served to, and 8 bytes of HMAC-SHA-256 under the installation key. Recognizing one needs nothing stored. The key ring holds up to four keys, the first mints, all verify. A token older than `token_days` (default 30) no longer trips. Because the token carries the subject tag, a decoy that comes back from another subject is reported with `same_subject=false`: the page leaked or was relayed.

**Subject.** The device header when something before the engine sets it, else the client certificate fingerprint Envoy writes, else the legacy session cookie. No subject, no insertion (BK-Y28).

**The four decoys.** The link is `<a href=… hidden aria-hidden="true" tabindex="-1" rel="nofollow noopener">`: the `hidden` attribute hides it without an inline style, so no `style-src` change is needed (BK-Y12). The comment route goes right after `<body>`; link and fake key right before the real `</body>`; the field right after the opening tag of the first URL-encoded `POST` form outside `<template>`. Field names come from the vocabulary and never take a name the backend uses (the operator's `real_fields` plus every name seen in a served form); the original value is `false` or `0`, and only a different value trips (BK-Y24). The field is removed from every URL-encoded form body before the backend (BK-Y17), in every mode.

**When it inserts.** `GET`, status 200, `text/html` in an ASCII-compatible charset, route listed and not `shared_cache`, a `Content-Length` within `max_bytes`, `identity` or `gzip`. Anything else passes untouched: no length (chunked), brotli or zstd, `Cache-Control: no-transform`, `Content-Range`, an integrity header over the body (`Content-Digest`, `Repr-Digest`, `Digest`, `Content-MD5`), UTF-16, a frameset, a document without a closing `</body>`, nesting over `max_depth`, a tokenizer error, or the tokenizer not accounting for every byte. JSON, APIs and assets are never buffered nor reported. An altered response gets the new `Content-Length`, a weak `ETag` and `Cache-Control: private` (dropping `public`, `s-maxage` and `proxy-revalidate`).

**Modes.** `enforce` is the default, by the maintainer's decision: people and legitimate applications never touch a decoy (BK-Y24, BK-Y28), so there is no learning period to wait for. In `enforce` a trip marks the session, certificate, device and address (BK-Y26, address optional) for `mark_minutes` (default 60) and diverts the request; later requests of a marked key are diverted too. The zone also receives `possessio-deceive-decoy: <kind>;same=<0|1>`. The exception list (BK-Y27) takes a CIDR or a device, an owner and an expiry; a trip there is logged with `action=exception` and nothing else. `observe` inserts, recognizes and logs without diverting anybody, for an operator who wants to watch first. `off` does nothing. The mode file is re-read every 10 seconds.

**Measured.** Unit tests (among them a strict nonce CSP left byte for byte with nothing executable inserted, a legitimate page without `Content-Length` left identical, and a CSRF form that keeps working with the decoy), a fuzz target on the injector (no input produced anything but the original or the original with decoys in between), and `possessio-decoylab`: 50 ordinary users that follow only visible links and resubmit every hidden field trip nothing in either mode and the backend never sees a decoy field; an attacker trips all four kinds; a relayed link is reported as issued to another client; in `enforce` the attacker lands in the zone and stays there. Insertion into a 200 KiB page takes about 1.5 ms on an Apple M-series laptop, over the 1 ms budget of BK-Y14; see residuals.

**Residuals.** Chunked HTML pages are passed through (Envoy would fail a buffered body over its buffer limit, so only bodies with a known length are buffered). The in-memory marks are per instance; several edge instances need a shared store behind the same two calls. Learned field names are per process: right after a restart, a backend field with a vocabulary name could be treated as a decoy until its form is served once (list such names in `real_fields`). A browser extension that fetches every link of a page would trip the link decoy and send its user to the zone; such a client goes on the exception list, or the route runs in `observe` while it is checked. Not yet run against real Envoy: the `ext_proc` behaviour is reproduced by the lab's edge, and an Envoy fixture is in `deploy/lab/decoy/`.
