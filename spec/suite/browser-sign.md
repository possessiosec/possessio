# Transparent browser signature for legacy web apps

**English** · [Português (Brasil)](browser-sign.pt-BR.md)

ADR: [S-0046](adr/S-0046-browser-sign.md). Rules `BK-BS01..BS52`. Threats `ST-490..ST-509` and `ST-950..ST-954` (§8). Code: `go/bsig`, `go/gate/bsig.go`, `go/cmd/possessio-bslab` (lab). Browser battery: `tools/bsig-lab/browsers.ts`.

## 1. Problem

A legacy web app keeps the session in a cookie or, in a single-page app, in a token that the JavaScript sends in the `Authorization` header. Whoever steals the cookie or the token (malware, an extension, XSS, a proxy) uses the session from another browser and the server cannot tell. The app does not change, the user installs nothing and clicks nothing. DBSC solves this only in Chrome with a TPM; DPoP needs an SDK in the app.

## 2. The solution in one sentence

The gate serves the browser a bootstrap page that registers a Service Worker. The SW creates a **non-extractable** ECDSA P-256 key in WebCrypto, keeps it in the origin's IndexedDB and signs every request with RFC 9421 (HTTP Message Signatures), covering the RFC 9530 `Content-Digest` of the body, the method, the URL, a nonce and the time. The gate checks everything before forwarding and binds the app's session cookie (and, when configured, the token of a header such as `Authorization`) to the key that used it first. The app does not change and the user does nothing.

## 3. Turning it on

- New route `"require": "browser-sig"`: the browser without DPoP is decided by the signature; a native device with DPoP still proves everything in the core, as on a `dpop` route (BK-BS01).
- Re-onboarding route with `"browserSig": true`: the signature runs before the re-onboarding flow, which keeps terminating DBSC when Chrome offers it (BK-BS02). `browserSig` on any other route type is refused at load.
- In `possessio-gate`: `POSSESSIO_BSIG_CONFIG` (JSON with `sessionCookies`, `sessionHeaders`, `sessionCookiePath`, `appWorkers`, `crossOrigins`) and `POSSESSIO_BSIG_TICKET_KEY` (base64url, ≥ 32 bytes, the same on every replica). Without `POSSESSIO_BSIG_CONFIG`, no `browser-sig` route loads.
- The edge must send the body to the gate (ext_authz with `with_request_body`), as re-onboarding already requires.

## 4. Rules

### Bootstrap and own paths

- **BK-BS03** An unsigned navigation (`Sec-Fetch-Mode: navigate`, or `Accept` with `text/html` and no `Sec-Fetch-*`) gets the bootstrap page, with its own CSP (`default-src 'none'; script-src 'self'`) and `no-store`. The bootstrap never forwards anything to the app, so it also serves a bound cookie: first visit, hard reload that skips the SW and cleared storage land here.
- **BK-BS04** On any route and before the core, the gate serves only these paths under `/.possessio/bs/`: `sw.js` (with `Service-Worker-Allowed: /`), `boot.js`, `start`, `challenge`, `register` and `report`. Anything else is 404, never the backend.
- **BK-BS05** The bootstrap registers the SW with scope `/`, asks it for the key and reloads the same address. A browser without Service Workers, WebCrypto or IndexedDB stays on the page with a notice; three attempts in one minute in the same tab end the loop.
- **BK-BS06** An unsigned request that is not a navigation: refused (401 `bsig.MISSING`) on `enforce`; on `monitor` it passes as `monitor-allow` with the reason logged.

### Signature

- **BK-BS10** Label `bs`, `alg="ecdsa-p256-sha256"`, `tag="possessio-bs"`, with `created`, `nonce` (22 to 64 base64url characters) and `keyid` (RFC 7638 thumbprint, 43 characters). `expires` is optional and at most 300 s after `created`.
- **BK-BS11** Required components: `@method` and `@target-uri`. With a body (body seen, `Content-Length` above zero or `Transfer-Encoding`), also `content-digest`. Also accepted: `@authority`, `@path`, `@query`, `content-type`.
- **BK-BS12** Canonical form only: one member per header, one value per header, no repeated or unknown parameter, no component with parameters, each header up to 2 KiB. Otherwise `bsig.MALFORMED`, `bsig.MULTIPLE`, `bsig.COMPONENTS`, `bsig.ALG` or `bsig.NONCE`.
- **BK-BS13** The base is RFC 9421 §2.5. `@target-uri` is the route's configured origin plus the raw path with the query, exactly as received. `@signature-params` is re-serialized in canonical form.
- **BK-BS14** `created` sits within ±90 s of the gate's clock (`bsig.STALE`); the nonce is valid once per key, in the gate's replay cache (Redis in production), for two windows (`bsig.REPLAY`). The nonce is spent only after every other check.
- **BK-BS15** With a body, the gate passes only if the edge showed it the whole body (`bsig.BODY_UNSEEN`) and the `Content-Digest` (`sha-256` only) matches it (`bsig.DIGEST`).
- **BK-BS16** ECDSA P-256 with SHA-256 as 64-byte `r||s` (IEEE P1363, the WebCrypto format).
- **BK-BS17** The SW corrects the device clock with the time the gate returns at registration, and registers again on `bsig.STALE`.
- **BK-BS18** Every refusal carries `possessio-bs-error: bsig.<REASON>`. On `bsig.UNKNOWN_KEY` the SW registers the key again and retries once.

### Key

- **BK-BS20** The key is created by WebCrypto with `extractable: false`; only the public key leaves the browser.
- **BK-BS21** Registration: `GET challenge` returns a single-use nonce (2 min) and the time; `POST register` carries the public JWK and a signature over `possessio-bs-register\n<nonce>\n<origin>`. Without proof of possession, with a spent challenge or a body over 4 KiB: 400 `bsig.REGISTRATION`.
- **BK-BS22** The key is pinned to the origin it was registered on; a request to another origin is `bsig.ORIGIN`.
- **BK-BS23** A key unused for 30 days expires (`bsig.UNKNOWN_KEY`, and the SW registers again).
- **BK-BS24** The in-memory store caps each table at 100,000 entries; when full it refuses new entries as unavailable (503), never as a pass.

### Session binding (anti-downgrade)

- **BK-BS30** For each configured session cookie, the gate keeps the hash (`SHA-256` of name and value), never the value, bound to the key. On `enforce`, the first signed request with the cookie creates the binding (12 h, renewed on use). On `monitor` nothing is bound.
- **BK-BS31** A bound cookie on an unsigned request, or with an invalid signature, is refused in every mode (`bsig.UNSIGNED_BOUND` or the signature reason). Same principle as BK-X3: what is bound does not go back.
- **BK-BS32** A bound cookie signed by another key: refused in every mode (`bsig.SESSION_KEY_MISMATCH`) and the gate deletes the cookie **in that** browser. The binding is never undone along this path, or the thief would undo it.
- **BK-BS33** A browser that lost its key (cleared storage, new profile) hits the same case: the SW turns the refusal of a navigation into a redirect to the same address, the cookie is already gone and the app shows its login. Logging in again is the only action, the same as for an expired session.
- **BK-BS34** `sessionHeaders` (optional) lists headers that carry the app's session credential, such as the `Authorization` of a single-page app. Lowercase names with letters, digits and hyphens only; the signature's own headers, `cookie`, `dpop`, `host` and transport headers are refused at load.
- **BK-BS35** A session header value is bound to the key like a session cookie (BK-BS30..BS33): a labelled hash, never the value; bound on the first signed request on `enforce`; unsigned or signed by another key, refused on every mode. The gate does not delete the token in the browser (it lives in page storage); the refusal is enough, and a new login yields another token.
- **BK-BS36** In `Authorization` the credential is the value without the scheme and surrounding spaces: `Bearer x`, `bearer x` and `BEARER  x` are the same. In any other session header the credential is the whole value without surrounding spaces (`tok x` is not `x`). The scheme's spelling does not escape the binding. An `Authorization` with no scheme is already refused by the gate core.
- **BK-BS37** With session headers configured, a session cookie value also counts as the same credential: a token bound through the header is bound in the cookie and vice versa. Apps such as Juice Shop read the same token from both places.
- **BK-BS38** An ambiguous session credential is refused on every mode (`bsig.SESSION_AMBIGUOUS`): a repeated session header, a session header value with a comma (Envoy hands repeated headers to the gate joined by commas in one value, ST-954), or more than 8 distinct credentials in the request. The gate cannot tell which one the app reads, and a thief would hide the stolen one among others. Before, cookies beyond 8 were silently ignored. Two `Authorization` headers are already refused by the gate core (`token.MULTIPLE`).

### The app's own Service Worker

- **BK-BS40** A path listed in `appWorkers` requested with `Service-Worker: script` gets a wrapper: our SW, then the original script imported with the `possessio-bs=orig` marker. The app's `fetch` listeners run first; whatever they do not answer, and every `fetch` they make, goes out signed.
- **BK-BS41** Only an unsigned `GET` with the marker, on a listed path, passes unsigned. Off the list, the app's SW script arrives unsigned and is refused: its registration fails, ours stays, and the app runs without its offline cache until the operator lists the path.

### Several origins, CORS, CSP

- **BK-BS45** The SW signs only its own origin and those listed in `crossOrigins`. Each origin has its own key; the extra origin must allow `signature`, `signature-input` and `content-digest` in CORS.
- **BK-BS46** The app's CSP does not apply to the bootstrap or the SW, which come from the gate with their own CSP. Nothing is injected into the app's HTML.
- **BK-BS47** Same-origin `no-cors` requests (image, script, CSS) go out as `same-origin`, which keeps the signature headers and returns the same response.

### WebSocket and the anti-bot challenge

- **BK-BS50** The SW does not see WebSocket upgrades. Each signed request renews a `__Host-possessio-bs-ws` ticket (HttpOnly, Secure, SameSite=Strict, 120 s) with an HMAC over the key and the expiry. An unsigned upgrade passes only with a valid ticket (`bsig.TICKET`).
- **BK-BS51** The ticket does not work for a cookie bound to another key (`bsig.SESSION_KEY_MISMATCH`).
- **BK-BS52** The anti-bot challenge (S-0032) runs after the signature. The SW solves the proof of work itself and keeps the pass. An upgrade with a ticket is not challenged again, because the ticket is only issued on a request that already passed the challenge.

## 5. Order in the gate

Identity headers removed → own paths (`/.possessio/bs/`) → route → native device with DPoP goes to the core → extensions (guard, deceive) → signature → anti-bot challenge → backend. On the re-onboarding route with `browserSig`, the signature sits between the extensions and the challenge, before the flow.

## 6. With what already exists

| Feature | Role here |
|---|---|
| DBSC (S-0015) | Where Chrome offers it, re-onboarding keeps terminating DBSC (key in the TPM). The SW signature adds body coverage and per-request proof. Use `require: "reonboard"` with `browserSig: true` for both. |
| Web SDK with DPoP | An app that already uses the SDK sends DPoP and is treated as a native device. The signature is for apps without an SDK. |
| Passkey (step-up) | Only on risky operations, as today. The signature asks nothing of the user. |
| Anti-bot challenge | The SW solves it (BK-BS52). |

## 7. Known limits

- Browsers without Service Workers (some in-app WebViews, private mode of older browsers) do not pass on `enforce`: they see the bootstrap notice. Maintainer decision on 2026-12-02: refuse with a notice.
- Safari deletes storage of sites not visited for 7 days (ITP). On return the user logs in again (BK-BS33).
- `navigator.sendBeacon` and requests the browser sends outside the SW arrive unsigned and are refused on `enforce`. Such paths belong in their own `monitor` route.
- A POST form sent just when the SW is gone loses its body: the bootstrap reloads with GET.
- The challenge pass is not read from redirect responses (opaque to the SW); it is kept from the first ordinary response.
- Keys and bindings live in memory: one gate replica, or session affinity, until the shared store exists (pending, as for re-onboarding).
- A non-extractable key protects against copying the cookie and the key, not against code running inside the page (XSS) while it is open: that code can ask the SW to sign.

## 8. Threats

| ID | STRIDE | Threat | Mitigation | Rules | Residual risk |
|---|---|---|---|---|---|
| ST-490 | S | Stolen session cookie used from another computer, unsigned | A bound cookie without a signature is refused in every mode | BK-BS30, BS31 | Low |
| ST-491 | S | Stolen cookie used in another browser that installed its own SW and key | Binding on first use; another key is refused and the cookie deleted there | BK-BS32 | Low |
| ST-492 | S | The thief uses the cookie before the victim's first signed request (binding race) | Atomic binding on the first signed request; the victim signs right on the login redirect | BK-BS30 | Medium: milliseconds between Set-Cookie and the next request |
| ST-493 | T | Body swapped in transit after the edge or by a browser extension | Signed Content-Digest checked against the whole body | BK-BS11, BS15 | Low |
| ST-494 | R, S | A captured signed request is replayed | Single-use nonce per key in the replay cache; ±90 s window | BK-BS14 | Low |
| ST-495 | T | A valid signature reused for another method, path or origin | Method and target URI in the base; key pinned to its origin | BK-BS11, BS13, BS22 | Low |
| ST-496 | E | Downgrade: the attacker sends an unsigned request or poses as a native device | Unsigned with a bound cookie is refused; forged DPoP goes to the core and is refused there | BK-BS01, BS31 | Low |
| ST-497 | I, E | XSS in the app uses the SW to sign requests while the page is open | Out of the signature's reach; passkey on risky operations and guard/WAF against the XSS | BK-BS02 | High, accepted and documented |
| ST-498 | I | Malware on the computer reads the key from IndexedDB | Non-extractable key (no bytes to copy); TPM key where DBSC exists | BK-BS20 | Medium: malware controlling the browser still signs while it runs |
| ST-499 | S | Registration of someone else's public key | Proof of possession over a single-use challenge | BK-BS21 | Low |
| ST-500 | D | A flood of registrations or challenges fills the store | Per-table cap, refused as unavailable; anti-bot challenge after the signature | BK-BS24, BS52 | Medium until the shared store |
| ST-501 | E | The app's SW registers over ours and stops signing | The SW script is only served through the wrapper; off the list it is refused | BK-BS40, BS41 | Low |
| ST-502 | E | The original-script marker used to pass an unsigned request | GET only, listed paths only | BK-BS41 | Low |
| ST-503 | S | Stolen WebSocket ticket | HttpOnly, Secure, SameSite=Strict, 120 s, tied to the key and to the cookie binding | BK-BS50, BS51 | Medium: two minutes for whoever steals cookie and ticket together |
| ST-504 | D | Bootstrap loop or an unsupported browser locks the user out | Three attempts per minute; clear notice; refusal with a notice (maintainer decision, 2026-12-02) | BK-BS05 | Medium |
| ST-505 | D | A wrong device clock refuses every request | Offset corrected at registration and a new registration on `bsig.STALE` | BK-BS17 | Low |
| ST-506 | T | Gate and backend read the signature headers differently (ambiguous form) | Strict canonical form; the adapter strips the signature before the backend | BK-BS12 | Low |
| ST-507 | I | The cookie hash in the store helps find the session | Labeled hash only; session cookies have high entropy | BK-BS30 | Low |
| ST-508 | D | A body larger than what the edge shows the gate prevents the check | Refused with `bsig.BODY_UNSEEN`; large-upload paths go in their own route | BK-BS15 | Medium: operations |
| ST-509 | D | The gate forgets its keys (restart, new replica) and everyone is refused | The SW registers again on `bsig.UNKNOWN_KEY` and retries; in-memory bindings vanish on restart | BK-BS18 | Medium until the shared store |
| ST-950 | S | Session token (`Authorization` header) stolen and used from another browser, with or without that browser's signature | Token bound to the key like the cookie; unsigned or another key, refused on every mode | BK-BS34, BS35 | Low, with `sessionHeaders` configured |
| ST-951 | S | Thief changes the scheme's spelling (`bearer`, spaces) so the token looks like another credential | Credential without scheme and spaces; with no scheme the core refuses | BK-BS36 | Low |
| ST-952 | S | Thief carries the stolen token in the cookie when it was bound through the header, or the reverse | The same value is the same credential in both places | BK-BS37 | Low |
| ST-953 | S, E | Thief hides the stolen credential among many others (repeated cookies, repeated header) so it is not checked | More than 8 credentials or a repeated header is refused on every mode | BK-BS38 | Low |
| ST-954 | S, E | Thief repeats a session header other than `Authorization` (the stolen token plus another value) and signs with their own key: Envoy hands the gate one value joined by commas, which looks like a new credential, while the app may read only the first header and accept the stolen token | A session header value with a comma is refused on every mode as ambiguous; outside `Authorization` the value is never cut at a space | BK-BS38, BK-BS36 | Low |

## 9. Tests

- `go test ./bsig/` (golden base, signature coverage, 16 refused forms, parser fuzz, registration, binding, monitor, WebSocket, the app's SW, forged DPoP, configuration; `header_test.go`: token in `Authorization`, scheme spelling, token in cookie and header, ambiguous credential, monitor, configuration).
- Browser battery (`tools/bsig-lab/browsers.ts`) against `possessio-bslab`: first visit, login, form, fetch POST with a body, XHR, image, WebSocket, stolen cookie without a signature, stolen cookie in another browser, cleared storage, the app's SW, anti-bot challenge under attack and the legacy lab's DVWA.

Results of 2026-12-01 (Mac, everything from the Sabrent drive):

| Browser | Result |
|---|---|
| Chromium (Playwright) | 13/13; app SW 2/2; under attack ok; DVWA 4/4 |
| Chrome stable | 12/12 |
| Firefox (Playwright, Gecko) | 13/13; app SW 2/2; under attack ok; DVWA 4/4 |
| WebKit (Playwright), over HTTPS | 13/13 |
| iPhone 18 Pro Safari (simulator, iOS 27.2), over HTTPS | bootstrap, login, fetch, XHR, image and WebSocket signed |

On `http://localhost` WebKit does not keep the ticket's `Secure` cookie, so WebSocket passes only over HTTPS (the real case). Gate check time over 244 signed requests: p50 0.2 ms, p95 1.1 ms. In the browser, the test app (fetch, XHR, image and WebSocket) took 9 to 40 ms with the SW against 6 to 16 ms without it on Chromium and WebKit; headless Firefox ranged from 185 to 615 ms in both cases. The first visit (bootstrap, SW, key and registration) cost 0.6 to 5 s, once per browser.
