# Anti-bot challenge in the gate (`BK-CH`)

**English** · [Português (Brasil)](challenge.pt-BR.md)

Decision: [S-0032](adr/S-0032-challenge.md). Code: `go/challenge`, wired into `go/gate`.

## 1. Why

Under attack, the cheap limits of `possessio-l7` (S-0029) slow every client down by address, certificate and device, but a distributed campaign with many addresses and freshly generated DPoP keys still reaches the expensive routes (enrollment, login, password reset) at the limit's full rate. The gate needs a way to make each new client pay before it costs the backend anything, without sending user data to a third party by default and without breaking native apps that already prove possession of a registered device.

## 2. The default: a native proof of work, only under attack

| ID | Rule |
| --- | --- |
| BK-CH01 | The challenge is always built into the gate. Without a `challenge` block, the provider is `native` and it applies only when the posture is `paranoia` ("under attack"). There is no `off`: `when` is `under-attack` or `always`. |
| BK-CH02 | The posture is the union of the static `posture` field (`normal` or `paranoia`) and, when `postureRuntimeRoot` is set, the runtime layer of `possessio-l7` (`<root>/current/envoy/possessio/l7/paranoia`, `0` or `100`, BK-L7-22). Either one in `paranoia` is enough. A layer that is missing, unreadable or holds any other value counts as `paranoia`. It is re-read at most once per second. |
| BK-CH03 | The challenge runs only on a request the gate would otherwise allow. Every refusal (proof, token, binding, certificate, device, unavailable, and the decision extensions such as guard and deceive) comes first and keeps its own status. |
| BK-CH04 | A request that proved possession of a registered, active device (`dpop+device` routes with a device found) or a certificate-bound token is exempt: that proof is stronger than any proof of work. |
| BK-CH05 | The answer to a request that must solve is `429` with `possessio-challenge: pow <token>` and a JSON body `{"error":"challenge_required","reason":…,"algorithm":"sha256-leading-zero-bits","difficulty":N}`. It never uses `401`, so DPoP retry logic is not triggered. |

## 3. Protocol (`BK-CH1x`)

| ID | Rule |
| --- | --- |
| BK-CH10 | Headers: `possessio-challenge` (response), `possessio-pow` (request, `<token>~<nonce>`), `possessio-challenge-response` (request, external provider token), `possessio-pass` (response and request). The gate consumes the three request headers and always removes them before the backend. |
| BK-CH11 | Token `v1.<payload>.<mac>` in base64url without padding. Payload (59 bytes): version `1`, 16 random bytes (id), expiry in Unix seconds (8 bytes, big endian), difficulty in bits, posture flag, SHA-256 of the subject. MAC: HMAC-SHA-256 over `possessio-challenge/v1`, a zero byte and the payload. |
| BK-CH12 | Solution: a nonce of 1 to 32 characters `[A-Za-z0-9_-]` such that SHA-256 of the ASCII string `<token>~<nonce>` starts with at least `difficulty` zero bits. `challenge.Solve` is the reference solver. |
| BK-CH13 | Verification, in order: size ≤ 4096; shape; MAC with the current key or a previous one (rotation); subject; expiry (`challenge.EXPIRED`); difficulty at least the current posture's (`challenge.WEAK`); work (`challenge.INVALID`); single use in the replay cache (`challenge.REPLAY`; cache down is `challenge.UNAVAILABLE`, never a pass). |
| BK-CH14 | The subject is `jkt:<thumbprint>` of the validated DPoP key, otherwise `ip:<address>` from Envoy's peer (gRPC `ext_authz` `source.address`; `sourceAddress` in `/v1/check` when the gateway declares it). A challenge or pass for one subject is worthless to another. |
| BK-CH15 | A successful solution returns `possessio-pass: p1.<payload>.<mac>` (expiry, posture flag, subject hash; label `possessio-pass/v1`) as a response header through `ext_authz` `response_headers_to_add`. The pass skips the challenge until it expires. A pass issued in `normal` does not hold in `paranoia`. |
| BK-CH16 | The HMAC key comes from `POSSESSIO_CHALLENGE_KEY` (base64url, ≥ 32 bytes), the same on every instance; `POSSESSIO_CHALLENGE_KEY_PREVIOUS` (comma separated) only verifies. Without the key, each process draws one at start: the challenge stays on, but a pass only holds on the instance that issued it. |

## 4. Configuration (`BK-CH3x`)

```json
"challenge": {
  "when": "under-attack",
  "provider": "native",
  "difficultyBits": 16,
  "underAttackBits": 18,
  "challengeSeconds": 120,
  "passSeconds": 600,
  "underAttackPassSeconds": 300,
  "posture": "normal",
  "postureRuntimeRoot": "/var/lib/possessio/l7"
}
```

| ID | Rule |
| --- | --- |
| BK-CH30 | Unknown fields, wrong types and out-of-range values refuse the whole configuration. Bits 12..26; challenge 30..300 s; pass 60..3600 s. |
| BK-CH31 | Under attack only tightens: `underAttackBits ≥ difficultyBits`, `underAttackPassSeconds ≤ passSeconds`, `underAttackMinScore ≥ minScore`. Defaults: 18 bits and 300 s under attack. |
| BK-CH32 | The posture never comes from a request, a header or a client field. |

## 5. Optional external providers (`BK-CH4x`)

| ID | Rule |
| --- | --- |
| BK-CH40 | `provider: "turnstile"` with `turnstile: {siteKey, hostname?, sendRemoteIp?}` or `provider: "recaptcha-v3"` with `recaptchaV3: {siteKey, action, minScore?, underAttackMinScore?, hostname?, sendRemoteIp?}` replaces the native challenge. The challenge header then names the provider and the site key (`turnstile sitekey="…"`, `recaptcha-v3 sitekey="…", action="…"`). |
| BK-CH41 | The secret comes only from `POSSESSIO_CHALLENGE_SECRET` or from the file named by `POSSESSIO_CHALLENGE_SECRET_FILE` (a Compose secret written by `apps.sh challenge-secret`, BK-CO32; both set is an error), never from the configuration file. The gate refuses to start with an external provider and no secret. |
| BK-CH42 | The token is checked once in the replay cache, then posted to the provider's siteverify with a 3 s timeout, no redirects, a 64 KiB response limit and the strict JSON parser. It passes only with `success: true`, the configured `hostname`, and for reCAPTCHA the configured `action` and a score at or above the posture's minimum (`challenge.LOW_SCORE`). |
| BK-CH43 | The user's address goes to the provider only with `sendRemoteIp: true` (data minimization). |
| BK-CH44 | Provider down (timeout, transport error, 5xx, 429) never opens: the answer is the native challenge with `challenge.PROVIDER_UNAVAILABLE`. A native solution is always accepted, with or without an external provider. |

## 6. Clients

- SDKs (Swift, Kotlin, Web, React Native, Flutter) solve `pow` in a background thread and retry once with a fresh DPoP proof, then keep `possessio-pass`. Until they ship it, a native app on an exempt route (BK-CH04) is unaffected; an app calling an enrollment route under attack sees the `429`.
- Clients without JavaScript (scripts, partners, server-to-server) can solve the native challenge: it is plain SHA-256 over a header, with no page to render. External providers require a browser widget, which is one more reason the native one is the default.
- Accessibility: the native challenge has no puzzle, no image and no audio; nothing is asked of the person. It costs time on a weak device (18 bits ≈ 260 000 hashes on average).
- Browsers on another origin must expose `possessio-challenge` and `possessio-pass` in `Access-Control-Expose-Headers`.

### 6.1 Browsers without an SDK (`BK-CH5x`)

A legacy site (no Possessio SDK in its pages) still works under attack: the gate answers a top-level navigation with a small page that solves the native challenge in the browser and returns the person to the same address.

| ID | Rule |
| --- | --- |
| BK-CH50 | A request is a navigation when the method is `GET` or `HEAD` and `sec-fetch-mode` is `navigate`; without Fetch Metadata headers, when `accept` has `text/html` and there is no `x-requested-with`. A repeated `sec-fetch-mode` or `accept` is not a navigation. Every other request (API, XHR, `fetch`, SDKs) keeps the JSON answer of BK-CH05. |
| BK-CH51 | A navigation that must solve gets `429` with `content-type: text/html` and the same `possessio-challenge` header. The page is always the native proof of work, also with an external provider configured (BK-CH44). The pass is also accepted from the cookie `__Host-possessio-pass` (exactly one; two or more count as none), with the same subject, expiry and posture checks as the header, but the rhythm points do not raise its floor: after the page loads the browser fetches styles, images and scripts in a burst that raises the rhythm score. Every other risk signal (address lists, TLS fingerprint) raises the floor as for the header pass, and a flood still meets the `possessio-l7` per-address bucket before the gate. The header pass keeps BK-RS21. |
| BK-CH52 | The page solves the challenge in JavaScript (pure SHA-256, in slices so the page stays responsive), sends `GET` to the same address with `possessio-pow` and `possessio-pass-cookie: 1`, then reloads the address. Only with `possessio-pass-cookie: 1` does the gate add `Set-Cookie: __Host-possessio-pass=…; Max-Age=<pass>; Path=/; Secure; HttpOnly; SameSite=Lax`. After three tries in the same tab the page stops and asks the person to enable cookies. |
| BK-CH53 | The gate removes `__Host-possessio-pass` from `Cookie` before the backend, keeping the other cookies; `possessio-pass-cookie` is consumed like the other challenge headers (BK-CH10). |
| BK-CH54 | The page loads nothing external. Its own `content-security-policy` allows only its inline style and script by SHA-256 hash (`default-src 'none'`, `connect-src 'self'`, `frame-ancestors 'none'`), with `cache-control: no-store`, `x-frame-options: DENY` and `referrer-policy: no-referrer`. The site's CSP never applies to it, and the site's CSP is not changed. |

Notes: the challenge runs after every other check (BK-CH03), so browser signature (`browser-sig`) and DBSC refusals keep their own answers. Where the browser-signature service worker is installed it already solves `pow` for navigations and the page is not shown. Without the client address (`xff_num_trusted_hops` behind a CDN) every visitor behind the same edge address shares one subject. Without JavaScript the page explains that the check needs it (ST-270).

## 7. Threats

| ID | Threat | Mitigation | Rules | Residual |
| --- | --- | --- | --- | --- |
| ST-263 | A farm with GPUs or many machines solves proofs of work faster than the cost means anything | Work is per DPoP key and per challenge; the pass is short under attack; the `possessio-l7` per-key and per-address buckets still apply; difficulty is configurable up to 26 bits | BK-CH11, BK-CH15, BK-CH31 | Medium: proof of work raises cost, it does not tell a human from a bot |
| ST-264 | A pass or solution is copied to other clients | Bound to the SHA-256 of the subject; single use of each challenge; pass short-lived | BK-CH13, BK-CH14 | Low |
| ST-265 | The HMAC key leaks and an attacker mints passes | Key from the environment, rotation with previous keys, short passes; DPoP and the rest of the gate still apply | BK-CH16 | Medium |
| ST-266 | The posture file is removed or corrupted to turn the challenge off | Missing or unreadable means paranoia; no `off`; posture never from requests | BK-CH01, BK-CH02, BK-CH32 | Low |
| ST-267 | External provider outage or slowness used to open the route or to tie up the gate | Fallback to native, 3 s timeout, 64 KiB limit, no redirects | BK-CH42, BK-CH44 | Low |
| ST-268 | Human solver farms or AI solvers pass Turnstile or reCAPTCHA tokens | Tokens are single use; pass is bound to the DPoP key; reCAPTCHA score raised under attack; the native default does not depend on telling humans apart | BK-CH42, BK-CH31 | Medium |
| ST-269 | Personal data (IP, browser signals) goes to a third party abroad without a legal basis | Native is the default; `sendRemoteIp` off by default; turning on an external provider is the operator's documented choice (LGPD arts. 7 and 33) | BK-CH40, BK-CH43 | Accepted by the operator who enables it |
| ST-270 | Legitimate users on weak devices, without JavaScript, or using assistive technology are locked out | No puzzle; solvable without JavaScript; registered devices exempt; only under attack by default | BK-CH01, BK-CH04 | Medium: weak devices wait longer under attack |
| ST-271 | A forged `possessio-pass` or `possessio-pow` reaches the backend and is trusted there | The gate removes the headers before the backend | BK-CH10 | Low |
| ST-272 | Replay cache down turns the challenge into a pass | Cache error is `challenge.UNAVAILABLE` and a new challenge | BK-CH13 | Low |

## 8. Bot and AI detection studied for the reverse proxy (not implemented here)

The maintainer asked for a comparison of detectors that could be embedded in the proxy. Both names are open source projects: `bot-signal` (`okasi/bot-signal`, MIT, TypeScript: browser checks, pointer, touch, scroll and typing behavior, IP and JA3 on the server) and `motion-attestation` (`libcaptcha/motion-attestation`, MIT: a 0..1 score from pointer, clicks, keys and sensors). The maintainer meant behavioral bot detection; the follow-up is [bot-score.md](bot-score.md) (S-0033). The closest research for motion sensors is zkSENSE (Brave and Imperial College, PoPETs 2021).

| Option | What it sees | Where it runs | Fits the proxy? | Data to third party | Notes |
| --- | --- | --- | --- | --- | --- |
| Native proof of work (this spec) | Nothing about the person; only cost | Gate | Yes, done | None | Raises cost, does not classify |
| Fingerprint BotD (open source, MIT) | Browser automation leaks (headless, CDP, WebDriver) | Browser JavaScript; result must be sent to the server | Only as an extra signal from the web SDK, never trusted alone | None (self-hosted) | Basic bots only; maintained for stability; a study found it flagged about 47 % of evasive bot traffic; the client can lie |
| Fingerprint Pro Bot Detection | Same, plus server-side analysis and AI agents | Vendor cloud | No as a default | Yes | Commercial, same LGPD question as Turnstile |
| Scored signals ("bot signals", CrowdSec AppSec) | Request and client hints, each adding to a score | Proxy | Good fit with `possessio-l7` and the guard: a score that can trigger the challenge | None | Heuristic; false positives need monitor mode first |
| JA4 TLS fingerprint | The TLS ClientHello of the client | Envoy listener (to be verified: `tls_inspector` fingerprinting support in the Envoy version we pin) | Good fit: cheap, no JavaScript, works for apps | None | Spoofable by tools that copy browser handshakes; useless behind a TLS-terminating load balancer that does not forward it |
| bot-signal, motion-attestation (browser behavioral biometrics, MIT) | Pointer, typing, touch, scroll timing; browser checks | Browser JavaScript | Only as an optional, observed web SDK score (S-0033) | None if only the score is sent | Young projects; the client controls the output; ALTCHA Sentinel HIS (commercial) documents worse scores for keyboard and assistive-technology users |
| Motion-sensor attestation (zkSENSE-style) | Accelerometer and gyroscope during taps | Mobile app | Only inside the SDKs, as a device signal | None if computed on the device | Research, about 91 % accuracy reported; the app already proves device possession, so the gain is small |
| Platform attestation (App Attest, Play Integrity) | Genuine app on a genuine device | Mobile app plus vendor | Already the stronger path (device enrollment) | Yes, to Apple or Google | Covered by enrollment, not by this spec |
| Private Access Tokens / Privacy Pass (RFC 9577) | An issuer vouches the client passed a check, unlinkably | Client, issuer, origin | Future: the gate could accept a `PrivateToken` instead of a proof of work | No personal data | Needs an issuer the deployment trusts; Apple devices ship it |
| Web Bot Auth (IETF draft, HTTP message signatures for bots) | Well-behaved bots and AI agents identify themselves with a signed request | Proxy | Future: verify signatures and give known agents their own limits | None | Draft (-01, October 2026); only helps with bots that want to be identified |

Recommendation recorded in S-0032: keep the native proof of work as the only mandatory piece; next, add a scored signal stage in the proxy fed by JA4 and request heuristics that can raise the challenge in `normal` posture for a single client; evaluate Web Bot Auth and Private Access Tokens when the drafts and issuers settle. BotD and motion signals stay optional SDK inputs, never trusted alone, because the client controls them.
