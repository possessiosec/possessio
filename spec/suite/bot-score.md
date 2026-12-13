# Risk score in the gate and browser score (`BK-RS`)

**English** · [Português (Brasil)](bot-score.pt-BR.md)

Decision: [S-0033](adr/S-0033-bot-score.md). Builds on the anti-bot challenge ([challenge.md](challenge.md), S-0032). Code: `go/challenge/score.go`, `go/gate`, `deploy/envoy/envoy.yaml`, `web/src/challenge.ts`.

## 1. Why

The challenge of S-0032 applies to everyone, and only under attack. Most bot and AI-agent traffic arrives while the posture is `normal`, from a few clients that look different from the rest: a TLS handshake that no browser makes, an address in a datacenter range, a request rhythm no person keeps. The gate sees all of this without asking the user anything, so it can single out those clients and make only them pay. Behavioral biometrics in the browser (mouse, typing, touch) is a weaker and riskier signal: the client controls it, it is personal data, and it penalizes people who use a keyboard or assistive technology. It is collected only as an observed signal.

## 2. Server signals (`BK-RS1x`)

| ID | Rule |
| --- | --- |
| BK-RS10 | The TLS fingerprint comes only from the edge: Envoy's `tls_inspector` computes it and an early header mutation writes `possessio-tls-fingerprint: ja3:<md5>` (Envoy 1.34) or `ja4:<a>_<b>_<c>` (versions with JA4), overwriting any client value before any filter runs. The gate reads it only from a recognized edge caller and only when there is exactly one. |
| BK-RS11 | A fingerprint that starts with a configured entry (`tls.suspicious`, `ja3:` or `ja4:` prefixes) adds `tls.points` (default 40, reason `tls.LISTED`). |
| BK-RS12 | A JA4 without ALPN (first section ending in `00`) from a client whose `User-Agent` claims a current browser adds `tls.mismatchPoints` (default 30, `tls.UA_MISMATCH`). A client that does not claim to be a browser is not penalized for this. |
| BK-RS13 | Address lists (`addresses`: name, CIDRs, points), for example datacenter ranges, Tor exits or the operator's own reputation list, add their points once per list (`address.<name>`). Lists are files the operator ships; the gate never calls an external reputation service. |
| BK-RS14 | Rhythm, per subject (DPoP key, otherwise address), per gate instance, over the last 16 requests: more than `rhythm.maxPerSecond` (default 20) in one second adds `rhythm.points` (`rhythm.RATE`); nine or more requests with a mean interval between 0.2 s and 30 s and a coefficient of variation below 5 % add `rhythm.regularPoints` (`rhythm.REGULAR`, a metronome). At most `rhythm.maxSubjects` subjects are kept (default 100 000); idle ones go first. |

## 3. From score to challenge (`BK-RS2x`)

| ID | Rule |
| --- | --- |
| BK-RS20 | `mode` is `monitor` (default) or `enforce`. In `monitor` the score is only recorded. In `enforce`, at `threshold` points or more (default 50), the request gets the challenge even in `normal` posture, with `1 + (points − threshold) / 25` extra bits, at most 6, never above 26 in total. |
| BK-RS21 | A solution or a pass is accepted at the difficulty asked now minus 2 bits, never below the posture's difficulty, so a score that moves between issuing and solving does not loop. A pass records the bits paid. |
| BK-RS22 | With an external provider, a client above the threshold gets the native proof of work with the extra bits; a provider token only earns the posture's difficulty. |
| BK-RS23 | The score never refuses a request, never overrides a refusal, and never removes the exemption of a registered device. |

## 4. Observation (`BK-RS3x`)

| ID | Rule |
| --- | --- |
| BK-RS30 | Every allowed or challenged request carries the score in the `ext_authz` dynamic metadata: `possessio_risk_points`, `possessio_risk_reasons`, and when present `possessio_behavior_score` and `possessio_behavior_source`, for the Envoy access log (`%DYNAMIC_METADATA(envoy.filters.http.ext_authz:possessio_risk_points)%`). |
| BK-RS31 | `possessio-tls-fingerprint` and `possessio-behavior` are always removed before the backend. |

## 5. Browser score (`BK-RS4x`)

| ID | Rule |
| --- | --- |
| BK-RS40 | The web SDK accepts an optional `behavior` provider that returns a score from 0 (bot) to 1 (human) and a source name, for example a wrapper around `bot-signal`. The library is chosen and pinned by the integrator; the SDK has no new dependency. |
| BK-RS41 | Only the score leaves the browser, as `possessio-behavior: v=1;score=<0..1, 3 decimals>[;source=<a-z0-9->]`. Never keystrokes, typed content, pointer traces or sensor readings. |
| BK-RS42 | The gate parses the header strictly (at most 256 bytes, `v=1`, score in [0, 1]) and only records it; it adds no points. A malformed header is recorded as `behavior.MALFORMED`. Using it in the score is a separate decision after the observation period. |
| BK-RS43 | A provider that fails or times out never breaks the call: the header is just left out. The app cannot set `possessio-behavior`, `possessio-pow`, `possessio-pass` or `possessio-tls-fingerprint` through its own headers. |
| BK-RS44 | The web SDK solves the native challenge (`429` with `pow`) with WebCrypto, up to `maxChallengeBits` (default 22), retries once with a fresh DPoP proof and keeps `possessio-pass` per origin until `clearNonces`. External provider challenges and harder ones come back to the app as the `429`. |

## 6. Configuration

```json
"challenge": {
  "score": {
    "mode": "monitor",
    "threshold": 50,
    "tls": { "suspicious": ["ja4:t13d311100_", "ja3:e7d705a3286e19ea42f587b344ee6865"], "points": 40, "mismatchPoints": 30 },
    "addresses": [ { "name": "datacenter", "cidrs": ["198.51.100.0/24", "2001:db8::/32"], "points": 20 } ],
    "rhythm": { "maxPerSecond": 20, "points": 30, "regularPoints": 20, "maxSubjects": 100000 }
  }
}
```

Unknown fields, wrong types and out-of-range values refuse the whole configuration.

## 7. Threats

| ID | Threat | Mitigation | Rules | Residual |
| --- | --- | --- | --- | --- |
| ST-273 | A client forges `possessio-tls-fingerprint` to look like a browser | Envoy overwrites it before any filter; the gate reads it only from the edge caller | BK-RS10 | Low |
| ST-274 | Bot tools copy a browser's TLS handshake (uTLS, curl-impersonate) | Fingerprint is one signal among several; rhythm and addresses still count; the challenge only adds cost | BK-RS11..RS14 | Medium |
| ST-275 | A false positive (shared NAT, corporate proxy, a cloud-hosted legitimate client) gets challenged | `monitor` by default; the score never refuses; registered devices exempt; points are configurable per list | BK-RS20, BK-RS23 | Medium |
| ST-276 | An attacker spreads requests across many fresh DPoP keys to avoid the rhythm signal | Each key pays its own challenge under attack; address lists and fingerprint do not depend on the key; `possessio-l7` per-address buckets | BK-RS14, S-0029 | Medium |
| ST-277 | Memory exhaustion through many subjects in the rhythm table | Bounded table with eviction | BK-RS14 | Low |
| ST-278 | Rhythm differs across gate instances behind a load balancer | Documented as per instance; the signal only adds points | BK-RS14 | Accepted |
| ST-279 | A bot sends a perfect browser score | The score is only observed and never trusted alone | BK-RS42 | Low |
| ST-280 | Behavioral telemetry becomes biometric personal data sent to the server | Only a 0..1 score leaves the browser; no raw events; no new SDK dependency | BK-RS41 | Low |
| ST-281 | People using a keyboard or assistive technology get worse browser scores | The browser score adds no points; the challenge has no puzzle | BK-RS42, BK-CH | Low |
| ST-282 | A compromised or abandoned browser scoring library runs in the app's pages | The integrator pins and reviews it; it is optional; the SDK only reads a number from it; injecting it into legacy pages by the proxy is not done | BK-RS40 | Medium for integrators who adopt it |

## 8. Not done here

- Injecting a script into legacy HTML pages from the proxy. It would require rewriting responses (CSP, compression, cache) and would turn a third-party script into a way into every page. It is reconsidered only if the observation of BK-RS42 shows value, opt in and per route.
- Native apps (Android, iOS) send no browser score: on enrolled routes they already prove the device.
- JA4 in the reference Envoy: the version tested locally (1.34) only has JA3; the configuration shows the JA4 switch.
- The learned path signal (S-0030) is not on `main` yet; when it lands, it becomes one more signal here.
