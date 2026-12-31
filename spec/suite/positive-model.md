# Positive model per route (`go/waf/positive`)

**English** · [Português (Brasil)](positive-model.pt-BR.md)

> Draft 0.1.0 · implemented in `go/waf/positive` and `go/cmd/possessio-waf` (`serve`, `positive-learn`, `positive-evaluate`). Off unless `-positive-key` is given; when on, it learns, then only observes until its own readiness promotes it (§3, BK-PM8, BK-PM9). Where the two languages differ, English prevails.

## 1. Why

CRS refuses what looks like an attack. A legacy application is attacked mostly with requests that look like nothing CRS knows: a new parameter, a syntax character in a search field, a body type the route never takes, a multipart header nobody sends. The positive model learns what each route of each site accepts, from traffic the gate allowed, and refuses what it never saw.

It was designed and measured in a lab before this code existed (§5). This package implements the design of the fourth measurement, fixes A to D included, with nothing added to the judgement.

## 2. Where it lives

| Candidate | Why not, or why |
|---|---|
| `go/guard` | Its contracts are authored and promoted by a person and it runs inside the gate, after identity and possession. A learned, per-site model of every request is a different thing, and putting it there would mix learned rules into authored contracts. |
| `go/flow` | It never refuses by design (BK-F30); the positive model has to be able to refuse. |
| A new service | One more process, one more hop and one more mTLS link, to read a request the WAF already holds whole. |
| **`go/waf/positive`, called by the `ext_proc` of `possessio-waf`** | The WAF already receives every request to a protected application with the whole buffered body, already has a body limit, a mode file, an evaluator and readiness. The model is a package of its own with no Coraza dependency; the inspector calls it after its rules. |

## 3. Requirements

| ID | Requirement |
|---|---|
| BK-PM1 | The model is per site and per route. The site is the `:authority` in lowercase without the port: the edge only lets the listed sites through (ST-745), so the model never needs a list of its own. The route is the method, the number of path segments and the first segment. The model does not check the Host or the protocol: the edge does (ST-745, BK-WAF42, BK-WAF50 on its branch). Anything unknown is refused: site, route, parameter name, non-standard header. |
| BK-PM2 | Traits per route: media types, content encodings, chunked, the largest number of fields, multipart parts and headers per part, the largest size of each JSON list; per parameter name: types, character classes, longest value, repetition, and the values when they form an enumeration. A request is refused above twice the learned count of fields, parts or list items, above the learned headers per part, or with a value longer than `max(2 × longest, 16)` bytes. |
| BK-PM3 | A shape carries no request value. Each value becomes a type, its character classes, its length, whether it is an integer, and a keyed hash (HMAC-SHA-256 with the deployment's secret of at least 32 bytes, 64 bits kept). The learning log holds shapes; the refusal log names the first reason and a parameter name only when the model learned that name. |
| BK-PM4 | Only requests the gate allowed (they reached the backend), answered below 400 and with no WAF rule that would refuse them, teach. A request that does not decode or is above a limit never teaches. The one exception to the WAF condition is an exact file (BK-PM50), which teaches only its own path. |
| BK-PM5 | `positive-learn` refuses to write a model learned from fewer than 10 000 requests (floor 1000) or 50 sources (floor 10), or with one source giving more than 5 % of the requests (ceiling 20 %). |
| BK-PM6 | Refusal above any inspection limit. A body above the WAF body limit, a compressed body (`Content-Encoding` other than `identity`), more than 2048 values, 64 path segments, 256 multipart parts or a parameter name over 256 bytes, and a body that does not decode (JSON is read with `go/jsonstrict`: duplicate keys, more than 16 levels, invalid UTF-8) are refused whenever the model refuses, and never learned. Nothing above a limit passes unseen. |
| BK-PM7 | The model runs in the `ext_proc` of `possessio-waf`, after CRS, the platform rules and the virtual patches. It only adds refusals: a request the rules refuse never reaches it, and in `observe` it never changes a verdict. Its refusal is `403` with the local rule id 18050. The one exception is an exact file the model learned (BK-WAF74). |
| BK-PM8 | States: `learn` (no model file: shapes are logged, nothing is judged), `observe` (the default with a model: what it would refuse is logged, nothing is refused) and `enforce`. It refuses only when the state file says `enforce`, records an observation start of this very model (its fingerprint) and that start is at least the minimum observation old. Any other state, an unreadable one included, observes and raises an alarm. |
| BK-PM9 | Promotion, in the mould of the WAF (BK-WAF30..WAF36): the same model observed for 72 hours, 10 000 gate-allowed requests from 50 sources, would-refuse among them at most 0.1 % (ceiling 1 %), one source filling at most 5 % of that, no human hold. There is no automatic demotion on refusal volume, which the attacker controls: it raises an alarm. A different model goes back to `observe` with the clock restarted. Unlike the WAF, a long observation never promotes by itself: after 30 days it only raises an alarm. |
| BK-PM10 | Free text (fixes C and D). A name learned with a space and a letter is free text. In it, common punctuation (`- . , ! ? : ( ) / _ @ & + ' " #`), every Unicode letter and every combining mark are accepted without having been seen. Syntax punctuation (`$ { } < > ; \| ` \ [ ] ^ ~ = * %`), control characters, invalid UTF-8, digits and any other character outside ASCII (symbols, emoji) are still refused when new. |
| BK-PM11 | Enumerations and identifiers (fixes A and B). A name is an enumeration only with at least 50 values, at most 8 distinct, each seen at least 5 times, and never when every value is an integer. A first path segment that looks like an identifier (digits, a UUID, or a run of 16 letters and digits with a digit) is a value named `@p0`, and the route takes `{id}`. |
| BK-PM12 | The model file has the format `possessio-positive-model/4` and is read with `go/jsonstrict`; its fingerprint is the first 64 bits of its SHA-256. `serve` re-reads it every 10 seconds: an invalid model at start is fatal, later it keeps the model in force with an alarm. |
| BK-PM13 | The model records the id of the key its hashes were made with: HMAC-SHA-256 of `possessio-positive-key` under the key, first 64 bits in hex (`key_id`). `positive-learn` and `positive-evaluate` take the same `-positive-key` as `serve`. The id is part of the model bytes, so a model of another key has another fingerprint and its observation clock starts again. When the key in use does not match the model (rotation, a swapped file, another node), or the model has no `key_id` (files written before this rule), every learned hash would miss and every request would be unknown: `serve` never blocks with it, only observes, and logs `ALARM positive key mismatch` with both ids (telemetry `waf.POSITIVE_KEY_MISMATCH`); `positive-evaluate` stays with an alarm (`key_mismatch`), never promotes. Rotating the key means learning again with the new one. |
| BK-PM35 | On exactly `/socket.io/`, the Engine.IO connection parameters are judged by the form the protocol gives them, not by the values learned: `sid` and `t` are 1 to 64 characters of `[A-Za-z0-9_-]` (`t` also takes `.`), `transport` is 1 to 16 lowercase letters. A new value of that form passes; anything else is `class`. The names still have to be learned on the route, and a repetition never learned is still `repeated_name`. It holds for polling and for the WebSocket handshake. On any other path the same names are ordinary. |
| BK-PM39 | Behind Cloudflare, the headers Cloudflare adds are the provider's, not the client's: a closed list (`cdn-loop`, `true-client-ip` and the documented `cf-*` names) is neither judged nor learned. The edge declares it in the gRPC metadata `x-possessio-provider: cloudflare`, which no client header reaches, in two setups: `POSSESSIO_EDGE_CLIENT_IP=cloudflare`, and `proxies` with `POSSESSIO_EDGE_PROVIDER=cloudflare`, the operator's word that Cloudflare is behind those proxies. In both, the edge closes any connection whose direct peer is not listed (BK-BAN14), so a forged header from elsewhere never arrives. Without the declaration, or with clients connecting directly (where `apps.sh` refuses the key), the names are ordinary and unknown. A `cf-` name outside the list is always ordinary. The rules of the CRS read these headers as before. |

A model learned before the WAF decoded Engine.IO (BK-WAF70) has no `POST` route for `/socket.io/`: the rules flagged every polling message, and a flagged request does not teach (BK-PM4). The update does not add the route, and nothing opens it without learning: until the model is learned again, each polling message is `unknown_route`, logged in `observe` and refused in `enforce`. Before promoting such a model, or if it already refuses, learn again with `POSSESSIO_POSITIVE=learn` on the updated version, with polling traffic from at least 3 sources. The new model observes for its own 72 hours.

## 4. Tests

| ID | Scenario | Expected | Rules |
|---|---|---|---|
| PMT-01 | Shape and learning line of a login with a password | No value in either; round trip of the line | BK-PM3 |
| PMT-02 | Known request; unknown route, name, site, body type, non-standard header; headers Envoy adds | Passes; refused with the reason; edge headers are not the client's | BK-PM1, BK-PM2 |
| PMT-03 | Free text with new punctuation, accents, other alphabets, decomposed accents; with `${`, `\|`, `;`, `<`, control, invalid UTF-8, emoji, a new digit | All of the first pass; all of the second are refused | BK-PM10 |
| PMT-04 | Enumeration with 60 values; with 40; integer field; numeric and UUID first segment | Refused outside the enumeration; no enumeration with 40 or with integers; identifier is a value | BK-PM11 |
| PMT-05 | Body, fields, segments, name, multipart parts above the limits; compressed body | Refused as `limit`; never learned | BK-PM6 |
| PMT-06 | JSON with a duplicate key, trailing data, truncation, 18 levels | Refused as `malformed` | BK-PM6 |
| PMT-07 | Model file round trip; other format; duplicate key | Same judgement; refused; refused | BK-PM12 |
| PMT-08 | Refusal line for an invented name and for a learned one | Invented name not logged; learned one is | BK-PM3 |
| PMT-09 | Readiness: ready, early, few requests, one source, false refusals, new model, never observed, hold, flood in enforce, long observation, loose policy | Promote only when ready; restart on a new model; alarm, never demotion | BK-PM9 |
| PMT-10 | `CanBlock` with no observation, another model, a short observation, `observe` | Never blocks | BK-PM8 |
| PMT-11 | Learning from too little, or half from one source; malformed request | No model; nothing learned | BK-PM4, BK-PM5 |
| PMT-12 | Inspector learning, observing, enforcing; request CRS refuses | Shapes only; logs and passes; refuses with 18050; the model does not run | BK-PM7 |
| PMT-13 | `serve` state files: none, `observe`, `enforce` without observation, with another model, too recent, valid; invalid state; invalid model | Blocks only with the valid one; alarm otherwise; invalid model refused | BK-PM8, BK-PM12 |
| PMT-14 | The lab capture of the fourth measurement (`go run ./waf/positive/labmeasure -lab <dir>`) | 43 of 54 attacks refused by content, the expected eleven pass, 0 false refusals in each of the 9 groups, the 10 controls as measured | BK-PM1..PM11 |
| PMT-15 | `serve` with a model learned with key A, a valid `enforce` state and key B; the same with key A; a model without `key_id` | B and no id: no block, alarm naming the ids and never the key; A: blocks | BK-PM13 |
| PMT-16 | `positive-evaluate` with a ready window: key of the model, another key, model without `key_id`, invalid model | Promotes only with the key of the model; otherwise stays with `key_mismatch` and alarm; invalid model refused | BK-PM13 |
| PMT-17 | Key id of two keys; model file with and without `key_id`; malformed `key_id` | Ids differ and show no key bytes; the id changes the fingerprint and round-trips; a file without it parses and matches no key; malformed refused | BK-PM12, BK-PM13 |
| PMT-30 | Engine.IO request with new tokens and a transport never learned; tokens with a quote, `<`, an accent, empty or too long; the same names on another path or never learned | Pass; `class`; ordinary judgement or `unknown_name` | BK-PM35 |
| PMT-34 | Cloudflare headers with and without the declaration; a `cf-` name outside the list; the declaration as a client header or twice; `direct`, `cloudflare`, `proxies` with and without the provider | Pass only with one declaration of the edge; the others are `unknown_header`; declared only where listed peers alone connect | BK-PM39 |

PMT-14 runs only where the lab capture is, as a lab command (`go/waf/positive/labmeasure`), not in `go test`: the generated traffic and the attack payloads stay in the lab, not in this repository. It exits 1 on any number that differs from the measurement.

## 5. Measurement and its limits

Four pre-registered measurements in the lab, each with new seeds and new vocabulary, against 54 attacks on 9 groups (8 real stacks and a synthetic one) and 3640 new normal requests. The fourth, with this design:

| | attacks refused | false refusals |
|---|---|---|
| CRS of `main` | 25/54 | 0 % real stacks, 9.1 % synthetic |
| CRS + the 8 rules of the 2026 virtual patch catalog | 34/54 | same |
| positive model, content only (this package) | 43/54 | 0/3640 |
| positive model + edge site list + HTTP/2 termination | 49/54 (90.7 %) | 0/3640, 0 % in each group |

What these numbers do not say:

- **It is a lab.** The normal traffic was generated, for 9 applications with a handful of routes each. Real traffic has more routes, rare fields and odd clients.
- **The fixes came from seeing failures.** Fixes A to D were designed after measurements 1 to 3 failed. The seeds and vocabulary were new each time, but the 54 attacks are the same since the first measurement, so 49 of 54 does not estimate the rate on new attacks.
- **Free text is permissive by design.** Quotes, apostrophes and any letter pass there; syntax punctuation, length, valid UTF-8 and CRS before it remain.
- **Five attacks escape.** One has the very form of a legitimate request; four live in header values, which the model does not learn.
- **Not measured:** emoji in comments (refused when new), and whether Envoy hands `Transfer-Encoding` to `ext_proc`. If it does not, the chunked trait never fires; the measured attacks it caught are also refused by other traits or by the WAF body rules.
- **Not in the lab:** learning from real gate decisions, the readiness thresholds in production, and the cost per request under load.

## 6. Threats

ST-760 to ST-768, listed in [threat-model.md](threat-model.md) with their residual risk, outside the pre-mitigation count.

| ID | Threat | Treatment | Rules | Level |
|---|---|---|---|---|
| ST-760 | Poisoning during learning: requests the gate allows carry attack shapes (a `$` in a field, a new name) until they are normal | Only gate-allowed, below 400, with no WAF match; minimum of requests and sources; per-source share; every model is observed before it blocks. Open: a minimum of sources per learned name and class | BK-PM4, BK-PM5, BK-PM8 | High |
| ST-761 | Evasion with the form of a legitimate request, or in header values | Accepted; CRS, the platform rules and virtual patches still run before the model | BK-PM7 | Medium |
| ST-762 | Free text lets letters, quotes and common punctuation through | By design (fixes C, D). Syntax punctuation, length and CRS still apply | BK-PM10 | Medium |
| ST-763 | A release adds routes or fields: in `enforce`, real users are refused | A new model always observes first; human hold; refusals logged with reason. Open: nothing detects a release; put the state back to `observe` before deploying | BK-PM8, BK-PM9 | Medium |
| ST-764 | The learning and refusal logs say too much | Values never logged, only keyed hashes; refusal lines name only learned names. Residual: parameter names and the first path segment are logged while learning, and a client can put a value in a name | BK-PM3 | Medium |
| ST-765 | The hash key leaks and short enumerated values are guessed from their hashes | Key only on the WAF host, at least 32 bytes; enumerations are low-cardinality values seen often | BK-PM3 | Low |
| ST-766 | A request above an inspection limit passes unseen | Refused above every limit, never learned | BK-PM6 | Medium |
| ST-767 | The state file says `enforce` without an observation, or a different model is installed in `enforce`, or the key in use is not the one the model was learned with (rotation, a swapped key file, another node): every request would be unknown and refused | `CanBlock` needs the observation of the same fingerprint, old enough; the key id is part of the model and must match the key in use; otherwise observe with alarm, and `positive-evaluate` does not promote. Residual: whoever can replace the key file on the WAF host turns blocking into observation until someone answers the alarm | BK-PM8, BK-PM13 | Low |
| ST-768 | The model costs too much per request, or the model file is huge | Bounded body, fields, parts and nesting; the model only grows with learned routes | BK-PM6, BK-PM12 | Low |
| ST-1361 | A socket.io client is refused in `enforce` because its session id or cache buster has a character, a length or a value the learning window did not see; or the exception for them lets an attack through | Fixed form on the one path of the protocol, for three names, with no syntax character; everything else stays as learned. Residual: a well-formed token that is not a real session passes the model and is refused by the backend | BK-PM35 | Low |
| ST-1366 | A model learned before Cloudflare was put in front refuses every request for the headers it adds; or a client forges those headers to pass as the provider | Taken as the provider's only on the edge's declaration, on an edge that only listed peers reach. Residual: with `proxies`, a client that reaches the listed proxies without passing Cloudflare can send these names; they are not judged by the model, and the CRS still reads them; the application must not trust them | BK-PM39 | Low |

## 7. Commands

```bash
possessio-waf serve ... -positive-key /etc/possessio/positive.key \
  -positive-model /etc/possessio/positive-model.json -positive-state /etc/possessio/positive-state.json
possessio-waf positive-learn -waf-log waf.log -access-log access.log -model positive-model.json \
  -positive-key /etc/possessio/positive.key
possessio-waf positive-evaluate -state positive-state.json -model positive-model.json \
  -waf-log waf.log -access-log access.log -positive-key /etc/possessio/positive.key    # exit 10: promote, 11: restart the clock
```

The control plane applies the decision: promote writes `"mode":"enforce"` keeping `model` and `observe_since`; restart writes `"mode":"observe"`, the fingerprint of the model in force and `observe_since` now.

## 8. Corroborated learning, retraction and the application version

Decision: [S-0071](adr/S-0071-corroborated-learning.md). Code: `go/waf/positive/corroborate.go`. Model: `formal/PossessioFormal/Suite/Corroborate.lean`. This section answers the open item of ST-760 and ST-763.

The learner of §3 takes the union of every shape: one allowed request from one source adds a name, a class or a larger bound, for good, and nothing records who taught it. Here each source teaches a model of its own and the model in force is built from them.

| ID | Requirement |
|---|---|
| BK-PM20 | `positive-learn -item-sources k`: a site, a route, a header, a media type, an encoding, a parameter name, a type or a character class is in force only when at least `k` distinct sources showed it. A bound (longest value, fields, parts, part headers, list size) is the `k`-th largest among the sources. `k = 1` is the union of §3 and is the default; `k` cannot exceed the minimum of sources of BK-PM5. |
| BK-PM21 | Fewer than `k` sources acting together put nothing in force that no other source showed, and raise no bound above the largest value another source showed. |
| BK-PM22 | A value of an enumeration counts only when `k` sources showed it. A name becomes open-valued only when `k` sources each showed a value that is not corroborated. Fewer than `k` sources neither add a value to an enumeration nor turn it into free values. |
| BK-PM23 | `positive-learn -retract file` leaves out the sources listed, one per line. The result is the model learned without them, and the volume rules of BK-PM5 apply to what is left: a retraction that leaves too little refuses the model. |
| BK-PM24 | Retraction never widens the model: everything in force after it was in force before, and no bound is larger. |
| BK-PM25 | The model file records its provenance: `corroboration` (k), `app_version`, `retracted` (how many sources were left out) and `retraction_id` (first 64 bits of the SHA-256 of the sorted list). It records no source. The format string does not change: a model without `provenance` is a model of §3. A retraction changes the fingerprint, so the model observes again before it refuses (BK-PM8). |
| BK-PM26 | `-app-version` is the SHA-256 of the release manifest of the application (the one the sensor verifies). `positive-learn` writes it in the model; `positive-evaluate`, given the version in place, sends a model that names another version, or none, back to `observe` at every evaluation (`app_changed`, exit 11), with an alarm when it was enforcing. It enforces again only with a model learned on the version in place. |
| BK-PM27 | `positive-learn -source device` takes as the source the SHA-256 fingerprint of the client certificate the edge verified (`peer_cert` in the access log) instead of the downstream address; a request without a certificate does not teach. The model records which kind of source it was learned with. With it, `k` sources cost `k` enrolled devices. |
| BK-PM28 | `possessio-waf positive-app-version -root dir [-skip a,b]` prints the version of the application by its files: the SHA-256 of the sorted list of path and content hash of every regular file under the root (a symbolic link is recorded, not followed). Modes, owners and times do not count; the directories in `-skip` (uploads, caches, logs) are left out. Any other way of naming a release works, as long as it is 64 hex digits. |

| ID | Scenario | Expected | Rules |
|---|---|---|---|
| CT-01 | The same shapes with `k = 1` and with the plain learner | The same model | BK-PM20 |
| CT-02 | A name two sources showed, a class one source showed, bounds 10 to 14 and one of 900, with `k = 3` | Neither is in force; the bound is the third largest | BK-PM20 |
| CT-03 | 300 seeded rounds: honest sources and `k − 1` sources that teach other routes, names, classes and bounds up to 5000 | The model is within the union of the honest sources | BK-PM21 |
| CT-04 | Three sources corroborate a wider field; one is retracted; then three | The wider field leaves; the model equals the one learned without the source and is within the earlier one; too few sources left refuses | BK-PM23, BK-PM24 |
| CT-05 | One source sends 30 new values to an enumeration of three | Still an enumeration of three | BK-PM22 |
| CT-06 | Model file with provenance; malformed provenance | Round trip; refused | BK-PM25 |
| PMT-20 | A ready window, with the version the model names, another one, and a model that names none | Promotes; `app_changed` with restart, alarm only from `enforce`; `app_changed` | BK-PM26 |
| PMT-21 | The source of a request with and without a client certificate, in both kinds | The address; the fingerprint; none | BK-PM27 |
| CT-07 | A tree; the same with other modes, times and a file in a skipped directory; one byte changed, a file added, removed, renamed, two files swapped | The same version; a different one for each change | BK-PM28 |

**Measurement** (`go run ./waf/positive/labpoison -lab <capture>`, on the capture of the fourth measurement of §5). The capture has no sources, so each of the 3640 learning requests is given one of 60 synthetic sources by a seeded draw, and each attacker source teaches all 54 attacks once, as if the gate and the rules had let them through. Content refusals, of 54 attacks:

| Item sources `k` | No attacker | 1 attacker source | 2 | 3 | 5 | After retracting them |
|---|---|---|---|---|---|---|
| 1 (union) | 43 | 8 | 8 | 8 | 8 | 43 |
| 2 | 43 | 43 | 8 | 8 | 8 | 43 |
| 3 | 43 | 43 | 43 | 8 | 8 | 43 |
| 5 | 43 | 43 | 43 | 43 | 8 | 43 |

False refusals over the 3640 validation requests: 0 for `k` up to 3 with five seeds and with 20, 60 and 200 sources; with `k = 5`, 1 or 2 in three of the seven runs. Limits: the sources are assigned, not observed; the attacker is given the worst case (every attack is learned); the attacks and the traffic are the ones of §5, with the limits stated there. The measurement shows the arithmetic of the rule on real request shapes, not how many sources an attacker can obtain.

**Measurement of the version rule.** On the 457 files (2.5 MB) of the application of one lab image, pinned by digest, the version takes about 0.6 s to compute, process start included. In 200 seeded single-file changes (67 with one bit flipped, 67 with a file added, 66 with a file removed) the version changed 200 times and `positive-evaluate` answered `app_changed` with an alarm 200 times, from `enforce`; undoing each change gave the first version back 200 times, and a file written in the skipped upload directory did not change it. The result follows from the hash; what the run shows is that the commands agree end to end on a real tree. It says nothing about changes outside the files: configuration in a database, another interpreter version.

| ID | Threat | Treatment | Rules | Level |
|---|---|---|---|---|
| ST-1100 | The application is updated and the model learned on the earlier version keeps refusing, or keeps accepting what the new version should not receive | The model names the version it was learned on; with another version in place it only observes, with an alarm. Residual: the operator has to pass `-app-version`; without it the rule is off | BK-PM26 | Medium |
| ST-1101 | The attacker controls `k` sources, and teaches what they want | With `-source device` a source is a client certificate the edge verified, so `k` sources cost `k` enrolled devices, and a device found teaching attacks is retracted and can be revoked. Residual: the default source is the downstream address, cheap to multiply, and routes without a client certificate cannot use the device; the minimum of BK-PM5 and the observation of BK-PM9 still apply | BK-PM20, BK-PM21, BK-PM27 | High |
| ST-1102 | A retraction list that names honest sources narrows the model until real users are refused | The model after a retraction has another fingerprint and observes for the whole window before it refuses; the volume rules refuse a model with too little left; the file records how many sources were left out and the digest of the list | BK-PM23, BK-PM25 | Low |

## 9. Installation: key, switch, learning and promotion

Code: `deploy/container/service-setup.sh` (`ensure positive`), `deploy/hardening/compose/start.sh` and `compose.positive.yaml`, `deploy/container/positive-promote.sh` and the `possessio-positive-promote` timer of `deploy/container/install.sh`. Operation: [docs/self-install.md](../../docs/self-install.md).

| ID | Requirement |
|---|---|
| BK-PM29 | The installation key of BK-PM3 is created once by `service-setup.sh ensure positive`: 32 bytes from the system generator written as 64 hex characters, mode 0400, owned by the WAF user. A key that exists is never replaced (an empty file counts as missing; one shorter than 32 bytes is refused, and the stack starts without the model). It lives in the secrets folder when that folder survives a reboot; when the secrets are in `/run`, it lives in `/etc/possessio/secrets`, the persistent secrets folder of the installer. A key the operator delivered in the secrets folder wins. Replacing it means learning again (BK-PM13). |
| BK-PM30 | `POSSESSIO_POSITIVE` in `host.env` is `off` (the default), `learn` or `observe`; any other value, `enforce` included, refuses to start the stack. With `learn` or `observe`, and only after BK-PM29 succeeded, `start.sh` adds `compose.positive.yaml`: the production entrypoint of the WAF plus `-positive-key`, `-positive-model`, `-positive-state` and `-positive-shapes` (BK-PM34), the key as a file secret under `/etc/possessio` and `${POSSESSIO_DATA_DIR}/positive` (root, group of the WAF, 0750) read-only. With `off` no option, file or folder exists. When the key cannot be prepared, the stack starts without the model and says so. |
| BK-PM31 | `positive-promote.sh run`, hourly from the `possessio-positive-promote` timer (only once the model folder exists), reads the journal since the window began and runs `positive-learn` (only with `learn`, corroborated with `-item-sources 3`, since the start of learning; the model file is replaced only when its fingerprint changes, keeping the previous one as `model.json.prev`) and then `positive-evaluate` on the model in force, with the default policy. It applies the decision: restart writes `observe`, the fingerprint and now; promote writes `enforce` keeping `model` and `observe_since`, and only with `observe` (`learn` never promotes, because its model changes every round); stay changes nothing. Both commands run in the image of the running WAF, with no network, a read-only root, no capability, as the WAF user, with the key read-only. Each step goes to `/var/lib/possessio-positive-eval/history.log` with counts only. Any failure exits 1 and changes nothing. |
| BK-PM32 | `positive-promote.sh now --reason TEXT [--yes\|--force]` promotes by hand, only from `observe` and with a model: it runs the same evaluation, shows the counts and the decision, and asks unless `--yes` or `--force`. It promotes when the decision is ready; `--force` also promotes over the false refusal ceiling or during the hold of a demotion. It never promotes below the floors of the policy: 72 hours of the same model, 10 000 allowed requests from 50 sources, the key the model was learned with, the model the state names. The history line says `promotion by hand by=<user> reason="<text>"`, with the user from `sudo` and the reason without control characters, at most 200 characters. `demote --reason TEXT` goes back to `observe`, restarts the clock and holds automatic promotion for 7 days, with the same kind of line. |
| BK-PM33 | `positive-promote.sh undo` restores the state file of before the last `now` or `demote`, byte for byte, so the clock and the hold carry on. It refuses (exit 1) when the state changed after that command, by hand or by the timer, because it would undo that too; a second `undo` does nothing. No state written here makes the WAF refuse without the 72 hours of BK-PM8. |
| BK-PM34 | The WAF logs shapes while the model learns, also after the first model file: `compose.positive.yaml` passes `-positive-shapes=${POSSESSIO_POSITIVE_SHAPES:-false}` and `start.sh` exports `true` with `learn` and `false` with `observe`, whatever the environment says. With `learn` the model in force is judged (would-refuse only, BK-PM8) and the shapes keep feeding `positive-learn`, so a round after the first model can learn another one; with `observe` no shape line is logged, so the model stops changing and the journal does not grow. Compose run without `start.sh` gets `false`. |

| ID | Scenario | Expected | Rules |
|---|---|---|---|
| PMT-22 | The WAF in `compose.production.yaml` and in `compose.positive.yaml`; every other compose file | No `-positive-*` in production; the overlay is the production entrypoint plus the four options, the same security options, the key under `/etc/possessio`, the folder read-only; no other file names the model | BK-PM30 |
| PMT-23 | End to end: the WAF learning with no model, its shape lines into the corroborated learner, the model and key as files, and each state `positive-promote.sh` writes before a promotion loaded by `serve` | No refusal added: every request gets the verdict of the WAF without the model, the unknown ones are logged as would-refuse | BK-PM8, BK-PM29..PM31 |
| PMT-24 | `ensure positive` twice; secrets in `/run`; a key delivered by the operator; a short key; `start.sh` with `off`, `learn`, `observe`, `enforce` and a short key | The same key after a reboot, 0400, 64 hex; the key in `/etc/possessio/secrets`; kept; refused and kept; the overlay only with `learn` and `observe` and a valid key, `enforce` refused | BK-PM29, BK-PM30 |
| PMT-25 | `positive-promote.sh` with the real `possessio-waf`: off, learning below and above the volume, `learn` ready, `observe` ready, 40 sources, a new model, false refusals with `now --yes` and `now --force`, `undo` before and after a change, `demote` and its `undo`, another key | Nothing; no model, then a model and the clock; no promotion; promotion; no promotion even with `--force`; clock restarted; refused, then promoted with the line; state back byte for byte, then refused; held, then back; `key_mismatch` with alarm and no promotion | BK-PM31..PM33 |
| PMT-26 | `-positive-shapes` as Compose interpolates it with `learn`, `observe` and without `start.sh`; `start.sh` with `learn` and `observe`, also with the opposite value in the environment; end to end: the first model in force, with and without the flag, and a second round of learning with new traffic | `true`, `false`, `false`, parsed by `serve`; `true` with `learn` and `false` with `observe` always; without the flag no shape line, with it every request keeps its shape line, and the second model has another fingerprint and knows the new route | BK-PM30, BK-PM31, BK-PM34 |

| ID | Threat | Treatment | Rules | Level |
|---|---|---|---|---|
| ST-1350 | The key is lost at a reboot or regenerated: every learned hash misses, so the model can never block and has to be learned again | Created once in a folder that survives a reboot, never replaced; a model of another key only observes and raises the alarm of BK-PM13 | BK-PM13, BK-PM29 | Low |
| ST-1351 | A person promotes by hand a model that is not ready, or nobody can tell who did it and why: real users are refused | The hand promotion keeps every floor of the policy; who and why go to the history; `undo` restores the exact state; the WAF still needs 72 hours of the same model | BK-PM8, BK-PM32, BK-PM33 | Medium |
| ST-1352 | Turning the model on breaks the WAF (key file missing, wrong mount, options the WAF refuses) and the edge loses its WAF | The overlay is added only after the key exists; without it the stack starts without the model; the overlay is checked against the production entrypoint and by `check-runtime.sh`. Residual: the file secret with an absolute target is not exercised on a real Docker or Podman by these tests | BK-PM30 | Medium |

## 10. File types of static directories

The route key has the method, the number of segments and the first segment, so every file under `/assets/` was one route. A file type nobody ever published there (a backup, a 3D model, a state file) was as known as the images, and was served.

| ID | Requirement |
|---|---|
| BK-PM36 | The shape of a `GET` or `HEAD` with at least two segments carries two keyed hashes: one of its directory (the decoded segments before the last, with an identifier as `{id}`) and one of its extension (what follows the last dot of the decoded name, in lowercase; none without a dot or with an `@`; a path that ends in `/` is the directory itself), and whether the extension is one of a static file, from a closed list. No name of a file or directory is logged. The model learns the types each directory served, the types of the route, and the directories that also answered names that are not files; each needs `k` sources (BK-PM20). |
| BK-PM37 | Refused as `unknown_file`: a type its directory never served, when the directory served only static files; and, in a directory never seen, a type the route never served, when every directory learned in the route is static. A name with no extension, a listing and a second extension (`a.jpg.stl` is `stl`) follow the same rule. A new file of a known type passes. A directory that also answers names that are not files is a resource of the application and is not judged here. |
| BK-PM38 | Files are learned only from the lines that have the fields of BK-PM36, and are judged only when those lines, by themselves, meet the floors of BK-PM5 (10 000 requests, 50 sources, no source above its share). Lines of a version before this rule, and lines whose fields are missing or do not agree with their route, teach everything else and do not count. Until then, and in a model learned before this rule, files are not judged, the rest stays in force, and `serve` logs `ALARM positive model <id> does not judge files yet` with how many requests and sources there are and how many are needed (telemetry `waf.POSITIVE_NO_FILE_TYPES`). The model that starts to judge them is another model, so its 72 hours start over (BK-PM8). The format string does not change, and a version before this rule reads the new file and ignores what it does not know, so a rollback of the product needs no new model. |

A directory that loses its support by a retraction is judged as never seen: the types the route still serves pass there. This is the one exception to BK-PM24, and it admits no type that left the route. At most 1024 directories are recorded per route; the ones past it are judged as never seen.

Must fire: `/assets/images/part.stl` where only `jpg` and `png` were served. Must not fire: `/assets/images/new.jpg`. Expected false refusals: a release that publishes a new type in a known directory; the observation of BK-PM9 shows it as `unknown_file` before anything is refused, and a new release asks for a new model anyway (BK-PM26). To turn it off without a deploy, put the state back to `observe`.

| ID | Scenario | Expected | Rules |
|---|---|---|---|
| PMT-31 | In a static directory: a new file of a known type, in capitals, percent-encoded; a type never served, also in capitals, encoded once and twice, as a second extension, with no extension, the listing; a directory never seen, one per user, one of the API | The known types pass; the others are `unknown_file`; the API is not judged | BK-PM36, BK-PM37 |
| PMT-32 | A model and a learning log from before, alone and mixed; an enforcing old model in `serve`; round trip and malformed fields | Files not judged, the rest judged, alarm; refused when malformed | BK-PM38 |
| PMT-35 | A learning log with lines from before and after the update: only old, only new, mixed below each floor and at it, in either order; a line marked without the fields, with a hash of another form, with fields its route does not have, and with an unknown field | Files judged only when the new lines alone meet the floors; what the old lines taught stays; the pending text goes away exactly when a file is refused | BK-PM38 |
| PMT-33 | A type and a name that is not a file taught by one source, with `k = 2`; by two | Refused; in force | BK-PM36 |

| ID | Threat | Treatment | Rules | Level |
|---|---|---|---|---|
| ST-1362 | A file that should not be there (backup, dump, state file, source) sits in a static directory and is served, because its route is known | The types of each static directory are learned and any other is refused. Residual: a file of a type the directory serves, such as a never-seen `.jpg`, still passes; so does any file learned as normal; a forced second extension (`x.php.jpg`) counts as `jpg` | BK-PM36, BK-PM37 | Medium |
| ST-1363 | After an update, a model without file types refuses every static file, or silently protects less than the version says | Not judged and said: an alarm on every load, with what is missing, until files are judged. Lines from before the update cannot hold it back | BK-PM38 | Medium |

## 11. Files known by their exact path

A legitimate file can have a name that reads as a PHP call by variable name: a `$`, combining marks, and something in parentheses. CRS rule 933180 (paranoia level 1, on by default) takes any byte above 0x7f as part of a variable name, so it matches the decoded path. Unicode normalization does not help: such a name has no composed form, and the bytes after the `$` stay above 0x7f in NFC, NFD, NFKC and NFKD. The model did not know the name either, because a flagged request does not teach (BK-PM4).

| ID | Requirement |
|---|---|
| BK-PM50 | A file can be learned by its exact path. It has to be a `GET` or `HEAD` with a directory, with no query, fragment or body, of a passive type (raster image, font, audio, video; not SVG, markup, script, document or archive), in valid UTF-8, with a `$` in its name, and with every `$` of the path followed by a name that has no ASCII letter, digit or `_`. No segment may be empty, `.` or `..`, or still have a separator, a `%`, a `;` or a control byte once decoded. The shape carries a keyed hash of the whole path as the application receives it, so another encoding of the same name is another file. It teaches that hash and nothing else (no character class, length or header), does not count towards the floors of BK-PM5, and is in force only when at least 3 origins showed it, whatever `-item-sources` says. For this count only, a source that is an IPv6 address counts as its /64, an IPv4 address mapped in IPv6 as the IPv4 one, and a source that is not an address does not count; with `-source device` each device is an origin. It may teach while flagged only if 933180 is the one rule that matched, and only on the path: when it also matched a cookie, for example, the WAF logs no shape. The model then skips the class, length and enumeration of that name on that path; site, route, headers, media type and file type are judged as before. At most 256 per route and source. |
| BK-WAF74 | Once the model has a file of BK-PM50, rule 933180 does not read the path of that file when the model lets the whole request pass, whether the model observes or refuses: the WAF and the model accept the same request, and neither counts it as a false refusal. The other targets of the rule (cookies, parameters, body) and every other rule stay. The rules of the exception are a second CRS engine, compiled only when the model has such a file; if it does not compile, the rule stays on every path, with an alarm. The rule set version is `possessio-8`, so a running `monitor` restarts its clock (BK-WAF36). |
| BK-WAF75 | `possessio-waf evaluate -positive-model` leaves out of the false refusals (BK-WAF31) a request that only rule 933180 flagged and whose logged shape is a file the model in place knows by its exact path. The shape is the proof that it is the same path. Without that shape, with any other rule, or with a model that is off, absent or unreadable, the request counts. `waf-promote.sh` passes the model when `POSSESSIO_POSITIVE` is not `off`. The 72 hours and the other floors stay. |

A model learned before this rule stays valid, with the same fingerprint and the time it has observed, and keeps refusing the file. Knowing the file takes a new model, which observes for its own 72 hours. While the WAF is in `enforce` the file is refused and cannot be learned: it is learned with the WAF in `monitor`. What the WAF logged for it before leaves the count of the WAF once the model knows it (BK-WAF75).

Must fire: `/assets/img/a$x(id).jpg`, and any name that was not learned. Must not fire: the learned path, byte for byte. Expected false refusals: a new file with such a name, until it is learned. To turn it off without a deploy, set `POSSESSIO_POSITIVE=off`, or put back a model without the file.

| ID | Scenario | Expected | Rules |
|---|---|---|---|
| PMT-40 | Forms that are and are not an exact file; two and three sources, and one that insists; two and three addresses of one /64, three /64, mapped IPv4, a source that is not an address; another name with the same characters, another directory, another site, an unknown header; model and log line round trip; a malformed hash; other rules matching too | Known only from three origins, only that path, no class opened; the malformed line teaches nothing; another rule, or a call in a cookie, stops the learning | BK-PM50 |
| PMT-41 | The learned file with the model absent, observing and enforcing; `HEAD` with and without having been learned; a final dot; with a query, a body, `POST`, another name, directory or type, encoded twice, another site, a call or SQL in a cookie | Passes with the model, observing or enforcing; every other case refused; in the windows of both, the file counts zero and a look-alike counts one; refusals from before the model leave the count of the WAF only for the learned file | BK-WAF74, BK-WAF75 |

| ID | Threat | Treatment | Rules | Level |
|---|---|---|---|---|
| ST-1423 | An attacker uses the exception for odd file names to carry an attack past rule 933180, or poisons the learning with a name of their choice | Only an exact path, shown by 3 origins (an IPv6 /64 is one) and answered below 400, of a passive type, with no ASCII variable name after a `$`; every other rule and target stays. Residual: whoever controls 3 origins during the learning, on an application that answers any path below 400, fixes one path of that form; it can only name a variable with no ASCII character, and gives no other request a way in. The type of the answer is not checked: the edge log does not have it | BK-PM50, BK-WAF74, BK-WAF75 | Low |
