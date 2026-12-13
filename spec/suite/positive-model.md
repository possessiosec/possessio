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
| BK-PM4 | Only requests the gate allowed (they reached the backend), answered below 400 and with no WAF rule that would refuse them, teach. A request that does not decode or is above a limit never teaches. |
| BK-PM5 | `positive-learn` refuses to write a model learned from fewer than 10 000 requests (floor 1000) or 50 sources (floor 10), or with one source giving more than 5 % of the requests (ceiling 20 %). |
| BK-PM6 | Refusal above any inspection limit. A body above the WAF body limit, a compressed body (`Content-Encoding` other than `identity`), more than 2048 values, 64 path segments, 256 multipart parts or a parameter name over 256 bytes, and a body that does not decode (JSON is read with `go/jsonstrict`: duplicate keys, more than 16 levels, invalid UTF-8) are refused whenever the model refuses, and never learned. Nothing above a limit passes unseen. |
| BK-PM7 | The model runs in the `ext_proc` of `possessio-waf`, after CRS, the platform rules and the virtual patches. It only adds refusals: a request the rules refuse never reaches it, and in `observe` it never changes a verdict. Its refusal is `403` with the local rule id 18050. |
| BK-PM8 | States: `learn` (no model file: shapes are logged, nothing is judged), `observe` (the default with a model: what it would refuse is logged, nothing is refused) and `enforce`. It refuses only when the state file says `enforce`, records an observation start of this very model (its fingerprint) and that start is at least the minimum observation old. Any other state, an unreadable one included, observes and raises an alarm. |
| BK-PM9 | Promotion, in the mould of the WAF (BK-WAF30..WAF36): the same model observed for 72 hours, 10 000 gate-allowed requests from 50 sources, would-refuse among them at most 0.1 % (ceiling 1 %), one source filling at most 5 % of that, no human hold. There is no automatic demotion on refusal volume, which the attacker controls: it raises an alarm. A different model goes back to `observe` with the clock restarted. Unlike the WAF, a long observation never promotes by itself: after 30 days it only raises an alarm. |
| BK-PM10 | Free text (fixes C and D). A name learned with a space and a letter is free text. In it, common punctuation (`- . , ! ? : ( ) / _ @ & + ' " #`), every Unicode letter and every combining mark are accepted without having been seen. Syntax punctuation (`$ { } < > ; \| ` \ [ ] ^ ~ = * %`), control characters, invalid UTF-8, digits and any other character outside ASCII (symbols, emoji) are still refused when new. |
| BK-PM11 | Enumerations and identifiers (fixes A and B). A name is an enumeration only with at least 50 values, at most 8 distinct, each seen at least 5 times, and never when every value is an integer. A first path segment that looks like an identifier (digits, a UUID, or a run of 16 letters and digits with a digit) is a value named `@p0`, and the route takes `{id}`. |
| BK-PM12 | The model file has the format `possessio-positive-model/4` and is read with `go/jsonstrict`; its fingerprint is the first 64 bits of its SHA-256. `serve` re-reads it every 10 seconds: an invalid model at start is fatal, later it keeps the model in force with an alarm. |
| BK-PM13 | The model records the id of the key its hashes were made with: HMAC-SHA-256 of `possessio-positive-key` under the key, first 64 bits in hex (`key_id`). `positive-learn` and `positive-evaluate` take the same `-positive-key` as `serve`. The id is part of the model bytes, so a model of another key has another fingerprint and its observation clock starts again. When the key in use does not match the model (rotation, a swapped file, another node), or the model has no `key_id` (files written before this rule), every learned hash would miss and every request would be unknown: `serve` never blocks with it, only observes, and logs `ALARM positive key mismatch` with both ids (telemetry `waf.POSITIVE_KEY_MISMATCH`); `positive-evaluate` stays with an alarm (`key_mismatch`), never promotes. Rotating the key means learning again with the new one. |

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
