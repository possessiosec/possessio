# Learned path signal (`go/flow`)

**English** · [Português (Brasil)](flow-path.pt-BR.md)

> Draft 0.1.0 · 2026-11-29 · decision [S-0030](adr/S-0030-learned-path-signal.md) (**accepted** on 2026-11-29). Implemented in `go/flow` and `go/cmd/possessio-flow` (learning and scoring, offline) and wired into the gate in `monitor` (§7.1). The graded responses do not exist yet (§8).

## 1. Why

A WAF sees one request at a time. An attack on business logic is a well-formed request that arrives without the path a person would have walked: the password change called without the form, the transfer posted by a script that never opened the page. The declared flows of the guard (BK-F10..F14) need the application to declare them. A legacy application declares nothing, so this module learns the usual path from allowed traffic and reports when a request arrives without it.

The result is a **risk signal**. It never refuses a request. A path is cheap to imitate, so the signal raises the cost of an attack and feeds the components that already decide (step-up, WAF paranoia, deceive); it does not replace them.

## 2. Concepts

| Term | Meaning |
|---|---|
| Step | Method, path with identifiers erased, and the sorted **names** of query and body parameters. `POST /account/#/transfer ?amount,to`. Values are never read. |
| Action | A step with parameters, or with a method other than `GET`/`HEAD`. Only actions get a rule. |
| Asset | Static resource of a page (by `Sec-Fetch-Dest` or extension). Assets stay out of the graph. |
| Client class | `browser` (sends `Sec-Fetch-*`) or `other`. One graph per class. |
| History | Steps seen by a session, and by an origin within a class, inside the window. |
| Rule | "Before this action the history holds at least one of these steps." |

## 3. Requirements

| ID | Requirement |
|---|---|
| BK-F30 | The path signal is advisory. It returns a level (`none`, `low`, `medium`, `high`) and a stable reason, and never changes the decision of a request by itself. |
| BK-F31 | A step is built from the method, the path with digit runs and long hexadecimal segments erased, and parameter names. Parameter values, bodies and header values are never read or stored. |
| BK-F32 | Each client class has its own graph. The class is not evidence of anything (the headers can be forged); it only keeps different kinds of client from teaching each other. |
| BK-F33 | Only accepted requests teach (status below 400). An origin with any request refused or flagged by the WAF or the gate, or with 10 or more `404` answers in the window, teaches nothing for the whole window, including what it did before being flagged. |
| BK-F34 | A step enters the model only when seen in at least `min_sessions` sessions from at least `min_origins` distinct origins (defaults 20 and 10; never below 2). |
| BK-F35 | The rule of an action is the predecessor set that explains at least `coverage` of the sessions (default 0.98, never below 0.9), with at most `max_any_of` steps (default 2). A predecessor on the same path as the action is preferred; then the most specific one. If no set reaches the coverage, the action is an entry point and gets no rule. |
| BK-F36 | A learned model is a draft. It takes effect only after a person approves it, with signatures of people in the same scheme as a guard contract (BK-G60..G66), as described in BK-F50. The review shows the steps of the `other` class apart, because that class is the easiest to poison. |
| BK-F37 | History is kept per session and per origin within a class, for the window (default 30 minutes), in bounded memory: a maximum number of keys (oldest evicted) and 256 steps per key. Session identifiers reach the module already hashed. |
| BK-F38 | Signals: `flow.missing_prerequisite` (medium), `flow.class_mismatch` (medium: an action known only in another class), `flow.cross_site_action` (medium: an action arriving cross-site that never did so in learning), `flow.unknown_action` (low). Three distinct steps with a medium signal in the same history raise the level to high. An unknown read route gives no signal: it belongs to the guard contract. |
| BK-F39 | Graded response, applied by the gate and never by this module: `low` only feeds telemetry and the risk score; `medium` may ask for step-up on routes that support it and raises the WAF paranoia level for that session; `high` makes the session eligible for diversion only together with another high-confidence signal (BK-V10). Blocking is reserved to declared flows (BK-F10). |
| BK-F40 | The signal follows the suite modes: `off`, `monitor` (signals are only recorded) and `enforce` (the responses of BK-F39 apply). A new model always starts in `monitor`. |
| BK-F41 | If the module fails or the history is unavailable, there is no signal and the request goes on. The signal only tightens; its absence never loosens another control. |
| BK-F42 | A model older than its validity, or learned before a release that changed the routes, has its signals lowered to `low` until it is learned again. |
| BK-F43 | Learning also builds the directly-follows graph of each class: for each step in the model, the steps that came right after it in the same session within the window, with a count. Only sessions build the graph, never origins. A transition seen in a single session stays out of the model, so the model never carries one person's path. A transition seen in at least `min_sessions` sessions also gets `fast_ms`, the 1st percentile of the interval between the two steps. A step seen in at least `min_sessions` sessions gets `max_repeat`, the 99th percentile of how many times one session repeats it in one window. Percentiles use the nearest rank, without interpolation: the same events and parameters give the same model on any machine. |
| BK-F44 | `flow.rare_transition` (low): the additively smoothed probability (0.5) of the step coming right after the previous one is below 0.01. Judged only when the previous step has at least `min_support` outgoing transitions in the model and enough of them that a never-seen transition would fall below 0.01 (in practice about 50). With less, the transition is unknown and gives no signal. |
| BK-F45 | Parallel tabs and the back button: when the step does not follow the last one but does follow one of the two before it, the signal is marked uncertain and `flow.rare_transition` is not raised. The scorer never invents a transaction it has no evidence for. |
| BK-F46 | `flow.too_fast` (low): the interval since the previous step is less than half of the learned `fast_ms` of that transition. |
| BK-F47 | `flow.excessive_repeat` (medium): the session repeated the step more than 2 × `max_repeat` + 3 times in the current window. It counts toward the escalation of BK-F38 like any other medium signal. |
| BK-F48 | The graph signals (BK-F44..F47) use only the session history. A request without a session gets none of them: behind a NAT an origin mixes different people. More than one reason on the same request goes in `also`, and the level is the highest of them. |
| BK-F49 | The history is split into 32 shards, each with its own lock, when `maxKeys` is at least 2048 (one shard below that, so the bound stays exact). The total bound of BK-F37 holds. Budget: the scorer may add at most 50 µs at p99 to a request; measured in §5.1. |
| BK-F50 | Approval: next to the model sits `<model>.approval` (`possessio-flow-approval/1`) with the SHA-256 of the model bytes, the SHA-256 of the model approved before it, and ES256 signatures of people, with the same signature scheme as the guard (P-256, P1363, role `human`). The key id is the first 16 hex digits of the SHA-256 of the public key. The chain of `previous_sha256` is the version history; rolling back is installing an earlier model with its own approval. With `flow.approvers` set, the gate starts only with at least `flow.minApprovers` (1 to 5, default 1) valid signatures of distinct people over exactly those bytes. Without it the gate starts as before and logs the digest as not approved. |
| BK-F51 | Drift: `possessio-flow diff` lists what changed between the approved model and a new one (step added or removed, rule changed or removed, transition added or removed, repetition changed), in a stable order, for the person who approves to see before signing. Widening and tightening look the same: the person decides. |
| BK-F52 | The model has version 2. Version 1 is still accepted and simply has no graph signals. |

## 4. Tests

| ID | Scenario | Expected | Rules |
|---|---|---|---|
| FT-01 | Two requests that differ only in identifiers and parameter values | Same step | BK-F31 |
| FT-02 | Static files, a `.php` under an upload directory, a `.js` with parameters | Only the first are assets | BK-F31 |
| FT-03 | Action sent without its learned predecessor | `medium`, `flow.missing_prerequisite`, with what was missing | BK-F35, BK-F38 |
| FT-04 | A new session walking the learned path | No signal | BK-F35 |
| FT-05 | One origin repeats a shortcut in 200 sessions | The step does not enter the model | BK-F34 |
| FT-06 | Refused requests from 30 origins | Teach nothing | BK-F33 |
| FT-07 | Origins flagged by the WAF, and origins scanning directories, also walk a shortcut | The shortcut does not enter the model; clean origins still teach | BK-F33 |
| FT-08 | A quarter of the sessions open a bookmark with the result | The rule falls back to a weaker predecessor instead of flagging them | BK-F35 |
| FT-09 | An entry point with no predecessor | Known step, no rule | BK-F35 |
| FT-10 | An integrator on its own path; then the same client sends a browser-only action | Silent; then `medium`, `flow.class_mismatch` | BK-F32, BK-F38 |
| FT-11 | Unknown action; unknown read | `low`; none | BK-F38 |
| FT-12 | Action with its path, arriving cross-site | `medium`, `flow.cross_site_action` | BK-F38 |
| FT-13 | Three distinct steps off the path; the same step repeated | `high` on the third distinct step; repetition does not escalate | BK-F38 |
| FT-14 | Predecessor seen 61 minutes ago with a 30-minute window | Signal again | BK-F37 |
| FT-15 | Session identifier changes mid-flow | Silent with origin history; `medium` without it | BK-F37 |
| FT-16 | 1 000 sessions with a limit of 10 keys; 1 000 steps in one key | 10 keys kept; at most 256 steps | BK-F37 |
| FT-17 | Invalid learning parameters | Refused | BK-F34, BK-F35 |

| FT-18 | Model file with a repeated key, a wrong type, an unknown version or an empty rule | The whole file is refused | BK-F36 |
| FT-19 | Gate configuration: no `flow` block; `monitor` without a model; `enforce`; window of 5 seconds | `off`; the last three are refused | BK-F40 |
| FT-20 | Gate in `monitor`, an action sent without its path | The decision is identical to the gate without the signal; the signal goes with it as `medium` | BK-F30, BK-F40 |
| FT-21 | The gate refuses a request for the predecessor; then the action arrives | The refused request does not count as path walked | BK-F37 |
| FT-22 | Request with a session cookie and with a device key | The module receives only hashes and parameter names; the origin is the last hop written by the edge | BK-F31, BK-F37 |
| FT-23 | Decision log with and without a signal | The line without a signal is unchanged; the line with one carries level and reason, never the path | BK-F30 |
| FT-24 | Gate in `monitor` without the model | Does not start | BK-F36 |
| FT-25 | Configuration reloaded from `monitor` to `off` | No signal from the next request on | BK-F40 |
| FT-26 | Request challenged with 429, then the same request with the challenge solved | Not scored and not in the history; scored on the pass | BK-F37 |
| FT-27 | Learning on the reference corpus, twice | Transitions with count and `fast_ms`, `max_repeat`, `min_support`; both models byte-identical | BK-F43 |
| FT-28 | A transition walked by one session only | Not in the model | BK-F43, ST-706 |
| FT-29 | Session on the learned path; then `home` followed by a step that never followed it | Silence; then `low`, `flow.rare_transition` | BK-F44 |
| FT-30 | A step that follows the one before the last, not the last | Uncertain, no `flow.rare_transition` | BK-F45, ST-701 |
| FT-31 | 400 ms and 600 ms between two steps whose `fast_ms` is 1000 | `low`, `flow.too_fast`; then silence | BK-F46, ST-700 |
| FT-32 | The same action six times with `max_repeat` 1 | `medium`, `flow.excessive_repeat`, only on the sixth; never `high` alone | BK-F47 |
| FT-33 | Requests without a session, faster than `fast_ms` | No graph signal | BK-F48 |
| FT-34 | Model learned from 30 sessions, transition never seen | No signal (sample too small) | BK-F44 |
| FT-35 | Version 2 model reread; version 1 model; transitions with count 0, negative or above 32 bits | Same model; accepted; whole file refused | BK-F52 |
| FT-36 | Approval: other bytes, untrusted key, the same person twice, two people, different previous model | Refused; refused; counts as one; accepted with 2; refused | BK-F50, ST-703, ST-704, ST-705 |
| FT-37 | Diff between the approved model and one with a new flow | New steps and transition listed in stable order; empty for the same model | BK-F51, ST-702 |
| FT-38 | Eight goroutines scoring at once (`-race`) with a 4096-key bound | No race; at most 4096 keys | BK-F49, ST-707 |
| FT-39 | Gate with `flow.approvers`: no approval file, approval by an unknown key, valid approval, two required, model changed after approval | Does not start; does not start; starts; does not start; does not start. Without `flow.approvers` it starts and reports the digest | BK-F50, ST-703 |
| FT-40 | `flow.minApprovers` 0 and 6 | Configuration refused | BK-F50 |

FT-01..FT-18 and FT-27..FT-38 are the tests of `go/flow`; FT-19..FT-26, FT-39 and FT-40 are in `go/gate`. BK-F39 and BK-F42 have no code yet; of BK-F40, `off` and `monitor`.

## 5. Measurement (laboratory, 2026-11-29)

Target: DVWA 1.9 on Ubuntu 14.04, behind a recording proxy with Coraza 3.8.1 and CRS 4.25.0 (paranoia 1) in observation. Four windows of mixed traffic, each learned and scored against another one.

- **Legitimate traffic**: a real Chromium driven by clicks, in eight usage profiles chosen to cause false positives (plain browsing, bookmark opened with a live session, cold deep link, several tabs, session expired mid-form, password change, upload, impatient reload/back), plus a non-browser integrator and an uptime monitor. 172 clients per window (141 in the last one, cut by the run limit); about 15 500 requests in all.
- **Attack traffic**: the scripted battery the laboratory already had, run unchanged at the same time: 12 clients that log in and call the vulnerable endpoints directly (SQLi, XSS, command injection, web shell upload and use) and 6 directory scans, per window.

| Measure | Result |
|---|---|
| Legitimate clients with a `medium` or `high` signal (defaults) | **1 of 657** (a bookmarked result URL; 2 requests). None reached `high` |
| Scripted attack clients with a signal | **48 of 48**, all `high` |
| Directory scans with a signal | 0 of 24, by design (unknown read routes belong to the guard and the deceive) |
| Same attack clients when flagged origins are allowed to teach (BK-F33 off) | **0 of 12**: the model learns the attack as normal |
| Coverage 0.90 instead of 0.98 | 14 of 657 legitimate clients with a signal |
| Session history only, no origin history | 6 of 657 at coverage 0.98; 41 of 657 at 0.90 |
| Legitimate clients the WAF alone would refuse (paranoia 1, last window) | 9 of 141 (`phpinfo.php`); the path signal flagged none of them |

Per request, in the last window: the command injection (`ip=…;id`), which CRS at paranoia 1 lets through, got a `medium` or `high` signal in 24 of 24 requests; XSS and upload were caught by both; the direct SQLi was caught only by the WAF, because the legitimate integrator walks the same path; the uploaded web shell called with `?cmd` got only `low`; the planted web shell driven by a header got nothing.

What this does **not** show: the profiles are synthetic and think time was compressed (60 to 450 ms); DVWA has few routes; the attack side is one family of scripted clients; an attacker that imitates the path was not measured, and by construction gets no signal (ST-391); `min_sessions` and `min_origins` were lowered to 5 for the size of the laboratory.

### 5.1 Cost of the scorer

`go test ./flow -bench Observe` (`flow/bench_test.go`), 20 000 sessions, 4 vCPU Xeon 2.3 GHz, Go 1.27, before and after the graph signals and the shards:

| Measure | Before | After |
|---|---|---|
| One request, one goroutine | 0.61 µs | 1.04 µs |
| Four goroutines at once, per request (aggregate) | 0.68 µs | 0.51 µs |
| Allocations per request | 9 (176 B) | 9 (187 B) |

The graph adds about 0.4 µs per request on one core, and the shards more than pay for it under concurrency. Both are two orders of magnitude below the 50 µs budget of BK-F49 and do not move the gate's p99 of about 2 ms. Memory per session grows by the last three steps and a small repetition counter, inside the key bound of BK-F37.

## 6. Threats

ST-390 to ST-397 and ST-700 to ST-707, listed in [threat-model.md](threat-model.md) with their residual risk, outside the pre-mitigation count.

| ID | Threat | Treatment | Rules | Level |
|---|---|---|---|---|
| ST-390 | Poisoning: during learning, many origins walk the shortcut until it becomes normal. Measured: without exclusion, detection falls from 12 of 12 to 0 | Flagged origins teach nothing; minimum of sessions and origins; the model is a draft a person approves | BK-F33, BK-F34, BK-F36 | High |
| ST-391 | Imitation: the attacker requests the predecessor and then attacks | Accepted. The signal is not a control; the WAF, the guard and declared flows still apply. Imitation costs more requests and exposes timing | BK-F30, BK-F39 | Medium |
| ST-392 | History planting: the predecessor counts as seen even when it was refused or redirected, because the history is written before the response exists | Open. Write the history from the response side (access log or the response phase of `ext_proc`) | BK-F37 | Medium |
| ST-393 | Shared origin: behind the same NAT, the history of other users covers the attacker | Accepted for the signal; `class_mismatch` and the other controls do not depend on it. Origin history can be turned off, at the cost measured in §5 | BK-F37 | Low |
| ST-394 | Forged `Sec-Fetch-*` to pick the class | The class proves nothing; both classes have rules, and the forged class still lacks the history | BK-F32 | Low |
| ST-395 | Memory pressure: many sessions evict the history of real users, who then get a signal | Bounded memory; the worst outcome is a step-up; alarm on eviction rate | BK-F37, BK-F39 | Low |
| ST-396 | The history is behavioural data about a person | Steps only, never values; hashed session identifier; short window; nothing persisted by the scorer | BK-F31, BK-F37 | Medium |
| ST-397 | Model drift after a release: new paths look like attacks | Draft plus `monitor` on every new model; validity | BK-F36, BK-F40, BK-F42 | Medium |
| ST-700 | Imitation at human pace: the attacker walks the path and waits between steps | Accepted. `flow.too_fast` only catches clients faster than the fastest people; the other controls still apply | BK-F46 | Medium |
| ST-701 | Noise: tabs, the back button and bookmarks make legitimate jumps look like rare transitions | Rare transition is only `low`; a step that follows one of the previous steps is uncertain; no judgement without sample | BK-F44, BK-F45 | Low |
| ST-702 | Poisoning of pace and repetition: during learning, clients repeat or rush to raise `max_repeat` or lower `fast_ms` | Flagged origins teach nothing; percentiles over at least `min_sessions` sessions; `diff` shows the change to the person who approves | BK-F33, BK-F43, BK-F51 | Medium |
| ST-703 | The model file is swapped on disk | With `flow.approvers` the gate refuses a model whose bytes were not approved; the digest goes to the start log either way | BK-F50 | Medium |
| ST-704 | An approver's private key leaks | `flow.minApprovers` 2 asks for two people; approver keys never live on the gate | BK-F50 | Medium |
| ST-705 | Rollback to an old approved model that missed a fix | Accepted: an old approval stays valid. The chain of previous models and the digest in the start log show which version runs | BK-F50 | Low |
| ST-706 | The graph becomes a behavioural fingerprint of a person | The sequence lives only in memory for the window; the model keeps only aggregates (a transition needs two sessions, an interval needs `min_sessions`); the decision log keeps only level and reason | BK-F43, BK-F48 | Medium |
| ST-707 | CPU pressure: scoring costs grow with traffic and slow every request | Shards with their own locks; budget of 50 µs at p99, measured | BK-F49 | Low |

## 7. Command

```bash
possessio-flow learn -in access.jsonl -model flow.json
possessio-flow score -in access.jsonl -model flow.json
possessio-flow diff -model approved.json -new flow.json          # what changed (drift), before approving
possessio-flow approve -model flow.json -key me.key -previous approved.json   # writes flow.json.approval
possessio-flow verify -model flow.json -approvers approvers.pem -min 1
```

The input is one JSON object per line: `ts` (milliseconds), `origin`, `sid` (hashed), `method`, `path`, `query` and `body` (parameter names), `status`, `dest`, `site`, `waf` (flagged by another component). `score` prints one signal per line, with `also` (other reasons) and `uncertain` (BK-F45). `approve` adds the signature of whoever holds the key to `<model>.approval`; a second person runs it again on the same file.

### 7.1 In the gate

```json
"flow": { "mode": "monitor", "model": "/etc/possessio/flow.json", "sessionCookie": "SESSION", "windowSeconds": 1800,
          "approvers": "/etc/possessio/flow-approvers.pem", "minApprovers": 1 }
```

With `approvers`, the gate reads `/etc/possessio/flow.json.approval` and does not start unless the approval covers exactly the model bytes (BK-F50).

Without the block the signal is `off`. In `monitor` the gate scores every request it has already decided to forward, attaches the signal to the decision and, when the level is not `none`, adds `flow_level` and `flow_reason` to that request's line in the decision log (BK-X31). The step is never logged, because the decision log carries no path (BK-S4). The signal is not part of the adapter verdict: in `monitor` the edge has nothing to do with it. The request is scored once, on its final pass: after the core, the bot challenge and the extensions. A request that was refused, challenged (429) or answered by the gate itself is not scored and does not enter the history. The model path has to be absolute and clean, and the file is read through its directory, so a symbolic link in the name cannot lead out of it. A gate configured for `monitor` does not start without the model, and a reload of the configuration to `off` turns the signal off at once. The decision, the status and the headers are the same as without the signal. `enforce` is refused by the configuration until the graded responses exist. The session is the hash of the device key when there is proof of possession, otherwise the hash of the configured cookie. The gate does not see the request body in `ext_authz`, so a model for the gate has to be learned from a log with the same view (query parameter names only).

## 8. Not done yet

1. The three responses of BK-F39 (step-up, WAF paranoia per session, eligibility for diversion) and the `enforce` mode.
2. The history in the shared cache (BK-E44): today it lives in the memory of each gate process.
3. Validity of the model (BK-F42). Approval and signature exist (BK-F50); turning `flow.approvers` on by default is left for when `enforce` exists.
4. History written from the response side (ST-392). The gate already leaves out what it refuses itself; a refusal by the backend still counts.
5. A second measurement with an attacker that imitates the path and with real, uncompressed traffic, now also for the graph signals (BK-F44..F47) and their false positives.
6. The graph signals feed the risk score only once the graded responses exist: the path is scored after the decision, so feeding the score would change the next request, which is `enforce`.
7. Correlation with the browser action log, when it is in main.
