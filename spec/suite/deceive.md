# `possessio-deceive`: active defense by deception inside the perimeter

**English** · [Português (Brasil)](deceive.pt-BR.md)

> Draft 0.1.0 · 2026-11-27 · implemented in `go/deceive`, off by default; see [docs/roadmap.md](../../docs/roadmap.md). Decision: [S-0013](adr/S-0013-deceive.md). The console may call it "Possessed mode"; the technical name is `possessio-deceive`.

## 1. Why

The gate already knows, with certainty, when a request comes from someone who is attacking: a proof signed by the wrong key, a replayed `jti`, a revoked certificate, a token bound to another device. Today it refuses. Refusing tells the attacker to try something else at full speed. Diverting that traffic to a convincing fake that answers slowly and never ends wastes the attacker's time and, for AI agents, their tokens, while we learn their techniques. All of it happens **on our own systems**: nothing is sent to, run on or changed in the attacker's systems.

## 2. Frameworks it maps to

| Framework | Items | Source |
|---|---|---|
| MITRE D3FEND, tactic Deceive | Decoy Environment (D3-DE), Connected Honeynet (D3-CHN), Decoy File (D3-DF), Decoy User Credential (D3-DUC), Decoy Session Token (D3-DST), Decoy Object ("Lure"), Decoy Network Resource | [D3FEND Deceive](https://d3fend.mitre.org/tactic/d3f:Deceive/) (**confirmed**, D3FEND 1.6.0) |
| MITRE Engage | Goals Expose, Affect, Elicit; activities such as Lures, Decoy Artifacts, Network Manipulation | engage.mitre.org (**not verified**: the site refused automated access; to be checked by hand) |

## 3. Prior work

| Reference | What it shows | Used for |
|---|---|---|
| [Cloudflare, "Trapping misbehaving bots in an AI Labyrinth"](https://blog.cloudflare.com/ai-labyrinth/) (2025) | AI-generated, linked decoy pages served to unauthorized crawlers | Plausible generated content, served only to classified traffic |
| [Nepenthes](https://zadzmo.org/code/nepenthes) | Endless generated pages that trap LLM scrapers | Infinite pagination, cheap text generation |
| [endlessh](https://github.com/skeeto/endlessh) | SSH tarpit that drips an endless banner | Drip-feed responses, near-zero cost per held connection |
| [LLM Agent Honeypot](https://arxiv.org/abs/2410.13919) (2024) | Honeypot that detects LLM agents by prompt injection and response timing | Detecting AI agents and measuring their behavior |
| [HoneyGPT](https://arxiv.org/abs/2406.01882) (2024) | LLM-driven terminal honeypot that stays plausible | Dynamic responses that resist honeypot fingerprinting |
| [Mantis](https://arxiv.org/abs/2410.20911) (2024) | Decoys plus prompt injection that turn the attacker's LLM against itself | Only its detection and delay ideas. **Excluded**: any content meant to make the attacker's agent run actions on its own side (hack back) |

## 4. Architecture

```mermaid
flowchart LR
    c["Client"] --> g["possessio-gate"]
    g -- "valid" --> b[("Real backend")]
    g -- "high-confidence attack<br/>(enforce in deceive)" --> d["possessio-deceive<br/>isolated, ephemeral"]
    subgraph iso["Deception zone (no route to production)"]
        d --> gen["Synthetic data generator<br/>schema learned, seeded per session"]
        d --> pol["Adaptive policy<br/>latency, depth, loops"]
        d --> llm["Optional LLM text<br/>(our side, cost breaker)"]
        d --> tel["Intelligence<br/>techniques, JA4, timing"]
    end
    tel -- "indicators" --> siem["SIEM / SOC / WAF"]
```

| ID | Rule |
|---|---|
| BK-V10 | Diversion happens only at the gate and only on high-confidence signals: repeated invalid DPoP signature, `jti` replay, revoked or unknown certificate presented with a valid-looking token, token bound to another device, canary token used, scanning of non-existent routes beyond a threshold. Plain errors (expired token, clock skew, first failure) are never diverted. |
| BK-V11 | Modes per route: `off`, `monitor` (records what would have been diverted, diverts nothing, learns the schema), `enforce`. **Default `off`.** Leaving `off` needs, once, the owner and sign-off recorded from legal and the SOC. From `monitor`, promotion to `enforce` is **automatic** when the readiness criterion of BK-V16 holds (decision of the maintainer, 2026-11-27); if the criterion regresses, the route goes back to `monitor` by itself. `monitor` never diverts a **new** session; a session already diverted before the demotion stays diverted under BK-V15 until `maxSession` or until it is released (BK-V14); a false positive already releases its origin (decision P-D, 2026-11-28). |
| BK-V12 | The deception zone has no credentials, no keys, no real data and no network route to production; egress is blocked except to the telemetry sink. Every session runs in an ephemeral sandbox destroyed at the end. |
| BK-V13 | Resource limits: maximum held connections overall and per source, maximum session duration, CPU and memory per sandbox. When a limit is reached, new diversions become a fast refusal, never a slowdown of real traffic (fail toward refusing, not toward serving). |
| BK-V14 | Exception list (partners, monitoring, our own scanners, pentest windows) and immediate reversal: an operator can release a source and the next request goes to the normal path. |
| BK-V15 | A diverted session never returns to the real backend in the same session, even if it later sends valid credentials. |
| BK-V16 | Readiness for automatic `enforce`, all measured over the last `monitor` window (default 14 days, minimum 7): (a) schema coverage: at least 90 % of the route's observed endpoints and 95 % of their fields learned, with types, formats and pagination; (b) convincing test: fake responses pass the same validators as real ones (OpenAPI schema, field formats, check digits), and their latency and size distributions are within a configured distance of real traffic (for example two-sample Kolmogorov-Smirnov statistic ≤ 0.1); (c) zero false positives in the window: no source that would have been diverted was later shown legitimate; (d) at least N would-divert events (default 50) so the decision is not based on noise. |
| BK-V17 | The readiness check reruns daily; any criterion failing, a false positive, a schema change in the real API or a new release of the application returns the route to `monitor` and raises an alarm. Every promotion and demotion is audited. |
| BK-V18 | A read-only diversion lookup (`Diversion.Active`) may run before `possessio-waf` and sends a session with a live diversion straight to the zone; the zone route skips the WAF and the main `ext_authz`. It never classifies, counts or creates a diversion (that stays at the gate, BK-V10), honors expiry, exceptions, release and capacity, and fails open to the normal chain (S-0027). |

## 5. Synthetic data that looks like the application

| ID | Rule |
|---|---|
| BK-V20 | The schema of fake responses is learned from the application's OpenAPI document or from field shapes observed in `monitor` (names, types, formats, lengths, enumerations, pagination), never from field values. |
| BK-V21 | Values are synthetic and format-valid (for example, a tax id with a valid check digit that belongs to nobody, account numbers in a reserved range, IBAN-like strings that fail at the bank), never derived from real records. |
| BK-V22 | Generation is deterministic per session through a seed, so the same attacker sees a consistent world (the same "customer" twice) and the honeypot is harder to fingerprint. |
| BK-V23 | Every fake object can carry a canary (unique identifier, decoy credential or session token per D3FEND DUC/DST) so that its later use anywhere is detected and attributed to the session. |

## 6. Adaptive policy: keep them, then slow them

The policy decides per session, from what the attacker does, which technique to apply next. It starts **fast and rich** so an agent commits to exploring, then **escalates** cost as the attacker insists.

| Stage | Signal | Technique | Goal |
|---|---|---|---|
| Hook | First diverted requests | Normal latency, full and plausible responses, many links and IDs to follow | Make the agent commit (Expose, Elicit) |
| Hold | Agent follows links or paginates | Infinite pagination, nonce that always needs renewing, enrollment that always needs "one more step", consistent fake objects | Time (Affect) |
| Slow | Agent persists past N requests or M minutes | Rising, jittered latency; drip-fed bodies (bytes per second); occasional retryable errors (429, 503 with `Retry-After`) | Time and connections held at near-zero cost to us |
| Burn | LLM agent detected (timing, prompt-injection canary in content, request patterns) | Longer plausible text and documents that an agent tends to read whole; deeper link trees | Tokens on the attacker's side, cheap on ours |
| Release | Limits reached, session idle, or cost breaker | Close quietly or answer a generic error | Keep our cost bounded |

| ID | Rule |
|---|---|
| BK-V30 | The stage machine and its thresholds are configuration; responses vary within each stage (timing, order, wording) to resist fingerprinting. |
| BK-V31 | Dynamic text is generated **on our side**, preferring cheap generators (templates, Markov chains) and calling an LLM only when an LLM agent is detected, under a cost breaker per session, per source and per day. |
| BK-V32 | Content never contains instructions intended to make the attacker's agent execute commands, download or run anything, access third parties or change its own systems. Prompt injection is used only as a passive detection canary, never as a payload. |
| BK-V33 | No response carries malware, exploits or links to third-party resources. |

## 7. Metrics

| Metric | Meaning | Target or use |
|---|---|---|
| Dwell time per session | Time the attacker spends in the deception zone | Main effectiveness measure |
| Requests and depth | Requests and link depth reached | Engagement |
| Estimated attacker tokens | Characters served to sessions classified as LLM agents, converted to tokens | Burn effectiveness |
| Abandonment point | Stage and request at which the attacker leaves | Tune thresholds |
| Canary triggered | Fake credential or object used elsewhere | Attribution, early warning |
| False positives | Legitimate users or partners diverted | **Target zero**; each one is an incident |
| Our cost | CPU, memory, connections and LLM spend per session and per day | Must stay far below the attacker's |
| Time gained ratio | Attacker time ÷ our CPU time | Efficiency |

| ID | Rule |
|---|---|
| BK-V40 | These metrics are exported per route and per source class, without personal data. |
| BK-V41 | Every diversion of a source later shown to be legitimate opens an incident, and the source goes to the exception list until reviewed. |
| BK-V42 | Indicators (JA4 fingerprints, techniques, paths, timing) go to the SIEM, the SOC and, after review, to WAF rules. |
| BK-V43 | Sessions diverted by a high-confidence signal (BK-V10) may feed the patch factory of the guard as findings in the neutral pentest format (BK-G82, BK-G83). A request shape (method, path, names of query parameters and of top-level body fields; values ignored) becomes a finding only when it appears in at least two distinct diverted sessions (configurable, never below two by default); at most 20 requests per session are used; bodies above 64 KiB are dropped. A finding is a candidate for a patch, never a rule by itself: it goes through drafting, compiler, regression corpus and human signature like any other (BK-G32, BK-G81). Implemented in `go/deceive/finding`. |
| BK-V44 | What an attacker sends may carry stolen credentials or third parties' personal data. Before a request becomes a finding, credential and identity headers (`Authorization`, `DPoP`, `Cookie`, client certificate headers, `Possessio-Context`, API keys, CSRF tokens) are removed, and a request whose target, body or remaining headers look like a secret (BK-T21 heuristic) is dropped and counted, never masked. Findings name the diversion reason and a hash of the shape, never the session pseudonym. |

## 8. Acceptance criteria

1. With `deceive` off (default), the gate behaves exactly as before (BK-V11).
2. In `monitor`, nothing is diverted and the would-divert count is reported; when every readiness criterion holds the route moves to `enforce` by itself, and back to `monitor` when one fails (BK-V11, BK-V16, BK-V17).
3. An expired token or a first clock-skew failure is never diverted (BK-V10).
4. From the deception zone, no connection to production, credentials or the internet succeeds (BK-V12).
5. At the held-connection limit, further diversions get a fast refusal and real-traffic latency is unchanged (BK-V13).
6. Two requests of the same session see the same fake customer (BK-V22).
7. The LLM cost breaker stops generation at its limit and the session falls back to templates (BK-V31).
8. A content review finds no instruction aimed at executing anything on the attacker's side (BK-V32).
9. A shape seen in one diverted session never becomes a finding; the same shape in two sessions becomes one finding with no credential header and no secret-looking value (BK-V43, BK-V44).
