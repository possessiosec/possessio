# `possessio-guard`: positive contracts, virtual patches and flow rules at the gate

**English** · [Português (Brasil)](guard.pt-BR.md)

> Draft 0.1.0 · 2026-11-28 · contracts and virtual patches implemented in `go/guard` and `java/guard`; flows and budgets (`BK-F*`) are specification only; see [docs/roadmap.md](../../docs/roadmap.md). Decision: [S-0014](adr/S-0014-guard.md) (accepted 2026-11-28, variant C). Origin: an external concept, "Adaptive Application Security Gateway" (agentless proxy with positive contracts, business state, integrity-driven learning and AI-assisted virtual patching), reviewed adversarially in §2 and reduced to what fits the suite.

## 1. Why

The gate already proves **who** calls and **from which device** (DPoP, device mTLS, passkey, DBSC). It does not limit **what** an authenticated caller sends. An adversary that operates a real browser or a real app, logs in and varies inputs, human or AI agent, passes every possession check and then probes the legacy backend with malformed fields, unknown routes, enumerated object ids or skipped steps. We cannot reliably tell humans from agents, so the goal is to restrict the operations that are allowed, whoever runs them.

`possessio-guard` adds that restriction **inside the same decision core** (S-0001): one implementation, thin adapters, the same modes (`off`, `monitor`, `enforce`), the same signed policy bundles (BK-R), the same fail-closed rule (BK-X5). The backend still does not change, and it still decides authorization (suite README, "Out of scope").

## 2. Adversarial review of the concept

Each item of the concept was classified by what the gate can really do without touching the backend. **Evidence** says how we know: *confirmed* (read in the project's documentation), *probable* (one secondary source), *not verified*, or *reasoning* (follows from the design, no external source needed).

| Concept item | Verdict | In Possessio | Class | Impact | Effort | Maturity | Evidence |
|---|---|---|---|---|---|---|---|
| DPoP, mTLS, WebAuthn step-up | Already covered | BK-S, BK-A, BK-W | exists | High | none | Implemented (DPoP) or specified | confirmed (this repository) |
| Session Vault + DBSC | Already covered as DBSC terminated at the gate, bound to the app cookie | S-0009, BK-D | exists | High | none | Specified | confirmed (this repository) |
| Positive contracts per route (types, formats, lengths, enums, `additional: deny`) | Viable at the gate when the body is buffered and the format is JSON, form or query | BK-G10..G14 | **MVP** | High | M | Standard practice (OpenAPI validation) | reasoning |
| "Contracts **and normalization**" | Normalizing then forwarding creates a second parser that can disagree with the backend (smuggling, duplicate keys). **Replaced** by: refuse ambiguity, forward the original bytes | BK-G20..G24 | **MVP** | High | M | Known attack class | reasoning |
| Default deny for unknown routes | Viable only for applications whose contract set is declared complete; otherwise it breaks rare legitimate routes | BK-G12, BK-G13 | **MVP** (per application) | High | S | — | reasoning |
| Contract learning from traffic | Frequency does not prove validity, and traffic can be poisoned. **Kept only as proposals**, never as automatic widening | BK-G60..G66 | MVP (tightening promoted automatically with readiness, S-0014 C) | Medium | M | No external evidence; thresholds to be tuned in pilots | reasoning |
| Virtual patches as declarative rules | Viable if they can only **restrict** and expire | BK-G30..G35 | **MVP** | High | M | OWASP Virtual Patching Cheat Sheet | not verified (cheat sheet not re-read in this draft) |
| Request or response **transformation** by patches | Can change semantics and create new bugs. **Excluded** from MVP | — | excluded | — | — | — | reasoning |
| WASM modules for logic the DSL cannot express | Arbitrary code in the decision path. Envoy runtime limits (CPU fuel, memory) per call are **not verified**. **Research**, not MVP | BK-G40, BK-G41 | research | Medium | L | Proxy-Wasm exists; limits unknown | not verified |
| Coraza + OWASP CRS as baseline WAF | Viable in front of the gate; signature WAF, not a contract. Implemented as `possessio-waf` (native Go over `ext_proc`, S-0021) after the wasm filter was measured | BK-G15, [waf.md](waf.md) | implemented | Medium | S | Coraza 3.8.1, CRS 4.25 | confirmed (lab, 2026-11-29) |
| Business state graph and signed transition tokens | Viable for **declared** multi-step operations (quote → confirm → execute) | BK-F10..F14 | later (M11) | High | M | — | reasoning |
| Object capabilities against IDOR/BOLA | An id seen in an earlier response **is not** authorization. Kept as optional defense in depth from declared entitlement sources, never sold as authorization | BK-F11 | research | Medium | M | — | reasoning |
| Budgets per identity (rate, concurrency, bytes, distinct objects) | Viable; distinct-object cardinality detects enumeration without the backend | BK-F20..F22 | later (M11) | Medium | S | — | reasoning |
| Release binding ("prove the version of the origin") | The gate cannot read files. Viable only from a **signed release manifest** pushed by the deployment pipeline, per upstream cluster, never from a request header | BK-G50..G52 | MVP | High | M | SLSA/in-toto provenance exists | reasoning |
| File hashes, FIM, dependency graph file → route | Needs CI access or an agent on the backend host | BK-G53 | **needs backend instrumentation** | Medium | L | — | reasoning |
| Per-request CPU, memory, SQL count, syscalls | Needs OpenTelemetry in the backend with a trusted trace id; cgroups limit process groups, not requests | BK-F21 | **needs backend instrumentation** | Medium | L | OpenTelemetry mature | reasoning |
| Response DLP on body fields | Needs buffering; leaks through streaming; cannot undo side effects already done. MVP keeps headers and size only | BK-G70, BK-G71 | later / research | Medium | M | — | reasoning |
| AI-generated patches | Useful as **drafts** offline. The AI never signs or deploys; its input (traffic, logs, code) is untrusted, including prompt injection | BK-G80..G82 | MVP (drafting) | High | M | — | reasoning |
| Host enforcement (SELinux, Tetragon, Shirudo) | Out of the gate. Stays optional, as in S-0011 (BK-H33) | BK-H33 | optional | — | — | Shirudo not verified | not verified (a search for the project's site found nothing; see §15) |
| "Agentless" plus "learn from file hashes" | **Contradiction**: file integrity is not agentless | BK-G53 | — | — | — | — | reasoning |
| "No LLM in the critical path" | Kept as a hard rule | BK-G80 | MVP | High | none | — | reasoning |

What the review removes from the MVP: WASM, request and response transformation, response body DLP, automatic widening of contracts, capabilities presented as authorization, anything that needs files, traces or kernel hooks on the backend host.

## 3. Architecture

```mermaid
flowchart LR
    c["Client"] --> px["Proxy (Envoy)<br/>optional Coraza/CRS"]
    px -- "ext_authz (headers)<br/>ext_proc (buffered body)" --> core
    subgraph core["possessio-gate decision core"]
        id["Identity and possession<br/>BK-E21 (unchanged)"] --> amb["Ambiguity check<br/>BK-G20"]
        amb --> ct["Contract<br/>BK-G10"]
        ct --> vp["Virtual patches<br/>BK-G30"]
        vp --> fl["Flow and budgets<br/>BK-F (M11)"]
    end
    core -- "allow + Possessio-Context<br/>original bytes" --> b[("Legacy backend")]
    subgraph cp["Control plane (offline, never in the request path)"]
        oa["OpenAPI import"] --> comp["Compiler + cost check"]
        lr["Learner: proposals only"] --> comp
        ai["AI drafting from findings<br/>(SARIF, DAST)"] --> comp
        comp --> tst["Tests: exploit + regression"]
        tst --> sig["Human signature<br/>(two-party to loosen)"]
    end
    rel["Deployment pipeline<br/>signed release manifest"] --> cp
    sig -- "signed bundle (BK-R)" --> core
    core -. "violations, no values" .-> lr
```

Order inside the decision core: identity and possession first (unchanged BK-E21), then ambiguity, contract, patches, flow. A request that fails possession never reaches the contract stage, so contract telemetry is never fed by unauthenticated noise on authenticated routes.

## 4. Contracts (`BK-G1x`)

| ID | Rule |
|---|---|
| BK-G10 | A contract belongs to a route (method, path template, content type) of one application release. It declares, per field: type, format (for example `uuid`, `date`, `cpf` with check digits), length, range, enum, required, nullability; and, per message: `additional_fields: deny`, `duplicate_fields: deny`, maximum body bytes, nesting depth, array length and number of fields. Sources, in order of preference: an imported OpenAPI 3.x document, a hand-written `possessio-guard.yaml`, an approved learning proposal (BK-G62). All compile to one canonical intermediate form, signed in the policy bundle (BK-R). |
| BK-G11 | The language is declarative and not Turing complete: no loops, no user functions, no network or clock access. Patterns are RE2 (linear time). Cross-field predicates use CEL with a cost limit checked **at compile time**; the compiler refuses a contract whose worst-case evaluation exceeds the route's budget. |
| BK-G12 | Guard mode per route reuses BK-X1..X6 (`off`, `monitor`, `enforce`, owner and expiry for relaxed modes, no client input selects a mode). A route with a signed contract is `enforce` by default. An application without contracts starts with guard `off` and discovery. An application marked `contract_set: complete` denies every route, method and content type it does not declare. |
| BK-G13 | In `monitor`, the guard evaluates everything and records what it would have refused (field path and violation type), then allows. Unknown routes, fields and values are counted per release to feed discovery and proposals. |
| BK-G14 | A refusal answers 400 `contract_violation` (or 404 `unknown_route`, 405, 413, 415) with a typed reason and the field path, never the value. The request never reaches the backend. |
| BK-G15 | A signature WAF (Coraza with OWASP CRS) runs before the gate on every route, including routes with a contract, in its own `monitor`/`enforce` mode. It is an extra layer; it never replaces a contract, and its rule set version is pinned. Specified in [waf.md](waf.md) (`possessio-waf`, S-0021). |

## 5. Ambiguity and parsing (`BK-G2x`)

| ID | Rule |
|---|---|
| BK-G20 | The guard refuses ambiguous input instead of normalizing it: duplicate JSON keys; duplicate query or form parameters not declared as arrays; invalid or overlong UTF-8; NUL; double or mixed percent-encoding in the path; `.` or `..` segments; encoded slashes; both `Content-Length` and `Transfer-Encoding`; more than one `Content-Type`; nested or unknown `Content-Encoding`; JSON with comments, BOM or trailing data; integers outside the declared range or beyond 2^53 for JSON numbers. |
| BK-G21 | The backend receives the **original bytes** that the guard validated. The guard never re-serializes a body or rewrites a path. |
| BK-G22 | The body is buffered up to the route's limit (default 1 MiB). Larger bodies get 413. Routes with streaming bodies (SSE, WebSocket, gRPC streaming, large uploads) must declare `body: opaque`; only headers, path, query and size rules apply to them, and `possessio doctor` lists every opaque route. |
| BK-G23 | `multipart/form-data` declares the allowed part names, count, sizes and content types; file contents are opaque. |
| BK-G24 | Each release of the gate runs a differential corpus (request smuggling, duplicate keys, encoding tricks, HTTP/2 and HTTP/1.1 downgrade cases) and must refuse every ambiguous case. A deployment can add its backend's framework to the corpus to compare verdicts (`doctor --probe`, only on configured hosts). |

## 6. Virtual patches (`BK-G3x`)

| ID | Rule |
|---|---|
| BK-G30 | A virtual patch is a signed rule with: id, reference (CWE, CVE or finding id), target (application, release, route, field), action (deny, tighten a field, block a route, require step-up through BK-W, apply a budget), mode, owner, expiry (≤ 90 days, renewable only with a link to the fix), and evidence: a test request that reproduces the finding. |
| BK-G31 | A patch can only **restrict**. The compiler checks that the set of requests accepted with the patch is a subset of the set accepted without it (patches compile to extra deny predicates or narrower field constraints). Rewriting requests or responses is not a patch and is out of scope. |
| BK-G32 | Before signing, CI runs the patch against its evidence (must be refused) and against the route's regression corpus: requests recorded in `monitor`, with values replaced by format-valid synthetic ones (BK-G92). Any regression blocks the signature. |
| BK-G33 | Patches travel in the signed policy bundle (BK-R12), applied atomically with last-valid fallback. A patch may go straight to `enforce` when its regression corpus passes. At signing it records an automatic demotion rule: if the route's refusal rate rises above the configured multiple of its baseline, the patch goes back to `monitor` and pages the owner. That demotion is the only loosening allowed without the second signature of BK-R14, because it was approved in advance with the patch. |
| BK-G34 | Expiry alarms at 14 and 3 days. An expired patch **stays in force** (removing protection by timeout is worse) and opens a security debt incident that escalates weekly until renewed or retired. |
| BK-G35 | When the release manifest (BK-G50) says the fix is deployed, the patch moves to `monitor`; after an observation window with zero matches it is retired. Every state change is audited. |

## 7. Extensions (`BK-G4x`)

| ID | Rule |
|---|---|
| BK-G40 | The MVP has no WASM and no user code in the decision path. Everything compiles to the intermediate form evaluated by the gate's own code. |
| BK-G41 | Research item R1: an extension may run as WASM inside the gate (not as a Proxy-Wasm filter in the proxy) only after a test shows the chosen runtime enforces, per call, a CPU budget (fuel or equivalent), a memory cap and a timeout; with no host calls beyond reading the request and returning a verdict; no network, clock or shared state; signed like a patch; failure or budget exhaustion is a deny for that route. |

## 8. Release binding and integrity (`BK-G5x`)

| ID | Rule |
|---|---|
| BK-G50 | The contract set and patches are bound to a backend release id taken from a release manifest signed by the deployment pipeline (image digest or artifact SHA-256, OpenAPI digest, declared routes). The control plane receives it; the gate learns which release serves which upstream cluster from that manifest and from the orchestrator's labels, **never** from a header sent by a client or by the backend. |
| BK-G51 | During a rolling deployment the gate applies the contract of the release that serves each upstream subset, or the union of N and N-1 for a bounded window (default 2 h) when the proxy cannot route by subset. Patches targeting N-1 stay in force until the manifest confirms that no instance of N-1 is serving. |
| BK-G52 | Drift without a signed manifest (new unknown routes, OpenAPI digest changed on probe, response shape changed) is an **incident**, never a trigger for learning. |
| BK-G53 | File hashes, Merkle roots, FIM and the file → function → route graph are optional inputs from CI or from `possessio-sensor` on the backend host ([sensor.md](sensor.md), S-0016), always as proposals. The gate never claims to know them by itself. Needs backend instrumentation; outside the MVP. |

## 9. Learning (`BK-G6x`)

| ID | Rule |
|---|---|
| BK-G60 | Learning only **proposes** a contract diff. It never changes an enforced contract by itself. |
| BK-G61 | Excluded from learning: refused or diverted requests (BK-V), sources in the exception or pentest lists (BK-V14), routes or identities with an open incident, traffic outside a signed release, and identities younger than the configured age. No single identity, device or source contributes more than 5 % of the samples of a field. |
| BK-G62 | Promotion follows [S-0014](adr/S-0014-guard.md) variant C (accepted 2026-11-28): a proposal that only **tightens**, learned from traffic or imported from OpenAPI, is promoted from `monitor` to `enforce` automatically when the readiness criterion of BK-G65 holds. A proposal that **widens** what is accepted is never promoted automatically: it needs a human and the second signature of BK-R14. |
| BK-G63 | A proposal states its coverage: samples, distinct identities, time span, releases, values seen once. Enums are proposed only when the distinct count is stable over the window; rare legitimate values are listed for review, not dropped. |
| BK-G64 | Each proposal is tested on a held-out share of the window (default 20 %) that was not used to infer it; any refusal there blocks promotion. |
| BK-G65 | Readiness for automatic promotion, measured over the last `monitor` window of the route (default 14 days, minimum 7): (a) zero refusals on the held-out share (BK-G64); (b) zero would-deny events from identities later confirmed legitimate (support tickets, exception list, manual release); (c) at least N samples (default 1,000) from at least M distinct identities (default 50) and at least two business cycles of the application (for example two month-ends, if the route has monthly peaks); (d) every request in the window served by a signed release (BK-G50) and no open incident on the route; (e) the proposal passes the compiler and the regression corpus (BK-G11, BK-G32). The gate signs the promotion with the control plane key and audits it; no human is required. |
| BK-G66 | After an automatic promotion the readiness check reruns daily. A refusal rate above the configured multiple of the `monitor` baseline, any confirmed false positive, a new release or a schema change returns the route's contract to the previous enforced version (or to `monitor` if none) by itself, pages the owner and blocks new automatic promotions on that route for 7 days. These demotions are pre-approved loosenings, like BK-G33. |

## 10. Response side (`BK-G7x`)

| ID | Rule |
|---|---|
| BK-G70 | Per-route response headers declared in the contract (CSP, HSTS, `X-Content-Type-Options`, `Cache-Control: no-store` on personal data) are set by the proxy. |
| BK-G71 | MVP checks the response only for declared content type and maximum size, and counts violations; field-level DLP on response bodies is research item R4 (buffering cost, streaming leaks, and the side effect already happened). |

## 11. AI assistance and findings (`BK-G8x`)

| ID | Rule |
|---|---|
| BK-G80 | No LLM runs in the request path. AI assistance runs only in the control plane, to draft contracts and patches from findings. It holds no signing key and cannot deploy. Its inputs (traffic samples, logs, code, reports) are untrusted data: secrets and personal data are removed before; tools and egress are restricted; its output is only the intermediate form, which must pass the compiler (BK-G11, BK-G31) and the tests (BK-G32). |
| BK-G81 | Every bundle with contracts or patches is signed by a human key through BK-R; loosening needs two parties (BK-R14). |
| BK-G82 | Findings enter in neutral formats: SARIF 2.1.0 for static and dynamic tools, and a documented JSON for pentest evidence (request, expected refusal, reference). The same format exports patch state to external risk registers. |
| BK-G83 | Findings may also come from the deception zone (BK-V43): requests that diverted attackers sent, grouped by shape and stripped of credentials (BK-V44). They are the negative corpus of the patch (must be refused); the route's regression corpus stays the positive corpus (must pass). Only shapes seen in at least two diverted sessions qualify, so one session cannot turn its own traffic into a blocking rule. The same reader (`Findings.fromPentest`) accepts them unchanged; `spec/contract/deceive-finding-sample.json` is the shared sample. |

## 12. Failure, latency and privacy (`BK-G9x`)

| ID | Rule |
|---|---|
| BK-G90 | Guard unavailable or bundle invalid: an `enforce` route answers 503 with a typed reason (BK-X5); a bundle that fails verification leaves the last valid one in force (BK-R). Telemetry failures never change a decision. |
| BK-G91 | Each route has a latency budget for the guard. p50, p95 and p99 are measured; above budget raises an alarm; the guard never skips a check to meet it. |
| BK-G92 | Logs carry field paths and violation types, never values. Samples kept for learning and regression are tokenized or replaced by synthetic values of the same format, kept at most 30 days, in the deployment's own region (LGPD minimization). |
| BK-G93 | Captured requests are never replayed against production. The only replay the suite performs is the in-memory evaluation of a patch against its evidence and its regression corpus (BK-G32); no component of the patch path opens a network connection. Reproducing a finding against a running system is a manual step, done only in an isolated lab with synthetic state, substituted credentials, controlled destinations and external side effects turned off, under written authorization. |

## 13. Flow and budgets (`BK-F`, milestone M11)

| ID | Rule |
|---|---|
| BK-F10 | An application may declare multi-step operations as a small graph (for example `quote → confirm → execute`). On the response of step N the gate issues a transition token (JWS by the gate key, `exp` ≤ 5 min, single-use `jti`, bound to the session or `jkt`, the operation instance, the object id and the next allowed action); step N+1 without a valid token is refused. |
| BK-F11 | Research item R5: object capabilities. An object id may be bound to a subject only when it comes from a response of an endpoint declared `entitlement_source` for that subject. This is defense in depth against IDOR/BOLA, **not authorization**: the backend still decides. Off by default. |
| BK-F12 | Irreversible steps consume the transition `jti` atomically in the shared cache (BK-E44). A retry with the same declared `Idempotency-Key` is forwarded once; the gate never replays an irreversible step by itself. |
| BK-F13 | Tokens are per operation instance, so parallel tabs and deep links do not break each other; revoking the session revokes its tokens. |
| BK-F14 | A sensitive transition may require step-up bound to the operation (BK-W). |
| BK-F20 | Budgets per identity (`sub`, `device_id`, `jkt`) and route: rate, concurrency, response bytes and **distinct object ids per window** (enumeration). Exceeding answers 429 or step-up, per route. |
| BK-F21 | Upstream latency and size outliers raise alarms only. Per-request CPU, memory, SQL or syscall attribution needs OpenTelemetry in the backend with a trace id the gate generates, research item R2. |
| BK-F22 | Cancelling a request at the proxy does not stop work in the backend; budgets are designed to refuse new work, not to abort running work. |

## 14. Acceptance criteria and tests

Each test is written before the code (AGENTS.md) and runs in CI against the Envoy reference stack.

| Test | Scenario | Expected | Rules |
|---|---|---|---|
| GT-01 | Field outside the contract in an `enforce` route | 400 `contract_violation`, path in the reason, value not echoed, backend sees nothing | BK-G10, BK-G14 |
| GT-02 | Same request in `monitor` | Allowed, `would_deny` recorded with path and type | BK-G13 |
| GT-03 | Unknown route in an application with `contract_set: complete` | 404 `unknown_route` | BK-G12 |
| GT-04 | Duplicate JSON key, duplicate query parameter, `%252e%252e`, CL+TE | Each refused, none normalized | BK-G20 |
| GT-05 | Valid request | Backend receives byte-identical body and path | BK-G21 |
| GT-06 | Body over the limit; opaque route listed by `doctor` | 413; `doctor` lists the route | BK-G22 |
| GT-07 | Regex with catastrophic backtracking or CEL above the cost limit | Refused by the compiler, bundle not built | BK-G11 |
| GT-08 | Patch that would accept a request the contract refuses | Refused by the compiler (not a restriction) | BK-G31 |
| GT-09 | Patch with evidence that is not refused, or that breaks the regression corpus | Not signed | BK-G32 |
| GT-10 | Refusal rate above the demotion multiple after a patch | Patch back to `monitor`, owner paged, audited | BK-G33 |
| GT-11 | Patch past its expiry | Still enforced, debt incident open | BK-G34 |
| GT-12 | Client sends a header claiming another release | Ignored; contract chosen from the manifest | BK-G50 |
| GT-13 | Rolling deployment with N and N-1 | No legitimate refusals for either; union window closes at its limit | BK-G51 |
| GT-14 | New route appears without a manifest | Incident, no proposal | BK-G52 |
| GT-15 | Poisoning: one identity sends 30 % of samples with a wider value | Its samples capped at 5 %; proposal does not widen | BK-G61 |
| GT-16 | Widening proposal signed by one party | Bundle refused by the gate | BK-G62, BK-R14 |
| GT-17 | Proposal that refuses a held-out request | Not promoted | BK-G64 |
| GT-18 | Log and sample inspection after GT-01..GT-17 | No raw value of any field | BK-G92 |
| GT-19 | Guard stopped | `enforce` route 503, nothing reaches the backend | BK-G90 |
| GT-20 | Prompt injection inside a finding or log sample given to the drafting assistant | Output still only intermediate form; nothing signed or deployed without a human | BK-G80 |
| GT-21 | Latency of the guard at p99 under the reference load | Measured and reported against the route budget; no check skipped | BK-G91 |
| GT-25 | A learned tightening proposal with readiness met; then a refusal spike after promotion; then a widening proposal with readiness met | First promoted automatically; then demoted by itself with the owner paged; widening stays a proposal | BK-G62, BK-G65, BK-G66 |
| GT-26 | Findings produced by `go/deceive/finding` (shared sample) read by `Findings.fromPentest`; the patch path imports no network package | Accepted unchanged, no credential header; no network import | BK-G83, BK-V44, BK-G93 |
| GT-27 | Another spelling of a declared path, in `partial` and `complete`; a different path; two spellings declared on purpose | Contract and patches apply and the target is unchanged; allowed; each keeps its rules | BK-G97 |
| GT-22 (M11) | `execute` without the `confirm` token, with a token for another object, or the same token twice | Refused each time | BK-F10, BK-F12 |
| GT-23 (M11) | Two tabs running the same operation | Both complete | BK-F13 |
| GT-24 (M11) | One identity reads 500 distinct object ids in a window with a budget of 100 | 429 or step-up after the budget | BK-F20 |

Measured in the pilot, without invented targets (thresholds are set before testing, per deployment): false positive and false negative rates against an authorized functional and adversarial corpus, compared with Coraza/CRS alone; route and state coverage; time from finding to patch in `enforce`; time to demote or roll back; latency and memory per request.

## 15. Open questions

1. Which body formats beyond JSON, form and query the first pilot needs (XML, SOAP, gRPC unary).
2. Whether the proxy in the target environment can route by release subset, or only the N ∪ N-1 window applies (BK-G51).
3. Which entitlement sources exist in real legacy apps for BK-F11, before any capability work.
4. Whether a deployment that already enforces OpenAPI at an upstream WAF or API gateway should import the same document, so the two layers never disagree.
5. Shirudo: the suite's hardening note (S-0011) says it builds on Tetragon; the concept says it is incompatible with an independent Tetragon. Both statements are **not verified**; read the project's own documentation before any decision on R3.

## 16. Research items (not in any milestone)

| ID | Item | Needs |
|---|---|---|
| R1 | WASM extensions in the gate with per-call fuel, memory and timeout | Runtime test (BK-G41) |
| R2 | Per-request resource attribution | OpenTelemetry in the backend; trace id from the gate |
| R3 | Host enforcement: SELinux/AppArmor profiles, Tetragon, Shirudo | Agent on the backend host; BK-H33 |
| R4 | Response body DLP | Buffering budget; streaming policy |
| R5 | Object capabilities from entitlement sources | Real applications to validate against |
| R6 | Tuning the readiness thresholds of BK-G65 per kind of application | Measured false positive rate from M10 pilots |

## 17. Installed gate: the signed local file

In the container installation there is no control plane, so the contracts come from one file on the protection server, signed with a key of the operator. It is on by default with no contract in it, and every contract starts in observation. `POSSESSIO_GUARD=off` in `host.env` turns it off.

| ID | Requirement |
|---|---|
| BK-G94 | The gate reads `contracts.json` (`possessio-guard-file/1`: sequence and, per application, a mode and a `possessio-guard/1` contract set), `contracts.json.sig` (ECDSA P-256 over the SHA-256 of the bytes) and `operator.pub` from the folder in `POSSESSIO_GUARD_DIR`, at start, every minute and on SIGHUP. Each file is opened once and read into memory, at most 4 MiB; the signature is checked over the bytes read, before the content is parsed, and those same bytes are the ones parsed (`go/guard/local_fifo_test.go`). With `POSSESSIO_GUARD=off` the gate gets an empty `POSSESSIO_GUARD_DIR`, has no contract check at all and writes `guard-off` in the chained decision log. A file that is unsigned, altered, invalid or not newer than the one in force changes nothing and is an alarm in the decision log (`guard-refused`); with none accepted since the start, the gate runs without contracts and says so. A contract refuses only when the application is in `enforce` in the file **and** in the gate (`go/guard/local.go`, `go/cmd/possessio-gate/guard.go`). |
| BK-G95 | In the installed gate, a request whose body the edge did not hand over whole violates a contract that reads the body (413 `body_not_inspected`), and so does a missing body the route requires. Routes declared opaque are exempt. |
| BK-G96 | The decision log records what the contract found on the line of the request: `contract_action` (`would_deny`, `deny`, `failed`), `contract_type` and `contract_field`, a declared field path. A field the contract does not declare is reported at its parent, because its name comes from the caller. Never a value. A failure of the contract while observing never refuses; in `enforce` it answers 503. |
| BK-G97 | A contract route is matched with the comparison of the gate (`gate.RouteKey`, ST-115): letter case, one final slash and percent-encoding of the same path do not leave the route, so its contract and its virtual patches apply. The most specific route wins; on a tie, the exact spelling; then the first in canonical order. A route declared on purpose with another spelling keeps its own rules. In a `complete` set only the declared spelling is a known route; while the set observes, enforced patches still apply to the others. The target sent to the application is never rewritten. |

What it detects: a request to a declared route with an undeclared field, a wrong type, a value outside its limits, a repeated parameter or an ambiguous encoding. Fires on `{"sku":"ABC-1234","quantity":2,"is_admin":true}` when the route declares only `sku` and `quantity`; does not fire on the same body without `is_admin`. **False positives:** none are expected when the contract matches the application; how well it matches is only known from its own traffic, so `guard.sh promote` shows how many observed requests the contract would refuse and asks for at least 1000 of them.

Cost, measured on 2026-12-23 on an Apple M1 Pro (`BenchmarkLocalContracts`, 6 runs of 10,000 requests, one route with a JSON body): 5.3 to 5.7 µs for a conforming request and 1.4 to 1.5 µs for a violation. The whole decision of the gate, with the DPoP proof, goes from about 185 µs to about 195 µs. Not measured on a server or under load.

Limits: one operator key signs, so the two parties of BK-R14 are not enforced here. The highest sequence is kept in the gate's memory: after a restart, an older file that was validly signed is accepted. Requests on `reonboard` routes and Possessio's own browser-signature paths do not go through contracts. Virtual patches are not part of this file.

| ID | Threat | Mitigation | Rules |
|---|---|---|---|
| ST-1260 | Someone who can write the contracts folder, or a copy restored from elsewhere, loosens a contract or puts one in `enforce` to refuse legitimate users | Only bytes signed with the operator's key count; key 0400 for root, in no container. **Residual:** root on the server can replace the key and the file | BK-G94, BK-CD83 |
| ST-1261 | The file is deleted or damaged to turn the contracts off | The last accepted version stays in force; alarm in the chained log, the console and the SIEM. **Residual:** if the gate restarts before the repair, it runs without contracts | BK-G94, BK-CO48 |
| ST-1262 | An altered file is made valid by the operator's next command, which signs what is there | Every command starts from a file whose signature was verified; only `sign` takes another content, after showing all of it | BK-CD83 |
| ST-1263 | The caller pads the body past what the edge hands to the gate, so the contract sees no violation | A body not seen whole is itself a violation | BK-G95 |
| ST-1264 | A defect in the contract code takes down an application that is only being observed | Failure while observing is recorded and the request passes; 503 only in `enforce` | BK-G96 |
| ST-1265 | An older, looser file with a valid signature is put back | Sequence must grow; `guard.sh` never reuses one, not even after the file is deleted. **Residual:** the floor of the gate is lost at restart | BK-G94, BK-CD83 |
| ST-1266 | A hurried operator promotes a contract that does not match the application, and legitimate users are refused | Observation first; count of what would be refused and a minimum of requests; `undo` and `demote` with no restart | BK-CD83 |
| ST-1267 | A console that is taken over changes a contract, or shows as in force one that is not | The console mounts the folder read-only and has no key; it verifies the signature itself and shows what the gate says it loaded; commands carry only names already known | BK-CO48 |
| ST-1268 | Personal data or secrets reach the log and the SIEM through a contract finding | Type and declared path only; an undeclared name is not written | BK-G96 |
| ST-1287 | `promote` right after `apply`, before the gate loads the new contract, counts requests from before it (the whole log, or since an older contract), so the minimum passes with nothing observed and legitimate users are refused | Counts only when the last load in the decision log is of the file in force, from the line where the contract of the application came in, across rotated files; otherwise it counts nothing and refuses, whatever the minimum. **Residual:** `--force` skips the observation, and says so | BK-CD83 |
| ST-1369 | The path of a declared route is written in another way the application reads the same, and the request leaves the contract and the virtual patches of the route in a `partial` set | Same comparison as the gate; the gate refuses ambiguous paths before the guard. **Residual:** an application that treats the two spellings as different routes gets the rules of the declared one on both, until the other is declared | BK-G97 |
