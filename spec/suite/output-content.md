# Output guard, content per account (`BK-QC`)

**English** · [Português (Brasil)](output-content.pt-BR.md)

> Draft 0.1.0 · 2026-11-29 · decision [S-0038](adr/S-0038-output-content.md) (**proposed**). Implementation in `go/egress` and `go/cmd/possessio-egress`.
>
> **One output guard, two halves.** [output-ceilings.md](output-ceilings.md) (S-0034, accepted) is the volume half: how much each route and device receives (`BK-Q`). This spec is the content half: whose data is in a response (`BK-QC`). They share the subject (BK-Q34: validated device, then bound session; this half never uses the client address, because content needs an account), the modes `monitor` and `enforce`, and the event trail (S-0019). The session binding of BK-QC12 is the "bound session" of BK-Q34. `possessio-egress` is the process on the response path; measure A of BK-Q30 (bytes of one response) belongs there too and is the next step after this half (§8). Method adapted from metamorphic authorization testing (cross-account non-interference, credential necessity, one-sided soundness); here it runs on live traffic instead of paired test executions.

## 1. Why

Everything else in the suite looks at what comes **in**. An attacker who already holds a valid session, or an AI agent driving a stolen one, does not need to send anything a contract or a signature refuses: it asks for `GET /accounts/1001`, then `1002`, then `1003`. The legacy backend has the broken authorization check (IDOR, missing authorization), so every answer is a well-formed `200`. The damage is in the **response**: another customer's data leaves the server.

`possessio-egress` checks the response against the identity the gate already verified. It does not know the application's access policy and never tries to learn it. It checks relations that **every correct policy** satisfies, whatever it is:

| Relation | Holds when | What a violation means |
|---|---|---|
| `cross_account` | A response to account A carries no marker owned by an account other than A | The backend handed A another account's record |
| `credential_necessity` | A response to a request without identity carries no account-scoped marker | Account data leaves without login |
| `owner_field` | In a JSON response, a declared owner field equals A (or one of A's aliases) | The record belongs to someone else |

A marker is a **canary**: a random value the operator plants in one account's record (an extra contact field, a hidden column, a decoy row) and registers as owned by that account. Only Possessio and the operator know it. The backend serves it as ordinary data.

**Soundness is one-sided by construction.** A canary owned by B in a response to A is a proof that B's data reached A, with no false positive as long as the canary is unique and registered to the right owner (the loader refuses a value registered twice or too short, BK-QC21). A response that passes proves nothing: it only means no planted marker was seen. There is no "safe" verdict.

## 2. Who does what

| Layer | Decides on | Sees |
|---|---|---|
| `possessio-waf` | Attack signatures in the request | Request |
| Gate and guard | Identity, possession, request contract | Request |
| **`possessio-egress`** | **Whose data is in the response** | **Response, plus the verified identity of its request** |
| Backend | Authorization and business rules | Request |

`possessio-egress` never changes a request beyond removing `accept-encoding` on covered routes (BK-QC14), and never edits a response body: it lets it through or replaces it with a refusal.

## 3. Placement and identity (`BK-QC1x`)

```mermaid
flowchart LR
    c["Client"] --> e["Envoy"]
    e -- "ext_proc" --> w["possessio-waf"]
    e -- "ext_authz" --> g["gate + guard<br/>signs possessio-context"]
    e -- "ext_proc: request headers,<br/>response headers + body" --> o["possessio-egress"]
    e --> b[("Legacy backend")]
    o -. "events, no values" .-> t["telemetry"]
```

| ID | Rule |
|---|---|
| BK-QC10 | `possessio-egress` is a separate process, an Envoy `ext_proc` server whose filter comes **after** `ext_authz`, so its request phase sees the headers the gate added. |
| BK-QC11 | Identity comes from the `possessio-context` assertion the gate signed (subject `sub`, device `device_id`), verified with the gate's JWKS, issuer, audience, lifetime and its own replay cache (the `go/pcontext` verifier). Plain `x-possessio-*` headers are never trusted; a request whose context fails verification has no identity. |
| BK-QC12 | For legacy web apps with their own login (no token, no context), identity can come from a **session binding**: the operator declares the login route, the form field with the user name, the session cookie name and the redirect that means success. When a login request gets that success response, `possessio-egress` binds the session cookie (stored only as an HMAC with a per-process key) to the user name, for at most the configured session lifetime (default 8 h, ceiling 24 h). A failed login binds nothing; a new successful login replaces the binding. Context wins over a session binding when both exist. |
| BK-QC13 | Envoy sends request headers and response headers (`SEND`). `possessio-egress` asks for the buffered response body only on covered routes and for the buffered request body only on the login route, with `mode_override` (`allow_mode_override: true`, `allowed_override_modes` limited to those two). Other routes pay only the header round trips. |
| BK-QC14 | On covered routes `possessio-egress` removes `accept-encoding` from the request (the only mutation allowed: `mutation_rules` with `allow_expression: "^accept-encoding$"`, `disallow_system: true`), so the backend answers uncompressed. A covered response that is still encoded (`content-encoding` other than `identity`) is **uninspectable**: refused in `enforce`, recorded as would-block in `monitor`. |
| BK-QC15 | Response bodies on covered routes are inspected up to 1 MiB (64 KiB..16 MiB accepted). Larger is uninspectable (BK-QC14). Fail closed: `failure_mode_allow: false`; a stream it cannot read (missing `:path`, a partial body) is refused in every mode. |

## 4. Canaries and owners (`BK-QC2x`)

| ID | Rule |
|---|---|
| BK-QC20 | The owners file (`owners.json`) lists canaries `{ "value", "owners": [...] }`, optional `aliases` per subject (record owner ids that mean the same account, such as a numeric user id), and `privileged` subjects. It is the server's own file, re-read every 10 s; no request input changes it. An unreadable or invalid file keeps the set in force and raises an alarm. |
| BK-QC21 | A canary is 16 to 64 characters of `[A-Za-z0-9]` only, so HTML, JSON and URL escaping never change it. The loader refuses the whole file if a value appears twice, if an entry has no owner, or if a value is shorter than 16 characters. A canary shared by several accounts (a record they legitimately share) lists all of them in `owners`. |
| BK-QC22 | Matching is by whole token: the body is split on every character outside `[A-Za-z0-9]` and each token is looked up in a hash set. Cost is linear in the body size and independent of the number of canaries. |
| BK-QC23 | `possessio-egress canary -owner <subject>` prints a new value: the prefix `pc` and 26 random base32 characters (130 bits), and the line to add to `owners.json`. |
| BK-QC24 | `privileged` subjects (an operator or support role that legitimately reads other accounts) are exempt from `cross_account` and `owner_field` on the routes that list them under `privileged_ok`; never from `credential_necessity`. A route without `privileged_ok` exempts nobody. |
| BK-QC25 | `owner_field` reads simple JSON paths declared per route (`$.account_id`, `$.items[*].owner`) only when the response `content-type` is JSON. A path that is absent is not a violation; a value that is not a string or an integer is compared by its JSON text. |

## 5. Decision, containment and modes (`BK-QC3x`)

| ID | Rule |
|---|---|
| BK-QC30 | A covered route lists the relations it checks. A response violates when any relation fires. In `enforce` the response is replaced by `403` with a fixed body and no detail; in `monitor` it passes and a would-block is recorded. |
| BK-QC31 | Canary relations (`cross_account`, `credential_necessity` on canaries) start in `enforce`: they have no false positive by construction (BK-QC21). `owner_field` starts in `monitor` because the declared path can be wrong, and moves to `enforce` through the mode file after 72 h without any would-block (each would-block restarts the clock and asks a person to look). The evaluator that writes the mode file is next (§8); modes come only from the server's own file, re-read every 10 s, never from a request. |
| BK-QC32 | **Containment.** A response blocked for `cross_account` or `owner_field` quarantines its holder: the device when the context names one; for a legacy session binding, both the session and the account, so a new login with the same stolen password does not escape. For 15 minutes (1 minute..24 h) every request of that holder on any route is refused at the request headers phase with `403`, without reaching the backend. This turns an enumeration into one leaked attempt. A would-block in `monitor` quarantines nobody. |
| BK-QC33 | The quarantine is per process and bounded (100 000 holders, oldest evicted first). A shared store and the diversion to the deception zone (S-0027) are next (§8). |
| BK-QC34 | Each violation is one log line: `possessio-egress relation=<r> outcome=<blocked|would_block|uninspectable> tx="<x-request-id>" route="<route id>" holder="<hmac>" owner="<hmac>"`. Never the canary, the subject in clear, the record or any body bytes. |

## 6. Configuration

```json
{
  "routes": [
    { "id": "account-view", "prefix": "/vulnerabilities/conta/",
      "relations": ["cross_account", "credential_necessity"] },
    { "id": "api-accounts", "prefix": "/v1/accounts/",
      "relations": ["cross_account", "credential_necessity", "owner_field"],
      "owner_fields": ["$.account_id"], "privileged_ok": true }
  ],
  "session": { "login_path": "/login.php", "user_field": "username",
               "cookie": "PHPSESSID", "success_location": "index.php", "lifetime": "8h" },
  "max_body": 1048576,
  "quarantine": "15m"
}
```

```json
{ "canaries": [ { "value": "pcQ2R7K4M9X3B6T1V8N5C2Z7H4", "owners": ["gordonb"] } ],
  "aliases": { "gordonb": ["2"] },
  "privileged": ["admin"] }
```

## 7. Threats

| ID | Threat | Mitigation | Rules | Residual |
|---|---|---|---|---|
| ST-340 | An authenticated attacker or AI agent enumerates record ids and reads other accounts through a broken authorization check in the backend | Canary or owner field in the response blocks it; the holder is quarantined after the first leak | BK-QC30..EG32 | Medium: records without a canary or a declared owner field are not covered |
| ST-341 | The attacker asks for a representation that changes the canary (compression, base64 export, image, partial field) | `accept-encoding` removed and encoded answers refused; alphanumeric canaries survive escaping; a transformed value is not matched | BK-QC14, BK-QC21 | Medium: an export that encodes fields is not covered |
| ST-342 | Huge responses or streaming to pass uninspected | Body limit; over the limit is refused in `enforce`; fail closed | BK-QC15 | Low |
| ST-343 | A forged `x-possessio-user` or session cookie makes the guard think the response belongs to the victim | Only the signed context or the bound session counts; the binding is created only from a successful login response | BK-QC11, BK-QC12 | Low |
| ST-344 | A mistaken canary (registered to the wrong owner, shared but listed for one) blocks a legitimate user | Loader refuses duplicates; shared records list every owner; `monitor` per route available to the operator | BK-QC21, BK-QC31 | Medium |
| ST-345 | Canary values leak through logs or telemetry and the attacker learns to avoid them | Logs carry only HMACs; values never leave the owners file | BK-QC34 | Low |
| ST-346 | Memory exhaustion through many sessions or quarantined holders | Bounded tables with eviction | BK-QC12, BK-QC33 | Low |
| ST-347 | The attacker spreads the enumeration over many accounts or devices | Each holder is quarantined at its first leak; costs one account per leaked record | BK-QC32 | Medium |
| ST-348 | A privileged account is taken over and used to read everything | `privileged` is exempt only on routes that say so; never from `credential_necessity`; device quotas of S-0034 | BK-QC24 | High until the device quotas of S-0034 exist |

## 8. Out of scope and next

- Volume per route and per device is [output-ceilings.md](output-ceilings.md) (S-0034); it covers ST-348 and routes without canaries. Measure A (bytes of one response) goes into `possessio-egress` next.
- Shared quarantine across instances and sending a quarantined holder to the deception zone (S-0027) instead of refusing.
- Telemetry ingestion of the log line (`go/telemetry/ingest`) and the readiness evaluator of BK-QC31 run by the updater.
- Generation and planting of canaries from the sensor's view of the database schema.
- Streaming responses (server-sent events, chunked downloads) are not covered.

## 9. Tests

- `go test ./egress ./cmd/possessio-egress` in `go/`: owners file validation, token matching, each relation, privileged exemption, owner fields, session binding (success, failure, replacement, expiry), context verification, quarantine, modes, uninspectable bodies, log lines without values, and the `ext_proc` stream over gRPC.
- Lab `lab-dvwa`, stage 9: a page with a broken authorization check (`/vulnerabilities/conta/?id=N`), the enumeration run as a logged-in user before and after `possessio-egress`, and the user's own record still served.
