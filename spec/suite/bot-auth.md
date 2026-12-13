# Signed AI agents (Web Bot Auth)

**English** · [Português (Brasil)](bot-auth.pt-BR.md)

> Decision [S-0058](adr/S-0058-signed-agents.md) (proposed). Rules `BK-WBA01` to `BK-WBA10`, threats ST-800 to ST-809. Code: `go/botauth`, `go/botauth/fetch`, `go/gate/agents.go`, `go/cmd/possessio-agents`.

## 1. Why

AI agents that browse and call APIs on behalf of people are a third kind of client, next to the device (proof of possession) and the browser of the legacy application. Most of them only say who they are in the `User-Agent`, which anyone can copy. The IETF Web Bot Auth draft (`draft-ietf-webbotauth-httpsig-protocol`) lets an agent operator sign each request with HTTP Message Signatures (RFC 9421) and publish its public keys at `/.well-known/http-message-signatures-directory`. Large edge providers already check these signatures.

The gate uses the signature only to **name** the agent, or to **keep it out** of routes the operator lists. A verified agent never gets a pass the core refused, and never replaces the proof of possession of a device. Nothing changes for phones, browsers or the legacy application while the block is off, which is the default.

## 2. What the gate checks

A request carries an agent signature when `Signature-Input` has a member with `tag="web-bot-auth"`. Other signatures (the transparent browser signature, S-0046) follow their own path and the agent check reports `absent`.

| Item | Requirement |
|---|---|
| Parameters | `created`, `expires`, `keyid` (JWK thumbprint, RFC 7638 / RFC 8037 A.3), `tag="web-bot-auth"`; `alg` optional and, when present, must match the key |
| Covered components | only `@authority`, `@method`, `@path`, `@query`, `@target-uri` and `"signature-agent";key="<label>"`; `@authority` (or `@target-uri`) and the agent of the label are mandatory |
| `Signature-Agent` | dictionary form (`sig1="https://agent.example.com"`) or, with a single agent signature, the older plain string |
| Time | `created` at most `maxAgeSeconds` old (10 to 300, default 300) plus 30 s of skew, not in the future, `expires` not passed |
| Key | looked up by the pair (agent address, thumbprint) in the local directory file; Ed25519 or ECDSA P-256 |
| Reuse | the same signature is accepted once inside the window (shared replay store of the gate) |

Result: `verified` (with the agent address), `invalid` (with a reason: `MALFORMED`, `AMBIGUOUS`, `AGENT_MISSING`, `AGENT_UNKNOWN`, `KEY_UNKNOWN`, `KEY_NOT_CURRENT`, `COMPONENTS`, `TIME`, `ALG`, `SIGNATURE`, `REPLAY`, `UNAVAILABLE`) or `absent`.

## 3. Configuration

```json
"agents": {
  "mode": "observe",
  "directory": "/etc/possessio/agents.json",
  "refuseRoutes": ["checkout"],
  "maxAgeSeconds": 300
}
```

- `off` (default, also when the block is missing): nothing is checked.
- `observe`: the decision and the decision log get `agent_status`, `agent` and `agent_reason`; the decision does not change.
- `enforce`: as `observe`, and in the routes of `refuseRoutes` an agent (verified or not) gets `403 agent.REFUSED`.

`mode` and `refuseRoutes` change on reload; turning the block on from off, or changing `directory` or `maxAgeSeconds`, needs a restart (`config.MODULE_MISSING` / `config.RESTART_REQUIRED`).

The directory file is built outside the gate by `possessio-agents fetch --agents <list> --out <file>` from a list of approved agent addresses, one per line. The gate rereads the file every minute and keeps the last good one when the new one is invalid.

```json
{"agents":[{"url":"https://agent.example.com","keys":[{"kty":"OKP","crv":"Ed25519","x":"..."}]}]}
```

## 4. Rules

| Rule | Text |
|---|---|
| BK-WBA01 | The `agents` block is off by default. `observe` only tags the decision and the log. `enforce` only adds a refusal (`403 agent.REFUSED`) in the listed routes. The agent check never turns a refusal of the core into a pass, and runs after the core and the extensions. |
| BK-WBA02 | Only signatures with `tag="web-bot-auth"` are agent signatures. Two of them in one request is `invalid AMBIGUOUS`. A signature with another tag is left to its own module. |
| BK-WBA03 | `created`, `expires` and `keyid` are mandatory. Covered components come from the closed list of section 2; any other component, a repeated component, or missing `@authority`/`@target-uri` or the label's `Signature-Agent` is `invalid COMPONENTS`. |
| BK-WBA04 | Signature age is capped at `maxAgeSeconds` (at most 300) plus a skew of at most 60 s; `created` in the future or `expires` passed is `invalid TIME`. |
| BK-WBA05 | Keys are looked up by the pair (normalized agent address, thumbprint), never by thumbprint alone. The directory accepts only `https` addresses without user, query or fragment, Ed25519 and P-256 public keys, `kid` equal to the thumbprint, at most 16 keys per agent and 1000 agents; a private key (`d`) or any malformed entry refuses the whole file. Keys outside `nbf`/`exp` are `invalid KEY_NOT_CURRENT`. |
| BK-WBA06 | The same signature is accepted once inside its window; the reuse key is the canonical (low-S) form, so an ECDSA signature with `s` replaced by `n−s` counts as the same. A replay store that does not answer gives `invalid UNAVAILABLE` (fail closed). |
| BK-WBA07 | The gate never fetches keys over the network. `possessio-agents fetch` fetches only the approved addresses, only over HTTPS, without redirects, only to public IP addresses (checked at connect time), at most 64 KiB per agent and 10 s; any failure keeps the previous file. The gate rereads the file and keeps the last good one. |
| BK-WBA08 | Each signature header is capped at 8 KiB; anything malformed is `invalid MALFORMED`; the check never panics (fuzzed: `FuzzCheck`, `FuzzParseDirectory`). |
| BK-WBA09 | The decision log gets `agent_status`, `agent` and `agent_reason` only when an agent signature is present; lines without one stay as they were. The agent address is the operator's public address, never a person. |
| BK-WBA10 | A verified agent is a name, not a credential: it does not satisfy `dpop`, `mtls`, `browser-sig` or any other route requirement, and does not lower any limit. |

## 5. Limits

- An agent that does not sign stays `absent`; the check does not find bots that hide. That remains the job of the anti-bot challenge, the risk score and the path signal.
- The draft is still moving (version 01). The gate follows the current wire format and keeps the older plain-string `Signature-Agent` for one release.
- The signed key directory of the draft (the directory response itself signed) is not checked yet; trust comes from the operator's approved list and HTTPS validated against the system CAs; there is no certificate or key pinning of the agent's host.

## 6. Threats

| ID | TB | STRIDE | Threat | Mitigation | Rules | P×I | Risk |
|---|---|---|---|---|---|---|---|
| ST-800 | TB1 | S | A bot claims to be a known agent by copying its `User-Agent` or `Signature-Agent` | The name only counts with a signature that verifies with that agent's own key | BK-WBA03, BK-WBA05 | 4×2 | Medium |
| ST-801 | TB1 | S | A captured agent request is replayed to pass as the agent | Same signature accepted once; window of at most 5 min | BK-WBA04, BK-WBA06 | 3×2 | Medium |
| ST-802 | TB1 | S, T | A signature made for another site is replayed against the protected application | `@authority` (or `@target-uri`) must be covered and is compared with the request | BK-WBA03 | 3×2 | Medium |
| ST-803 | TB1, TB3 | S | An attacker serves keys for a known agent address (redirect, another agent's key) | Lookup by (address, thumbprint); fetch without redirects and only over HTTPS; approved list | BK-WBA05, BK-WBA07 | 2×3 | Medium |
| ST-804 | TB3 | I | The key fetch is used to reach the internal network (SSRF) | Fetch outside the gate, public IPs only checked at connect time, no redirects, size and time caps | BK-WBA07 | 2×4 | Medium |
| ST-805 | TB1 | D | Huge or malformed signature headers exhaust the gate | 8 KiB cap per header, strict parser, fuzz | BK-WBA08 | 3×2 | Medium |
| ST-806 | TB1 | E | A verified agent is treated as trusted and gets past the possession check | The check only names or refuses; it never satisfies a route requirement | BK-WBA01, BK-WBA10 | 2×5 | High |
| ST-807 | TB1 | S, T | A browser signature and an agent signature are mixed so one module accepts what the other signed | Tag separates the two; two agent signatures is ambiguous | BK-WBA02 | 2×3 | Medium |
| ST-808 | TB1 | E | A refused agent drops the signature to get past `refuseRoutes` | Expected: the route then sees an ordinary client, with every other control on; documented limit | BK-WBA01 | 4×1 | Low |
| ST-809 | TB3 | D | The replay store or the directory file fails | Replay store down = invalid; invalid directory keeps the last good one; invalid at start stops the gate | BK-WBA06, BK-WBA07 | 2×2 | Low |
