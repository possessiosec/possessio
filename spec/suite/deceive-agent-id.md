# Naming the AI agent inside the deception zone

**English** · [Português (Brasil)](deceive-agent-id.pt-BR.md)

> Decision [S-0060](adr/S-0060-deceive-agent-id.md) (proposed). Rules `BK-AID01` to `BK-AID05`, threats ST-820 to ST-825. Code: `go/deceive/zone/traits.go`. Extends [deceive.md](deceive.md); nothing changes in how or when a request is diverted.

## 1. Why

Attackers run AI agents that read whatever the application returns and act on it. Inside the deception zone the suite tells an LLM agent from plain automation by the reader-only path (BK-V32). The security team also wants to know **which kind of tool** is on the other side and **how the session arrived** (which bait from the responses brought it), to tune the deception and to brief the SOC, without storing what the attacker typed and without any new bait.

## 2. What the zone records

Each indicator line of the zone may get four optional fields. Lines without them stay exactly as before.

| Field | Source | Values |
|---|---|---|
| `tool` | `User-Agent` matched against a closed table | `openai-agent`, `anthropic-agent`, `perplexity-agent`, `google-agent`, `headless-browser`, `python-http`, `node-http`, `go-http`, `curl`, `wget`; never the header itself |
| `secretMask` | target and body of the request | `true` when a value is masked the way agent harnesses do before resending a secret (`***`, `[REDACTED]`, `<redacted>`, `[MASKED]`, `[hidden]`) |
| `decoy`, `decoySame` | internal header `possessio-deceive-decoy` sent with the diversion | `link`, `comment`, `field` or `credential`; `decoySame=false` when the bait came back through another session (leaked or passed on) |

A `tool` of one of the AI vendors marks the session as an LLM agent in the zone metrics, the same class the reader-only path sets.

## 3. Rules

| Rule | Text |
|---|---|
| BK-AID01 | `possessio-deceive-decoy` is read only in the exact form `<kind>;same=<0\|1>` with a kind from the closed list and at most 32 bytes; anything else is ignored. The header carries no client data. |
| BK-AID02 | The zone emits only a label from the closed tool table, never the `User-Agent` or any other text the attacker chose. A label from an AI vendor marks the session as an LLM agent; nothing else changes in the response. |
| BK-AID03 | The request body is read up to the zone's body cap only to answer "is a value masked"; the zone keeps the yes/no, not the text. The evidence vault keeps its own copy as before (BK-EV01). |
| BK-AID04 | The new indicator fields appear only when present; existing indicator lines, metrics and the stage machine are unchanged. |
| BK-AID05 | No new bait, no instruction to the agent and no new outbound path: the zone stays isolated (BK-V12, BK-V32, `TestIsolation`). |

## 4. Limits

- The `User-Agent` is the attacker's choice. A missing or forged label only loses information; the label never grants or removes anything outside the zone.
- `secretMask` is a hint, not proof: a person can type `***` too.
- The bait header is produced by the response-bait module (`possessio-decoy`); until it is deployed the `decoy` fields simply never appear.

## 5. Threats

| ID | TB | STRIDE | Threat | Mitigation | Rules | P×I | Risk |
|---|---|---|---|---|---|---|---|
| ST-820 | TB1 | T | An attacker sends a forged `possessio-deceive-decoy` to poison the bait statistics | Header accepted only from the gate's internal hop (the zone is reachable only from the gate); exact form and closed list | BK-AID01 | 2×2 | Low |
| ST-821 | TB1 | T, I | An attacker puts markup or log-injection text in the `User-Agent` to reach the SOC console through the indicators | Only a label from the closed table is emitted | BK-AID02 | 3×2 | Medium |
| ST-822 | TB1 | I | Secrets or personal data sent by the attacker end up in the indicators | Only the yes/no of masking leaves the zone; body never stored by this module | BK-AID03 | 2×3 | Medium |
| ST-823 | TB1 | S | A forged AI-vendor `User-Agent` makes plain automation look like an LLM agent | Effect limited to the metrics class inside the zone; no access decision depends on it | BK-AID02 | 3×1 | Low |
| ST-824 | TB3 | D | The new fields break a SIEM parser that expects the old indicator line | Fields only when present; old lines byte-identical (test) | BK-AID04 | 2×2 | Low |
| ST-825 | TB1 | E | Identifying the agent tempts a later change to answer it with instructions | Content rules BK-V32 and BK-AID05 unchanged; isolation test | BK-AID05 | 1×4 | Low |
