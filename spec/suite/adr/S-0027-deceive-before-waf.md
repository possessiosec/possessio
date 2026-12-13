# S-0027 · Deceive before the WAF: a diverted source goes to the deception zone without passing through `possessio-waf`

**English** · [Português (Brasil)](S-0027-deceive-before-waf.pt-BR.md)

- Status: **accepted** by the maintainer on 2026-11-29 (decision card "Deceive antes do WAF") · proposed 2026-11-29 from lab gap L14 of the DVWA lab. S-0018 to S-0026 are reserved for other work.
- Context: S-0021 puts `possessio-waf` before `ext_authz` on every route (BK-WAF10), and the diversion decision lives in the gate (BK-V10). So every request of a source the gate already diverted still passes through the WAF first. When it carries a payload CRS knows, the WAF answers `403 request refused` instead of the deception zone answering. The attacker sees that a WAF exists, learns which payloads are refused, and the zone loses the indicators BK-V42 sends to the SOC. Some scanner paths (`.env`, `.git/config`, `db.sql`) also stop at the WAF and never count for BK-V10.
- Decision: a read-only **diversion lookup** runs before the WAF.
  - It answers only "does this session already have a live diversion?" (`Diversion.Active` in `go/deceive`). It never classifies, never counts and never creates a diversion: deciding to divert stays at the gate (BK-V10). Sticky sessions, `maxSession`, the exception list, release (BK-V14) and capacity (BK-V13) apply as in `Decide`.
  - On a live diversion it sets the internal divert header and clears the route cache; Envoy then picks the zone route, which disables `ext_proc` (the WAF) and the main `ext_authz` per route. The zone has no route to production (BK-V12), so skipping the WAF there exposes nothing real.
  - Every other request (no diversion, route `off` or `monitor`, released source) follows the normal chain: WAF, then gate with guard and deceive. The first diversion of a source is still decided by the gate after the WAF, so a request the WAF blocks never starts a diversion by itself.
  - The divert header is internal only (`internal_only_headers` in the route configuration): a client that sends it gets it removed before any filter runs.
  - The lookup **fails open to the normal chain** (`failure_mode_allow: true` on that filter only). If it is down, a diverted source goes through the WAF and the gate again, which still refuse or divert; nothing reaches the backend that the normal chain would not let through. This is the only filter of the chain allowed to fail open, because it can only send a request to the zone, never to the backend.
  - Rules: BK-V18 in [deceive.md](../deceive.md) and BK-WAF18 in [waf.md](../waf.md).
- Options considered:
  - **A (accepted)**: deceive lookup before the WAF, as above.
  - B: keep the WAF first and accept that a diverted attacker sees WAF refusals (status quo of S-0021).
  - C: the WAF asks the deceive state itself and skips inspection for diverted sessions: couples the WAF to the gate's state and puts a decision input inside the WAF.
  - D: turn WAF matches into a diversion signal: useful later (BK-V42 already sends indicators to WAF rules in the other direction), but it does not by itself stop the 403 a diverted source sees.
- Consequences: one more call per request before the WAF (in the lab an HTTP `ext_authz` on loopback; in production it belongs in the gate's deceive adapter, which does not exist yet, L10), a drift check in `go/waf/envoy_test.go` (when a diversion lookup is present it comes before `ext_proc`, and every route to the zone disables `ext_proc` and `ext_authz`), and the lab DVWA shows both paths: the confirmed attacker stays in the zone and a new attacker meets the WAF. The reference Envoy has no deception zone yet; it gets the filter when the gate adapter ships.
- Residual risk: while the lookup is down, a diverted attacker can see a WAF refusal again (back to option B for that time). Accepted, because the alternative is to fail closed on a component that only selects the zone.
