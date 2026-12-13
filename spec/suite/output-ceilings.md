# Adaptive output ceilings and device quotas (`BK-Q`)

**English** · [Português (Brasil)](output-ceilings.pt-BR.md)

> Draft 0.1.0 · 2026-11-29 · design only, nothing implemented. Decision: [S-0034](adr/S-0034-output-ceilings.md) (accepted). Related: [guard.md](guard.md) (request contracts, budgets BK-F20..F22), S-0029 (layer 7 limits), S-0018 (`paranoia` posture), [bot-score.md](bot-score.md). Where the two languages differ, English prevails.

## 1. Why

Everything the gate checks today is about the request that comes in. The damage of a successful exploit shows in what goes out: an injection that works returns ten thousand rows where the route normally returns one, and a taken-over account downloads everything it can reach. The gate cannot tell whether a response is legitimate, but it can know how much each route and each device normally receives, and stop what is far above that.

This spec adds one engine that learns ceilings from history and tightens them by itself, and two uses of it at the edge: the **output guard** (per route) and **device quotas** (per device, across routes). The same engine serves the host egress policy of [host-containment.md](host-containment.md). Nothing is installed on the legacy host for this spec.

It measures volume and counts. It does not understand content. A leak that is small and slow, inside every ceiling, passes (§9).

## 2. The adaptive engine (`BK-Q1x`)

| ID | Rule |
| --- | --- |
| BK-Q10 | Every ceiling is `observed × (1 + margin)`, where `observed` is the reference value of the measure over the history window (BK-Q21) and `margin` depends on the phase. |
| BK-Q11 | Phases, in order: `collect` (measure only, no ceiling), `wide` (margin 100 %), `mid` (margin 75 %), `steady` (margin 50 %). Example: observed 5 MB gives 10 MB, then 8.75 MB, then 7.5 MB. |
| BK-Q12 | `collect` ends when there are 30 days of clean history for that measure (`historyDays`, minimum 30). A deployment that already has 30 days of clean history when the feature is turned on starts in `steady`. |
| BK-Q13 | `wide` and `mid` last `stepDays` each (default 14). The engine moves to the next phase only if no legitimate overflow was confirmed in the current one (BK-Q62). Otherwise the phase restarts and the event `ceiling.step_held` is emitted. |
| BK-Q14 | In `steady` the ceiling is recomputed daily. It may go down by itself. It never goes up by itself above the value already applied: a higher `observed` only raises a proposal (BK-Q16). |
| BK-Q15 | Tightening is automatic. Loosening (raising a ceiling, lengthening a margin, going back a phase, turning a measure off) needs an operator with a recorded reason, and under `paranoia` two signatures (BK-R14). |
| BK-Q16 | When clean traffic repeatedly reaches 90 % of a ceiling, the engine proposes a new value in the console with the evidence. The proposal has no effect until approved. |
| BK-Q17 | The operator may declare calendar windows (month end, quarter end, year end) per route. Inside a window the reference is the same window of the previous period, when one exists in history. |
| BK-Q18 | Ceilings, phases and approvals travel in the signed policy bundle (S-0024). A gate never computes an enforcing ceiling from history it holds only locally. |

## 3. Learning hygiene (`BK-Q2x`)

| ID | Rule |
| --- | --- |
| BK-Q20 | Only clean traffic teaches. A request does not enter history when its origin, session or device was flagged by the WAF, refused by the gate, scored at or above the risk threshold (BK-RS20), diverted to the deception zone, or touched a decoy (BK-Y2x). Flagging is retroactive for the session. |
| BK-Q21 | `observed` is the highest value after discarding the top 0.1 % of samples (`trim`, configurable between 0 and 1 %). |
| BK-Q22 | No single subject defines a ceiling: each device, session or address weighs at most 5 % of the samples of a measure (`maxShare`). |
| BK-Q23 | A measure with fewer than `minSamples` (default 1 000) clean samples or fewer than `minSubjects` (default 50) distinct subjects stays in `collect`, whatever the number of days. |
| BK-Q24 | History holds only numbers per route, per group and per window: sizes, counts, cardinalities. Never bodies, parameter values or identifiers in clear (distinct values are counted through keyed hashes, BK-Q43). Retention: `historyDays` plus the calendar windows in use, at most 400 days. |

## 4. Output guard, per route (`BK-Q3x`)

| ID | Rule |
| --- | --- |
| BK-Q30 | Measure A, **bytes of one response**, after decompression. Above the ceiling the gate ends the response at once and, when headers were not yet sent, answers `502` with `output.RESPONSE_TOO_LARGE`; when they were, it resets the stream. This measure needs no counter store. |
| BK-Q31 | Measure B, **accumulated bytes per subject** on the route, per hour and per day. |
| BK-Q32 | Measure C, **requests per subject** on the route, per hour and per day. |
| BK-Q33 | Measure D, **accumulated bytes and requests of the whole route**, per hour and per day. It only raises the alarm `output.route_anomaly`. It never cuts: a route-wide cut would let one attacker spend the budget and deny every legitimate client, and would let them use the slack others left. |
| BK-Q34 | The subject is, in this order: the validated device (`possessio-device`), the bound session, otherwise the client address written by the edge. An unvalidated DPoP key or certificate header is never a subject (same reason as S-0029). |
| BK-Q35 | Routes that stream (server-sent events, long downloads declared as such, WebSocket) must be declared `streaming`. They keep measures B, C and D and lose measure A. `doctor` lists them. |
| BK-Q36 | Large legitimate downloads (statements, exports) get their own ceiling from their own history. A route never seen in history has no ceiling and is listed by `doctor` as `uncovered`. |
| BK-Q37 | "Number of queries" in this spec means requests reaching the route. The edge does not see database queries; counting them belongs to the host sensor and is future work (§9). |

## 5. Device quotas, across routes (`BK-Q4x`)

| ID | Rule |
| --- | --- |
| BK-Q40 | Each validated device has a daily quota for the whole application: bytes received, requests, and distinct items consulted. |
| BK-Q41 | Devices are grouped by kind of use (`groups`, for example customer, attendant, partner), declared by the operator or taken from a claim the identity provider already sends. A device without a group is `default`. |
| BK-Q42 | A new device starts with its group's quota. After 30 days its quota is the lower of the group quota and its own history with the current margin. Own history only tightens. |
| BK-Q43 | Distinct items: for parameters the operator declares, or that the learner marks as identifiers (path segments and query or form fields with high cardinality across subjects and low cardinality per subject), the gate counts distinct values per device per day with a keyed hash and a probabilistic counter. Values are never stored. |
| BK-Q44 | Amount moved is not part of this version. It needs a declared field per route and is added with the high-value actions of [page-insertion.md](page-insertion.md) §5. |
| BK-Q45 | A session without a validated device is not covered by quotas, only by the output guard. `doctor` reports the share of traffic in that situation. |

## 6. Counter store (`BK-Q5x`)

| ID | Rule |
| --- | --- |
| BK-Q50 | Accumulated counters (BK-Q31, BK-Q32, BK-Q40) live in a store shared by all gate instances, used only for them, so that a ceiling is the same on every instance. This is a recorded exception to the "no shared counters" decision of S-0029, which stays in force for the layer 7 buckets. |
| BK-Q51 | Counters have hour and day windows and tolerate seconds of delay. Updates are batched and asynchronous; the request path reads a local view at most `syncSeconds` old (default 2). The store is never read synchronously on the request path. |
| BK-Q52 | When the store is unreachable, each instance counts alone with every accumulated ceiling divided by the number of live instances, emits `ceiling.store_down`, and never fails open to "no ceiling". Measure A is unaffected. |
| BK-Q53 | The store holds only keyed hashes of subjects and numbers. It is reachable only from the gate, over mutual TLS, on the tier-0 network (S-0011). Losing it loses at most the current windows. |

## 7. Overflow, posture and visibility (`BK-Q6x`, `BK-Q7x`)

| ID | Rule |
| --- | --- |
| BK-Q60 | Each measure has a mode: `off`, `monitor`, `enforce`. `collect` is always `monitor`. Promotion to `enforce` is automatic when the phase leaves `collect` and readiness holds (BK-Q23, no confirmed false positive in 14 days). |
| BK-Q61 | Overflow of B, C or a quota in `normal` posture: the first in a window asks for a step-up (biometric on the device, passkey in the browser) and, for quotas, releases one extra slice of 25 % of the quota; the second in the same window refuses with `429` `output.CEILING` or `quota.EXCEEDED` and freezes the subject for that measure until the window ends or the operator releases it. Where no step-up is possible (address subject), the first overflow refuses. |
| BK-Q62 | An operator may mark an overflow as legitimate. That confirms a false positive, holds the phase (BK-Q13) and counts against readiness. |
| BK-Q63 | In `paranoia` every margin is half the current one, there is no extra slice, and the first overflow refuses. Entering needs one signature, leaving needs two (S-0018). |
| BK-Q64 | A registered device is not exempt from ceilings or quotas. |
| BK-Q70 | Events: `ceiling.proposed`, `ceiling.applied`, `ceiling.step_held`, `ceiling.store_down`, `output.cut`, `output.route_anomaly`, `quota.step_up`, `quota.exceeded`, each with route or group, measure, window, phase and the hashed subject, to the audit trail and the SIEM (S-0019). |
| BK-Q71 | The console shows, per route and per group: observed value, margin, phase, date of the next step down, overflows of the last 7 days, pending proposals, and the button to approve a higher ceiling with a reason. |

## 8. Threats

| ID | Threat | Mitigation | Rules | Residual |
| --- | --- | --- | --- | --- |
| ST-300 | A ceiling refuses legitimate clients (rare routine, release that changes sizes) | `collect` first, step-up before refusal, calendar windows, proposals at 90 %, operator release | BK-Q12, BK-Q16, BK-Q17, BK-Q61, BK-Q62 | Medium |
| ST-301 | An authenticated attacker inflates history before attacking, to earn a high ceiling | Only clean traffic teaches, trimmed reference, share cap per subject, minimum subjects | BK-Q20..Q23 | Medium |
| ST-302 | An attacker spends a shared budget to deny service to others | Cutting measures are per subject; the route total only alarms | BK-Q31..Q34 | Low |
| ST-303 | Many fake or stolen subjects each stay below the per-subject ceiling | Route alarm, device quotas need a validated device, enrollment controls, risk score | BK-Q33, BK-Q40, BK-Q45 | High (accepted: detection only) |
| ST-304 | Slow exfiltration below every ceiling | Out of reach of volume measures; daily quota bounds the total per device | BK-Q40 | High (accepted) |
| ST-305 | The counter store is taken down to remove ceilings | Fallback divides the ceiling per instance, never "no ceiling"; alarm | BK-Q52 | Low |
| ST-306 | The counter store or history leaks who accessed what | Keyed hashes and numbers only; tier-0 network; bounded retention | BK-Q24, BK-Q43, BK-Q53 | Low |
| ST-307 | An operator or stolen console credential raises a ceiling to help an attack | Loosening needs an identified operator and a reason, two signatures under attack, SIEM event | BK-Q15, BK-Q70 | Medium |
| ST-308 | Compression or chunking hides the real volume from measure A | Sizes after decompression, counted as bytes flow, cut mid-stream | BK-Q30 | Low |
| ST-309 | The attacker moves the damage to a route without a ceiling (new, streaming, never seen) | `doctor` lists uncovered and streaming routes; device quota spans all routes | BK-Q35, BK-Q36, BK-Q40 | Medium |

## 9. Not done here

- Reading response content (canaries and owner fields of another account) is the content half of this same output guard: [output-content.md](output-content.md) (S-0038, `BK-QC`), with the same subject and modes, in `possessio-egress` on the response path, where measure A goes too.
- Counting database queries per request (needs the host sensor or a tracer).
- Amount moved per device (BK-Q44).
- A global rate limit service for layer 7 (S-0029 keeps it out).

## 10. Laboratory tests proposed

| ID | Test | Pass when |
| --- | --- | --- |
| QT-01 | Exploit the known SQL injection of the lab application with the WAF off and dump a table | Bytes leaving with the guard are at most the route ceiling; without it, the whole table |
| QT-02 | One valid account requests 1 000 distinct customers | The quota stops it at the group ceiling, after one step-up |
| QT-03 | Replay the 657 real browsing profiles of the path-signal battery | Zero refusals, zero step-ups in `steady` |
| QT-04 | An authenticated subject inflates sizes during `collect` | The resulting ceiling moves by no more than the share cap allows |
| QT-05 | Stop the counter store under load | Ceilings fall to the per-instance fallback, `ceiling.store_down` is emitted, no request passes without a ceiling |
| QT-06 | Latency added on the request path | p99 within the gate budget (2 ms) with the store in use |
