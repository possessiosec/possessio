# possessio-deceive

**English** · [Português (Brasil)](README.pt-BR.md)

> Status: **implemented as a library, off by default** (milestone M9). Spec: [`spec/suite/deceive.md`](../../spec/suite/deceive.md),
> decisions [S-0013](../../spec/suite/adr/S-0013-deceive.md).
> Go standard library only (the package imports nothing outside it; the shared `go/go.mod` is `go 1.26`), no `encoding/json` on attacker input.

Diverts requests the gate already knows are attacks into an isolated fake that keeps the attacker busy, slows them
down and makes AI agents spend tokens. Everything happens on our side: nothing is sent to, run on or changed in the
attacker's systems (no hack back).

The 155 language-neutral cases in [`spec/contract/deceive-cases.json`](../../spec/contract/deceive-cases.json) are
the acceptance test. The generator is a seeded SplitMix64, so fake responses are byte-identical for the same key,
schema and session, and the reference vectors stay stable.

## Gate side (`possessiosec.com/possessio/go/deceive`)

| Type | Rule | What it does |
|---|---|---|
| `Classifier`, `Thresholds` | BK-V10 | `jti` replay, token bound to another device, revoked or unknown certificate with a token and canary use divert at once; invalid signature only after 3 in 10 min; scanning only after 20 distinct missing paths. Expired token, clock skew and other refusals never. |
| `OutcomeFromGate`, `ParseOutcome` | BK-V10 | Maps the gate's typed reasons conservatively; anything unknown never diverts. |
| `RouteModes`, `Activation` | BK-V11, BK-V17 | Per route `Off` (default), `Monitor`, `Enforce`. Leaving `Off` needs owner, legal and SOC sign-off once. `Recheck` promotes when ready and demotes with an alarm when not; false positive, schema change and new release also demote. Every change goes to the `AuditSink`. |
| `Evaluate`, `Criteria`, `KS` | BK-V16 | 14-day window (minimum 7), 90 % endpoints and 95 % fields learned, KS ≤ 0.1 for latency and size, zero false positives, ≥ 50 would-divert events. |
| `Diversion`, `Verdict`, `ExceptionList` | BK-V13..V15, BK-V41 | `Decide` per request: `Normal`, `Divert` (opaque session id) or `FastRefuse` when the zone is full. A panic inside `Decide` returns `Normal`, never a crash in the request path. |
| `schema.ParseJSON`, `schema.NewLearner`, `schema.LoadOpenAPI` | BK-V20 | Strict JSON parser (duplicate keys, bad UTF-8, lone surrogates, leading zeros, depth > 64 and trailing data are refused). Learns names, types, formats, lengths, categorical codes and pagination; no value is kept. |

## Deception zone (`possessiosec.com/possessio/go/deceive/zone`)

| Type | Rule | What it does |
|---|---|---|
| `SyntheticData`, `ReservedRanges` | BK-V21, BK-V22 | Format-valid values from the schema only, seeded per session, entity and field: the same session sees the same customer in a page and by id. |
| `CanaryMint` | BK-V23 | Secrets become HMAC canaries recognized with the deception key alone; the issuing zone attributes them to the session. |
| `StagePolicy`, `StageThresholds` | BK-V30 | Hook → hold → slow → burn → release, only forward; jittered latency, drip-fed bodies, retryable 429/503 with `Retry-After`. |
| `ZoneText`, `CostBreaker`, `TextSource` | BK-V31 | Cheap templates first; an optional generator only for detected agents, under per-session, per-source and per-day budgets. |
| `IsSafe`, `AgentDetector` | BK-V32, BK-V33 | No absolute URLs, active content or instructions to run, download or install. RE2 treats non-ASCII letters strictly: when in doubt it refuses more, never less. |
| `CapacityLimiter`, `SessionStore`, `Drip` | BK-V12, BK-V13 | Held-connection caps overall and per source, in-memory ephemeral sessions. |
| `Metrics`, `Indicator`, `NewJSONLinesSink` | BK-V40, BK-V42 | Prometheus text per route and source class, without personal data; indicators as JSON lines. Our cost is wall time per request (Go has no per-goroutine CPU time), an upper bound. |
| `Zone`, `Start` | | Reference HTTP service behind the gate. It only listens; `TestIsolation` parses the production sources and fails on `os/exec`, `syscall`, `unsafe`, HTTP clients or dialers. |

## Tests

```sh
cd go && go vet ./... && go test -race ./...
```

## What the library does not do

Network isolation (no route to production, egress only to the telemetry sink, one sandbox per session) is a
deployment property for the M9 manifests and `possessio doctor`. The gate adapter (`DecisionExtension`) lands with
the gate. JA4 and timing-based agent detection come from the gate; the zone only records them.
