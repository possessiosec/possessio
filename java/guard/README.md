# possessio-guard

**English** · [Português (Brasil)](README.pt-BR.md)

> Status: **in development** (milestone M10, optional, does not block 1.0). Spec: [`spec/suite/guard.md`](../../spec/suite/guard.md), decision [S-0014](../../spec/suite/adr/S-0014-guard.md) (variant C). No runtime dependencies.

The guard limits **what** an authenticated caller may send. It runs inside the gate's decision core after identity and possession (BK-E21) and can only restrict the gate's verdict.

## What is implemented

| Area | Types | Rules | Tests |
|---|---|---|---|
| Intermediate form `possessio-guard/1`, canonical bytes and SHA-256 | `ContractCompiler`, `ContractSet`, `Schema` | BK-G10, BK-G11 | GT-07 |
| Linear-time patterns (RE2 subset, Pike VM), cost checked at compile time | `LinearRegex` | BK-G11 | GT-07 |
| OpenAPI 3.0/3.1 import (JSON, local `$ref` only, no composition) | `OpenApiImporter` | BK-G10 | `CompilerTest` |
| Ambiguity refused, never normalized; original bytes forwarded | `StrictJson`, `Target`, `Guard` | BK-G20..G22, BK-G24 | GT-04, GT-05, 48-case corpus |
| Route contracts, modes, typed refusals without values | `Guard`, `Decision`, `Violation` | BK-G12..G14 | GT-01..GT-03, GT-06 |
| Restrict-only virtual patches, CI gate, demotion, expiry, retirement | `VirtualPatch`, `PatchCi`, `PatchLifecycle` | BK-G30..G35 | GT-08..GT-11 |
| Release binding from a signed pipeline manifest, N ∪ N-1 window, drift | `ReleaseManifest`, `ReleaseBinding`, `DriftMonitor` | BK-G50..G52 | GT-12..GT-14 |
| Signed bundle, two parties to widen, control plane key only tightens or returns | `GuardBundle`, `BundleVerifier`, `ContractDiff`, `SignedEnvelope` | BK-G62, BK-G81, BK-R14 | GT-16 |
| Learning as proposals, 5 % cap, held-out test, readiness, automatic promotion and demotion | `Learner`, `Proposal`, `Readiness`, `Promoter` | BK-G60..G66 | GT-15, GT-17, GT-25 |
| SARIF 2.1.0 and pentest JSON, redacted assistant input, drafts never signed | `Findings`, `AssistantInput`, `DraftIntake`, `PatchDraft` | BK-G80..G82 | GT-20 |
| Fail closed, telemetry without values, latency per route | `GuardService`, `GuardTelemetry`, `RecordingTelemetry` | BK-G90..G92 | GT-18, GT-19, GT-21 |
| Response content type and size; declared response headers | `ResponseCheck` | BK-G70, BK-G71 | `GateBridgeTest` |
| Neutral bridge to the gate's `DecisionExtension` | `GateBridge` | S-0001 | `GateBridgeTest` |

## Not yet

- CEL cross-field predicates: refused by the compiler until the cost checker exists (BK-G11).
- `multipart/form-data` (BK-G23) and YAML input for `possessio-guard.yaml` (JSON today).
- Learning only proposes `max_length` and `format` of text fields; ranges and enums are later.
- Envoy `ext_proc` wiring, Coraza/CRS (BK-G15) and `doctor --probe` belong to the gate and adapters (M1, M4).
- GT-21 is measured in unit tests; the reference-load measurement runs with the Envoy stack.
- Flow tokens and budgets (BK-F, M11).
