# Continuous update on premises

**English** · [Português (Brasil)](continuous-update.pt-BR.md)

> Draft 0.1.0 · 2026-11-27 · decision core implemented in `java/updater` (executors behind ports are not); see [docs/roadmap.md](../../docs/roadmap.md). Decision: [S-0012](adr/S-0012-continuous-update.md). Amends BK-L43 of [cli.md](cli.md).
>
> On the server, the update guard (a canary that fits the host, automatic rollback on the health of the protected application, the gate and the edge, bad versions never reinstalled) is in [operations.md §5](operations.md#5-update-with-health-guard-and-automatic-rollback) (S-0047).

## 1. Why

A self-hosted gate that is never updated becomes the weakest version of itself. Asking each operator to update by hand means most will not. The suite updates itself on a cycle, but the way a careful operator would: verify, run the new version beside the old, move traffic a little at a time, watch, and go back automatically if something new breaks. By default production is updated automatically too, from the first cycle; a human brake can be turned on in the wizard (BK-U33).

## 2. The cycle

```mermaid
flowchart LR
    A["1 · Weekly fetch<br/>signed channel"] --> B{"2 · Verify<br/>signature, SLSA,<br/>SBOM, CVE"}
    B -- "fail" --> X["Discard,<br/>wait next cycle"]
    B -- "ok" --> C["3 · New lock<br/>green stack beside blue"]
    C --> D{"4 · Contract, doctor,<br/>synthetic device smoke"}
    D -- "fail" --> X
    D -- "ok" --> E["5 · Canary<br/>1 → 5 → 25 → 50 → 100 %"]
    E -- "metrics worse<br/>than baseline" --> R["Automatic rollback<br/>+ incident"]
    E -- "ok" --> F["6 · Promote<br/>old stack stopped, kept"]
    F --> G{"7 · Observation<br/>24 to 72 h"}
    G -- "new error" --> R
    G -- "ok" --> H["8 · Keep N, N-1, N-2<br/>good versions"]
    R --> H2["Back to last good<br/>(never below N-2,<br/>never with critical CVE)"]
```

## 3. Requirements (`BK-U`)

### Fetch and verify

| ID | Rule |
|---|---|
| BK-U10 | An update orchestrator (`possessio-updater`, running in the organization's cluster) checks the signed channel on a schedule (default weekly) and resolves the latest stable versions (BK-L40). |
| BK-U11 | It verifies signature, SLSA provenance, SBOM and CVEs (BK-L41) and writes a candidate lock. Any failure discards the candidate and waits for the next cycle; nothing changes in the running stack. |
| BK-U12 | Changes to keys, pins, CAs and trust roots are never part of an automatic cycle; they follow their own rotation runbook (BK-A21, BK-A42). A candidate that would change one of them is refused for automatic rollout. |

### Green stack and pre-traffic checks

| ID | Rule |
|---|---|
| BK-U20 | The candidate runs as a parallel "green" stack beside the current "blue" one, sharing only the shared state (Redis, registry) and never its signing keys' material (keys stay in KMS/HSM; both stacks use them through the same KMS). |
| BK-U21 | Before any traffic: contract suite, `doctor` (including `--probe` against the green stack) and a smoke test with a synthetic lab device that enrolls, gets a token and calls a protected route. Failure discards the candidate. |
| BK-U22 | Shared-state schema changes follow expand/contract: a version may only add what N-1 ignores; removals happen two cycles later. A candidate whose migration is not compatible with N and N-1 is refused for automatic rollout. |

### Canary and promotion

| ID | Rule |
|---|---|
| BK-U30 | Traffic moves in steps of 1, 5, 25, 50 and 100 %, with a minimum time per step (default 30 min, 2 h for 25 % and above), through Argo Rollouts, Flagger or Envoy weighted clusters. |
| BK-U31 | Each step is gated by metrics of green compared with blue over the same window: 4xx and 5xx rates, refusals by reason (DPoP, mTLS, binding, DBSC), p99 latency, enrollment success. A difference beyond the threshold rolls back automatically. |
| BK-U32 | The metrics used by the gate come from the gate and proxy themselves, signed or collected over the authenticated telemetry path; the rollout controller does not accept metrics from the workload under test as the only source. |
| BK-U33 | Human brake by environment, set in the wizard. **Default: fully automatic in every environment, production included, from the first cycle** (decision of the maintainer, 2026-11-27). The wizard can turn on a brake: a step at which promotion waits for approval (for example 25 %), and optionally a number of incident-free cycles after which the brake lifts by itself. The wizard shows the residual risk of the default (ST-51, ST-52) before saving. Canary steps, metric gates, observation, rollback and freezes apply in every setting. |
| BK-U34 | Calendar freezes (for example, month end, peak seasons) stop new cycles; a cycle in progress at the start of a freeze rolls back to blue or holds at its current step, by configuration. |

### Promotion, observation and rollback

| ID | Rule |
|---|---|
| BK-U40 | On promotion the previous stack is stopped, not deleted. An observation window (default 48 h, 24 to 72 h) follows, during which a new error class or a metric regression triggers automatic rollback. |
| BK-U41 | The orchestrator keeps the last three good versions (N, N-1, N-2) with their locks, images and manifests. Rollback targets only these. |
| BK-U42 | Rollback never becomes a downgrade attack: a version is removed from the good list as soon as a critical CVE affects it, and rollback never goes to a version below N-2 or to one that is no longer on the list. If no version qualifies, the stack holds and pages a human. |
| BK-U43 | Every rollback opens an incident with the candidate, the step, the metric that failed and the evidence; repeated failure of the same version marks it bad for the organization. |
| BK-U44 | Every decision of the orchestrator (fetch, verify, step, promote, rollback) is audited and exported to the SIEM. |

### The orchestrator itself

| ID | Rule |
|---|---|
| BK-U50 | The orchestrator is a tier-0 service under BK-H*: signed image by digest, least privilege (it can change only the suite's namespaces or units), its own credentials short-lived, no access to CA keys. |
| BK-U51 | It never receives code or configuration pushed from outside; it pulls from the signed channel or the internal mirror (BK-L45) only. |

## 4. Acceptance criteria

1. A candidate with a bad signature, missing provenance or a critical CVE is discarded and the running stack is untouched (BK-U11).
2. A candidate whose 5xx rate at 5 % exceeds the threshold rolls back automatically and opens an incident (BK-U31, BK-U43).
3. By default production promotes to 100 % without approval; with the brake turned on in the wizard it waits at the chosen step (BK-U33).
4. Rollback to a version with a newly published critical CVE is refused (BK-U42).
5. A candidate with a non-expand/contract migration is refused for automatic rollout (BK-U22).
6. A candidate that changes a CA or pin is refused for automatic rollout (BK-U12).
