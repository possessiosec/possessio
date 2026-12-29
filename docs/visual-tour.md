# Visual tour

**English** · [Português (Brasil)](pt-BR/visual-tour.md) · [Español](es/visual-tour.md) · [简体中文](zh-Hans/visual-tour.md)

Diagrams, animations and measured results for Possessio, in one page. Every number comes from a lab run or a count over the repository, and the caption says which. Dashed or dotted boxes mark parts that are only specified or optional; [Status and roadmap](roadmap.md) is the source of truth for what ships.

## The machine to ask for

<img src="visual/en/machine.svg" width="1000" alt="Protection machine. Minimum, below which the installer refuses: Ubuntu Server 24.04 LTS amd64, 3 vCPU (4 with active deception), 8 GB of memory, 80 GB SSD. Recommended for production: 4 vCPU, 16 GB, 120 GB SSD.">

| | Minimum (the installer refuses less) | Recommended for production |
|---|---|---|
| System | Ubuntu Server 24.04 LTS, amd64 | Ubuntu Server 24.04 LTS, amd64 |
| vCPU | 3 (4 with active deception) | **4** |
| Memory | 8 GB | **16 GB** |
| Disk | 80 GB SSD | **120 GB SSD** |
| Network | Public IP for the CDN only, or behind a load balancer | Same, with a fixed IPv4 |

RHEL, Rocky Linux or AlmaLinux 9 (amd64) with SELinux enforcing also work; the full list of accepted systems is in the [README](../README.md#install). The disk holds four image versions (current, two previous and the update canary), audit quotas and a reserve so it never fills; `install.sh check` prints the exact numbers for your machine. The legacy web server only gets the read-only sensor.

## How a request goes through

<img src="visual/en/request-flow.gif" width="900" alt="Animation: device, edge, Envoy, WAF, gate and legacy app. A legitimate request reaches the legacy app; a flood stops at the edge; one noisy source gets 429 at Envoy; a known SQL injection gets 403 at the WAF; a stolen token without the device key gets 401 at the gate; a certain attack is diverted to the deception zone; a file planted on the server is flagged by the sensor; in observe mode the refusal is only recorded.">

Each stage refuses what is cheap to refuse, so the expensive checks only run for what got through. The existing edge (CDN, F5 or similar) absorbs volume; Envoy applies cheap limits; the WAF stops known attacks; the gate checks device possession and the route contract; the sensor watches the legacy server for what bypasses the gate.

## Re-onboarding a legacy account with a passkey

<img src="visual/en/reonboarding.gif" width="900" alt="Animation: the legacy app asks for a passkey bound to the device, then the usual login; Possessio records which passkey signed in to which account; when an attack signal flags the device the credential is suspended; under attack, passkey plus DBSC and one account per device.">

Passkey first, then the usual legacy login: the binding decides who gets into which account. The dashed box (diverting a suspicious device to the deception zone instead of refusing it) is specified and has no code yet.

## Suite map

<img src="visual/en/suite-map.svg" width="1240" alt="Map of every Possessio module, grouped by device and clients, edge, data plane, backend and operations, identity, device PKI, control plane, container delivery, request records and privacy, assurance, labs, and bots, AI agents and the last hop. Each block shows the module name.">

Every block carries the name of its module or binary. The dashed purple block (OWASP ZAP scan) is not in the release; the dotted ones in the privacy band are gaps that are documented but not built.

## The Shield, layer by layer

<img src="visual/en/shield.svg" width="1260" alt="Shield diagram: who arrives, the existing edge, the Shield in front of the legacy app (Envoy limits, diversion lookup, WAF, deception zone, gate with possession, guard contracts, path signal, diversion decision and chained decision log), the legacy server with sensor and fence, and operations.">

## Where each piece runs

<img src="visual/en/deployment.svg" width="1000" alt="Protection machine running Envoy, possessio-waf, possessio-gate, Redis, PostgreSQL, telemetry, console and collector as containers, installed by install.sh in five ordered steps on a protected base; the legacy web server keeps its application and gets the read-only sensor and the optional fence.">

## Block view

<img src="visual/en/architecture.svg" width="1000" alt="Simplified C4 level 2 view: clients, edge, data plane, legacy zone, identity, device PKI and control plane, with the gate reading the registry and the enrollment service as its single writer.">

## Measured results

### AI agent against a legacy app: the deception zone's progressive brake

<img src="visual/en/chart-tarpit.svg" width="520" alt="Bar chart: the deception zone's median response time per block of 10 attacker requests, from about 0.1 s for the first 30 requests up to the 15 s cap.">

Median response time of the deception zone for every 10 requests of an autonomous offensive AI agent, in its first deception session (253 requests in 28 minutes, one lab run, DVWA on Ubuntu 14.04). The zone starts fast so the attacker commits, then slows down to its cap.

### Denial of service at layer 7

<img src="visual/en/chart-dos-cpu.svg" width="440" alt="Legacy CPU with one source flooding: 50 % without Possessio, 16 % in normal mode, 6 % under attack mode."> <img src="visual/en/chart-dos-p99.svg" width="440" alt="Legitimate user p99 during the same flood: 256 ms without Possessio, 96 ms normal, 92 ms under attack.">

<img src="visual/en/chart-slowloris.svg" width="440" alt="Slow connections held on the legacy server: 600 without Possessio, 0 in normal and under attack modes."> <img src="visual/en/chart-costly-route.svg" width="440" alt="Costly route: legitimate requests served per second out of 20: 1.4 without Possessio, 1.5 normal, 1.4 under attack.">

A slow legacy app with 8 workers receiving 20 legitimate requests per second during each attack; median of 3 alternating 15-second runs (`deploy/lab/l7/compare.sh`). The lab machine was heavily loaded by other work, so absolute numbers are worse than on a quiet machine and the spread between runs is large. The costly-route chart is the honest one: a route that is expensive for the legacy app needs its own cap, and generic limits do not save it. Floods from many sources are the job of the CDN or F5 in front.

### Cost of the gate

<img src="visual/en/chart-gate-latency.svg" width="440" alt="Gate decision time at p99: 1.8 ms against a 2 ms target."> <img src="visual/en/chart-gate-memory.svg" width="440" alt="Gate memory under load: 24 MB.">

Lab load test: the gate decides in 1.7 to 1.9 ms at p99 across runs, against a 2 ms target, and uses 24 MB. The WAF adds 1.0 to 2.4 ms at p99.

### Path signal

<img src="visual/en/chart-path-signal.svg" width="440" alt="Path signal: 0.15 % of legitimate clients flagged, 100 % of attack scripts flagged.">

The signal learns which steps usually come before each action and flags whoever jumps straight to it. Measured on DVWA with a real Chromium in eight usage profiles (657 legitimate clients, 1 flagged after opening a page from a bookmark) and 48 attack scripts from the lab, all flagged. An attacker who imitates the path has not been measured. The gate runs it in monitor mode: the signal never changes a decision.

### Offensive battery and proof-of-concept lab

<img src="visual/en/chart-battery.svg" width="440" alt="Automated offensive battery: 205 cases, 19 real flaws found and fixed, 1 design flaw."> <img src="visual/en/chart-poc-lab.svg" width="440" alt="Proof-of-concept lab: 143 attacks, 0 gaps, 50 end-to-end checks.">

The Go battery attacks the public API of the production code; each of the 19 flaws it found became a test, and the design flaw became a Lean theorem. The proof-of-concept lab ran app, edge, Keycloak and enrollment together: 143 attacks, none passed.

### 20 AI threats against a legacy web app

<img src="visual/en/chart-ai-threats.svg" width="900" alt="Stacked bars for 20 AI threats. Lowers the odds: 5 strong, 11 partial, 4 no. Holds during the attack: 7 strong, 11 partial, 2 no. Limits the damage: 2 strong, 9 partial, 9 no.">

A qualitative grade of each threat on three questions, made over the threat model, the specs and the code. It is not a production measurement.

## Deception counterintelligence

<img src="visual/en/deception-counterintelligence.svg" width="1008" alt="Deception zone, isolated. Exists: synthetic data and decoy credentials. Planned, dashed: a coherent world for each attacker, state that stays, answers that look like the application, a notice to the team and the SIEM when the zone is being tested, and an independent detector that measures from outside.">

A careful attacker, or an AI agent, checks whether it is talking to the application or to an imitation. The plan is for the zone to pass that check and to report it. The dashed boxes have no code yet; [Status and roadmap](roadmap.md#planned-not-specified-yet) says what they depend on.
