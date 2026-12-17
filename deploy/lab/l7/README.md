# Load lab of the layer 7 limits (S-0029)

**English** · [Português (Brasil)](README.pt-BR.md)

A small, controlled load test of [spec/suite/l7-dos.md](../../../spec/suite/l7-dos.md). Everything runs in throwaway
`pb-lab-l7-*` containers with CPU and memory caps, removed on exit by a trap:

| Container | What | Caps |
|---|---|---|
| `pb-lab-l7-envoy` | Envoy 1.36.13 with [envoy-l7.yaml](envoy-l7.yaml): the reference layout with the rendered `possessio-l7` blocks | 1 CPU, 256 MiB |
| `pb-lab-l7-waf` | the real `possessio-waf` (Coraza + CRS) in `enforce` | 1 CPU, 256 MiB |
| `pb-lab-l7-authz` | `possessio-l7lab authz`, in the gate's place: allows and returns the device key the gate would have validated | 0.25 CPU, 32 MiB |
| `pb-lab-l7-legacy` | `possessio-l7lab legacy`: 8 workers, 1 ms of CPU per request, `/slow` holds a worker for 400 ms | 0.5 CPU, 64 MiB |
| load generator | `possessio-l7lab load` / `slowloris`, one container per scenario | 1 CPU, 256 MiB |

```bash
deploy/lab/l7/validate.sh                       # envoy --mode validate of the three configurations
DOCKER_HOST=unix:///path/to/docker.sock deploy/lab/l7/run.sh [results.jsonl]
L7_SHORT=1 L7_ONLY='ceiling' deploy/lab/l7/run.sh   # shorter rounds, only some scenarios
```

The lab Envoy trusts one `X-Forwarded-For` hop because the load generator plays the trusted edge; it is plain HTTP,
so the certificate bucket is covered by the Go tests and `envoy --mode validate`, not here. The posture is switched
with `possessio-l7 runtime` on the runtime volume while Envoy runs.

## Results of 2026-11-29 (Colima VM, 3 vCPU, 4 GiB)

Raw lines: [results/run-2026-11-29.jsonl](results/run-2026-11-29.jsonl) and `.stats`. Every 429, 503 and 504 carried
`Retry-After` (`missing_retry_after` = 0 in every scenario).

| Scenario | `normal` | `paranoia` | Expected from the profile |
|---|---|---|---|
| One address floods `/api/x` (20 workers, 15 s) | 113 ok/s, 264 402 × 429 | 34 ok/s, 323 686 × 429 | 100 + 200/15 = 113 · 30 + 60/15 = 34 |
| One address on `/auth/login` (class `sensitive`, 10 s) | 5.9 ok/s | 1.2 ok/s | 5 + 10/10 = 6 · 1 + 3/10 = 1.3 |
| One address on an unknown path (10 s) | 3.9 ok/s | 1.9 ok/s | 2 + 20/10 = 4 · 1 + 10/10 = 2 |
| One validated device from 2000 addresses (10 s) | 23.9 ok/s | 11.5 ok/s | 20 + 40/10 = 24 · 10 + 20/10 = 12 |
| Forged `possessio-l7-cert` from 2000 addresses | 538 ok/s, never limited by it | 544 ok/s | the header is ignored (ST-292) |
| 100 req/s on `/slow` (backend serves 20/s), 28 s | 1024 active + ≤256 pending, then 228 × 503 | 512 + ≤64, then 1368 × 503 | breaker ceiling per posture |
| `TRACE` / body of 100 000 bytes | 405 × 6324 / 413 × 2917 | | before the WAF and the gate |
| 200 slowloris connections | all closed by Envoy, median 6 s | | `request_headers_timeout` 5 s |
| Back to `normal` without restart (10 s) | 120 ok/s | | 100 + 200/10 = 120 |

In the ceiling scenario, requests that waited longer than `stream_idle_timeout` (15 s) got 504 with `Retry-After`
(956 in `normal`, 403 in `paranoia`). Measured on the way (BK-L7-31): every request waiting on the backend keeps its
`ext_proc` stream to the WAF open (WAF streams 1143 = backend 1024 active + 119 pending), so the WAF cluster's breaker
is rendered at twice the backend ceiling; with Envoy's default (1024) the WAF tripped first and refused everyone.


## What the proxy limits alone give (`compare.sh`, mode `limits`)

`compare.sh` also runs a second Envoy with the same image, configuration and `normal` profile, in which the WAF, the gate
and the per-device bucket are disabled. What remains is the per-address and per-certificate buckets, the cheap refusals,
the timeouts and the connection ceilings, which any operator can turn on without Possessio. Compare it with `normal` to see
what the rest adds. `L7_MODES="limits normal"` runs only those two.

## The request that costs the gate the most (`costly-<rate>`)

By default a stub answers in the gate's place, because the other scenarios measure the proxy. With `L7_REAL_GATE=1` the real
`possessio-gate` (one CPU) takes its place, and `costly-<rate>` sends, without credentials and from 4000 addresses, the body
that costs its token search the most of the shapes tried. `L7_NO_WAF=1` takes the WAF out of the path and raises the
connection buffer to 64 KiB, which is the worst case for the gate. `L7_GATE_SRC` builds the gate from another copy of
`go/`, to compare two versions.

```sh
L7_REAL_GATE=1 L7_NO_WAF=1 L7_COSTLY_BYTES=64000 L7_MODES=normal \
  L7_ATTACKS="none costly-10 costly-100 costly-400" deploy/lab/l7/compare.sh
```

## With and without Possessio (2026-11-29, `compare.sh`)

The same slow legacy (8 workers, at most 256 open connections, `/slow` holds a worker 400 ms), attacked directly
(`direct`) and through Possessio (`normal`, `paranoia`), with 20 req/s of legitimate traffic from 10 addresses during
each 30 s attack. Raw lines in [results/compare-2026-11-29.jsonl](results/compare-2026-11-29.jsonl).

| Attack | Mode | Legit ok/s (of 20) | Legit p50 / p95 / p99 ms | Legit failed | Attack answers | CPU % legacy / Envoy / WAF |
|---|---|---|---|---|---|---|
| none | direct | 20.0 | 2 / 3 / 6 | 0 % | - | 0 / 7 / 0 |
| flood-one | direct | 20.0 | 118 / 247 / 346 | 0 % | 200: 11927 | 57 / 1 / 0 |
| flood-many | direct | 19.8 | 268 / 565 / 845 | 1 % | 200: 10860 | 51 / 0 / 0 |
| expensive | direct | 0.6 | 1988 / 8418 / 8429 | 61 % | 200: 584, errors: 556 | 3 / 0 / 0 |
| slowloris | direct | 20.0 | 1 / 2 / 3 | 0 % | closed by server: 0, still open: 600, refused: 0 | 3 / 0 / 0 |
| none | normal | 20.0 | 4 / 22 / 90 | 0 % | - | 0 / 0 / 0 |
| flood-one | normal | 18.8 | 28 / 487 / 1005 | 6 % | 200: 3005, 429: 323354, 503: 4, 504: 169 | 14 / 104 / 17 |
| flood-many | normal | 19.9 | 200 / 448 / 588 | 1 % | 200: 13843, 504: 13 | 51 / 16 / 32 |
| expensive | normal | 4.5 | 9 / 6872 / 8886 | 18 % | 200: 558, 503: 278, 504: 924 | 0 / 8 / 8 |
| slowloris | normal | 20.0 | 3 / 8 / 16 | 0 % | closed by server: 600, still open: 0, refused: 0 | 2 / 2 / 8 |
| none | paranoia | 20.0 | 4 / 10 / 116 | 0 % | - | 0 / 1 / 0 |
| flood-one | paranoia | 20.0 | 7 / 15 / 45 | 0 % | 200: 958, 429: 944286 | 5 / 99 / 4 |
| flood-many | paranoia | 19.9 | 174 / 269 / 285 | 1 % | 200: 16551 | 50 / 18 / 31 |
| expensive | paranoia | 0.7 | 1618 / 8016 / 9626 | 67 % | 200: 562, 503: 1534, 504: 333 | 0 / 5 / 8 |
| slowloris | paranoia | 20.0 | 3 / 9 / 13 | 0 % | closed by server: 600, still open: 0, refused: 0 | 3 / 4 / 7 |

What it shows, without spin:

- **Flood from one address:** direct, the legacy burns 57 % CPU and legitimate p99 goes to 346 ms. Through Possessio
  the flood gets 429 (323 354 in `normal`, 944 286 in `paranoia`) and the legacy stays at 14 % / 5 %; in `paranoia`
  legitimate p99 is 45 ms. In `normal` legitimate p99 was 1005 ms with 6 % failures: Envoy (1 CPU) was saturated
  answering 429s, and some WAF calls timed out (504). A 429 is cheap, not free: the edge's own limits (BK-L7-02 e)
  keep a single source from reaching Envoy at that rate.
- **Flood from many addresses** (4000, each below its bucket): Possessio does not help, by design; every request is
  legitimate-looking per key. This is the edge's job (BK-L7-01) and the listener floor only protects the WAF and gate.
- **Expensive route:** direct, legitimate traffic gets 0.6 req/s and 61 % failures. Through Possessio in `normal`,
  4.5 req/s, p50 9 ms and 18 % failures: the breaker answers 503 at once instead of a long queue. In `paranoia` the
  lower ceiling (512 + 64) is shared with the legitimate requests of the same cluster, so they get 67 % failures:
  that is ST-296. A separate cluster (and ceiling) per expensive route keeps the rest of the backend usable.
- **Slowloris (600 connections):** Envoy closed all 600 in about 6 s in both postures; direct, all 600 stayed open.
  The legitimate clients here kept their keep-alive connections from before the attack, so direct they were not
  hurt; a new client would have waited behind the 256 held connections.

## Runtime layer ownership (BK-L7-22)

`lib.sh` does what an installer does: the runtime volume root belongs to the writer (uid 65532), group 1729, mode
2750 (setgid). `possessio-l7 runtime` runs as 65532:1729 and writes folders 0750 and files 0640; Envoy runs as its
own user (uid 101) with the supplementary group 1729 and reads the layer through the group (checked with
`/runtime` of the admin: `possessio.l7.paranoia` 0 then 100 and the lowered breakers, `runtime.load_error` 0).
