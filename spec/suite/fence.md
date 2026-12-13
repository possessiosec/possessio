# `possessio-fence`: firewall rule on the legacy host, ordered from the control panel

**English** · [Português (Brasil)](fence.pt-BR.md)

> Draft 0.1.0 · 2026-11-28 · decision [S-0017](adr/S-0017-fence.md) (**accepted** 2026-11-28, variant B). Implemented in `go/sensor/cmd/possessio-fence` and `go/sensor/internal/fence` on branch `feat/sensor`; NT-30..NT-41 green, NT-40 on real `iptables` 1.4.7 (§4.1).

## 1. Why

The sensor detects who talks to the application without going through the gate ([sensor.md §8.1](sensor.md#81-gate-bypass-detection-bk-n10x)). The maintainer asked that an operator can close that bypass from the solution's control panel by creating a specific firewall rule on the legacy web server, so that the application port accepts only the gate.

That needs root or Administrator and a change to the customer's host, which the sensor must never do (BK-N20, BK-N21, BK-N25). So the capability lives in a **separate, optional, privileged component**, `possessio-fence`, installed apart from the sensor by the customer and off until then. The sensor stays read-only and unprivileged.

## 2. Architecture

```mermaid
sequenceDiagram
    participant op as Operator(s) in the panel
    participant cp as Control plane / collector
    participant f as possessio-fence (root, legacy host)
    participant fw as Host firewall
    op->>cp: simulate (signed)
    f->>cp: pull commands (outbound mTLS, every 30 s)
    cp-->>f: simulate
    f->>f: build rules, read connections
    f->>cp: result: rules, would-block sources, plan hash (signed envelope)
    op->>cp: apply plan hash (one or two signatures)
    f->>cp: pull
    cp-->>f: apply
    f->>fw: dedicated chain or table, allow gate, drop the rest on the app port
    f->>cp: applied, provisional (confirm within 5 min)
    op->>cp: confirm (gate health seen in the panel)
    f->>cp: pull, confirm, health checks keep running
    Note over f,fw: no confirm in time, or health fails 3 times: rule removed and reported
```

## 3. Rules (`BK-N11x`, `BK-N12x`)

| ID | Rule |
|---|---|
| BK-N110 | `possessio-fence` is a separate binary and package, installed separately, off by default. It runs as root or Administrator because a firewall needs it. It shares no process, key, configuration or state with the sensor. It never reads application files and never runs code indicators. |
| BK-N111 | **No inbound.** The fence pulls commands from one configured control plane URL every 30 s over HTTPS with a client certificate and the control plane pinned by key (as BK-N62). It never listens on a socket. |
| BK-N112 | **Signed commands.** A command carries: version, random id, target host id, sequence number strictly greater than the last one the host executed, issue and expiry times (at most 15 minutes apart, clock skew tolerance 2 minutes), action (`simulate`, `apply`, `confirm`, `remove`), the rule, and for `apply` the hash of the simulation it applies. The body is signed with Ed25519 by operator keys; the signature covers the exact bytes. |
| BK-N113 | **Who can order.** The operator public keys and the number of distinct signatures required for `apply` (default 1, S-0017 variant B; 2 as an option) live in the fence's **local** configuration, owned by root. A compromised panel cannot add a key or lower the threshold. `simulate`, `confirm` and `remove` need one signature; they cannot create a block. |
| BK-N114 | **Fixed scope.** A rule only: (a) for TCP, (b) on a port listed in the local `ports` (the application ports), never 22, 3389, 5985 or 5986, (c) allows loopback and the listed sources (at most 64 IPv4 or IPv6 networks) and drops everything else to that port, including connections already established from other sources, since those are the bypass. It never touches another port, outbound traffic, or rules it did not create. Inputs are parsed as numbers and prefixes before use. |
| BK-N115 | **Simulate before apply.** `simulate` builds the exact backend commands and reads the established connections to the port, then reports: the commands, the current sources that would be blocked, whether any allowed source was seen, and a plan hash over all of that. `apply` must name the plan hash of a simulation of the same rule made in the last 30 minutes; otherwise it is refused. |
| BK-N116 | **No lockout by default.** If the simulation saw no allowed source on the port (wrong gate address, NAT, idle gate), `apply` is refused unless the command sets `accept_unseen_gate`, which the panel shows as a warning. |
| BK-N117 | **Commit and confirm.** An applied rule is provisional. Unless a `confirm` arrives within the confirm window (default 5 minutes, at most 30) the fence removes it by itself and reports `rolled_back: not_confirmed`. An `apply` over a port that already has a confirmed rule keeps that rule as the previous one: a rollback for `not_confirmed` or `backend_failed` restores it, so the port is never left open; only the health rollback (BK-N118) removes everything. A `confirm` that arrives after the window is refused with `confirm_window_closed` and the rule is rolled back at once (decisions P-B and P-C, 2026-11-28). |
| BK-N118 | **Rollback on failure.** After confirmation the fence keeps checking, every 30 s, that it reaches the control plane and, when configured, that a health URL through the gate answers 2xx or 3xx. Three failures in a row remove the rule and report `rolled_back: health`. The customer's availability wins over the block; the rollback is an alarm, never silent. |
| BK-N119 | **Backends.** One rule per port, so removing it never touches anything else. Linux: `nft` with its own table `inet possessio_fence_<port>` (a base chain on the input hook whose `accept` ends only that chain) when `nft` exists, otherwise `iptables` and `ip6tables` with an own chain `POSSESSIO-FENCE-<port>` jumped from the first position of `INPUT` (CentOS 6 and other legacy hosts); `RETURN` for loopback and the allowed sources, then `DROP`. `no_ipv6` skips `ip6tables` on kernels without its filter table. Windows: one `netsh advfirewall` block rule named `Possessio Fence <port>` for the complement of the allowed sources and loopback; block rules win in Windows Firewall, so the existing allow rule keeps serving the gate. Commands run by absolute path with an argument vector, never through a shell. |
| BK-N120 | **Not persistent by itself.** Rules live in the running firewall. At start the fence reapplies only a **confirmed** rule from its state; a provisional rule is removed and reported `rolled_back: not_confirmed`. Every cycle it checks that the confirmed rule is present and reapplies it if a reload removed it (`drift_reapplied`). |
| BK-N121 | **Audit.** Every command received, its verification, the simulation, the exact argument vectors run with their exit codes, confirmations, rollbacks and drift go out as signed, hash-chained envelopes (BK-N60) under the fence's own key and chain, and to a local log readable only by root. |
| BK-N122 | **Removal.** `remove` deletes the fence's table or chain and its rules. A local break-glass command (`possessio-fence clear`, run by root) does the same without the control plane, and reports it at the next contact. |
| BK-N123 | **Replay.** A command is refused when expired, not yet valid, for another host, with a sequence not greater than the last executed one, or with an id already seen. A command that passed signature, time, host and replay checks is consumed even if refused afterwards (scope, plan, lockout), so it can never be replayed. |
| BK-N124 | **The panel.** The control panel (S-0008: the console is the commercial part) only collects the operators' signatures and queues commands. Everything that decides what reaches the host (format, verification, scope, simulation, rollback) is in this open specification and in the open fence. The open repository ships `possessio-fence sign` and a queue in the reference collector as the stand-in for the panel. |
| BK-N125 | Three build tiers as the sensor (BK-N11): `iptables` path on CentOS 6, `netsh` on Windows Server 2008 R2 and 2012. |

## 4. Tests (`NT-3x`, `NT-4x`)

| Test | Scenario | Expected | Rules |
|---|---|---|---|
| NT-30 | Command with bad signature, expired, for another host, old sequence, repeated id, one signature when two are required | Each refused with its reason, audited | BK-N112, BK-N113, BK-N123 |
| NT-31 | Port outside the local list, port 22, 65 networks, invalid prefix, UDP | Refused before any command runs | BK-N114 |
| NT-32 | Simulation for `nft`, `iptables` and `netsh` | Exact argument vectors; `netsh` blocks the complement of the allowed sources, IPv4 and IPv6 | BK-N115, BK-N119 |
| NT-33 | `apply` without a simulation, with another rule's plan hash, after 30 minutes | Refused | BK-N115 |
| NT-34 | Simulation with a non-gate connection and no gate connection | Reports the would-block source and `allowed_source_seen: false`; `apply` refused without `accept_unseen_gate` | BK-N115, BK-N116 |
| NT-35 | `apply` and no `confirm` within the window | Rule removed, `rolled_back: not_confirmed` | BK-N117 |
| NT-36 | Confirmed rule, health fails three times | Rule removed, `rolled_back: health` | BK-N118 |
| NT-37 | Confirmed rule removed by a firewall reload | Reapplied at the next cycle with `drift_reapplied` | BK-N120 |
| NT-38 | Restart with a confirmed and with a provisional rule in state | The confirmed one is reapplied; the provisional one is not | BK-N120 |
| NT-39 | Every run of a backend | Absolute path from the allow list, argument vector, no shell | BK-N119 |
| NT-40 | Real `iptables` in a `centos:6` container with `NET_ADMIN` | After `apply`, the port refuses a non-gate source and accepts the gate; after `remove`, it accepts both | BK-N114, BK-N119 |
| NT-41 | A full simulate, apply, confirm, remove sequence | One audited envelope per step, chain verified by the collector | BK-N121 |

### 4.1 Platform results (2026-11-28)

- NT-30..NT-39 and NT-41: unit and end-to-end tests green on Go 1.24.7, 1.23.12 and 1.20.14, and with `-race`; `GOOS=windows` vet with Go 1.20.
- NT-40: `centos:6` container with `NET_ADMIN` on a bridge network, the legacy-linux binary, `iptables` 1.4.7 from the Oracle Linux 6 package (same RHEL 6 source; the CentOS vault was not reachable), and the reference collector with `-fence-dir`. Simulate listed the non-gate source and saw the gate; after apply the gate answered and the other source did not, and a connection it had established before the apply was cut; a firewall flush became `drift_reapplied`; remove restored both; with a 60 s window and no confirm the rule was rolled back; `clear` while running removed it once and it was not reapplied. The container's kernel has no IPv6 filter table, so `ip6tables` and `nft` were not exercised on a real kernel.
- Pending: `netsh` on Windows Server 2008 R2 and 2012 (open question 2), and `nft` on a real host.

## 5. Open questions

1. Should the health URL be mandatory for confirmation, so that the panel cannot confirm a rule that already cut the gate?
2. Windows Server 2008 R2 `netsh` limits on the number of remote address ranges per rule are **not verified**.
3. If root deletes the fence state, the sequence starts over and a command still inside its 15 minute validity could run again. Only root can do it, and root can change the firewall anyway; should the state be anchored in the control plane (last sequence echoed back)?
