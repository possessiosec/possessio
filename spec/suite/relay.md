# `possessio-relay`: second hop between the edge and each legacy application

**English** · [Português (Brasil)](relay.pt-BR.md)

> Draft 0.1.0 · implemented in `go/relay`, `go/cmd/possessio-relay`, `bh` and `hq` in `go/server/assertion.go` and `go/gate/gate.go`, `CheckBinding` in `go/pcontext`; deployed by `deploy/container/apps.sh` and `wizard.sh`. Builds on the unforgeable context (BK-X10..X15) and on [edge-vulnerability-response.md](edge-vulnerability-response.md).

## 1. Why

The edge (Envoy, C++) parses every request from the internet. A new flaw in it is found before anyone writes a detection for it. Patching fast (the Envoy advisory watch, BK-EX61..EX66) shortens that window; it does not close it. Network isolation does not help either: when the attacker *is* the edge, "only the edge reaches the application" lets the attacker in.

The relay is a small Go process in front of each legacy application. It forwards only a request that carries a `Possessio-Context` signed by the gate and bound to that very request: method, path, query, body, a time window of at most 30 s, and a single-use `jti`. The private key lives only in the gate (KMS or HSM in production). The relay holds the public key. The edge holds neither. Whoever takes the edge gets its network position and nothing it can sign with.

The lab study behind this design, with the attacks and the numbers, is `lab-dvwa/falhas-2026/segundo-salto/SEGUNDO-SALTO.md` (outside this repository).

## 2. Flow

```mermaid
sequenceDiagram
    participant c as Client
    participant e as Envoy (edge)
    participant g as Gate
    participant r as possessio-relay
    participant a as Legacy application
    c->>e: request
    e->>g: ext_authz (headers and body up to 64 KiB)
    g-->>e: allow + Possessio-Context (htm, htu, bh, hq, jti, exp)
    e->>r: request + Possessio-Context (internal network relay)
    r->>r: signature, iss, aud, time, htm, htu, jti, checks, hq, bh
    r->>a: request without Possessio-Context (network legacy)
    a-->>c: response
```

## 3. Requirements (`BK-RY`)

### 3.1 The mark

| ID | Requirement |
|---|---|
| BK-RY10 | The gate adds `bh` to the context: SHA-256 of the body it saw, base64url without padding, only when it saw the whole body (`BodySeen`), or when the request has no body (no `transfer-encoding`, `content-length` absent or `0`). A body seen in part gets no `bh`. |
| BK-RY11 | The gate adds `hq`: SHA-256 of the raw query string after `?`, as received, base64url without padding; always, also for an empty query. `htu` excludes the query (BK-X10), so `hq` is what binds it. |
| BK-RY12 | `pcontext.CheckBinding` refuses with `HQ` when `hq` is missing or differs from the raw query that arrived, and with `BH` when `bh` is missing, the body did not fit the limit (64 KiB, the edge's `with_request_body`), or the hash differs. A context from a gate without these claims is refused. |
| BK-RY13 | The relay verifies with `pcontext.Verifier` (signature, `typ`, `iss`, `aud` = the application name, lifetime ≤ 30 s with 5 s skew, `htm`, `htu` = public origin + path, `jti` once) and then requires `checks` = `passed` and the binding. The `jti` is spent before the binding check, so a mark tried with a changed body cannot be tried again. |
| BK-RY14 | The relay removes the mark, under any spelling a server would read as the same header (case, `_` for `-`), before forwarding, in both modes. Two marks are `MULTIPLE`. The application never sees it. |
| BK-RY15 | The plain identity headers the gate may write (BK-X14: `X-Possessio-User`, `-Device`, `-Mode`, `-Checks`), when they accompany the mark, must each appear once, under one spelling, and equal the claim of the mark (`sub`, `device_id`, `mode`, `checks`); otherwise the reason is `IDENTITY`. An identity header under any other name is not covered: an application that reads the user from another header trusts the edge. |

### 3.2 Modes

| ID | Requirement |
|---|---|
| BK-RY20 | Two modes. `observe` forwards everything and logs what `block` would refuse. `block` refuses with 403, without the reason in the response, and closes the connection; a body above the limit (`-body-limit`, the application's limit, BK-UL01) is 413, as in the other layers. |
| BK-RY21 | In `observe` the relay keeps an observation file (0600, written by temp file and rename every 10 s and at shutdown): application identity (audience, issuer, origin), first and last time, requests that would pass, and the count per refusal reason. It is parsed with the strict parser; a file of another application restarts the count. |
| BK-RY22 | One JSON line per refusal or would-refuse: time, mode, outcome, reason, method, path (no query, body or mark), request id, peer. |
| BK-RY23 | `block` starts only when the observation file is of the same application, has at least one request that passed (the gate's mark arrives and checks: a wrong key, origin or audience would cut the whole application), spans at least `-min-observe` (default 24 h, never under 1 h), and its last pass is at most 30 days old. `possessio-relay check` tells the same with exit 0 or 3. `-accept-unobserved "<reason>"` overrides it on purpose and logs the reason at every start. |

### 3.3 Deployment

| ID | Requirement |
|---|---|
| BK-RY30 | `POSSESSIO_APP_n_RELAY` in `apps.env`: `observe` (default), `block` or `off`. For each application with a relay, `apps.sh render` points the edge's cluster at `relay-<name>:8080` (HTTP/1.1 on the internal network) and writes `compose.relay.yaml` with one `relay-<name>` service; `start.sh` adds that file when it exists. The installer writes `RELAY=observe` for every application. The relay ships in the gate image (same signature and digest) as `/possessio-relay`. |
| BK-RY31 | `block` requires the route in `enforce`. In `monitor` and `off` the gate signs marks with `checks: failed` for any request, so anyone who can call the gate through the edge gets one; the relay in `block` refuses them. |
| BK-RY32 | Networks: `relay` is internal (edge and relays only); the relay also sits on `legacy`, its way out to the applications; it is never on `edge`, `core` or `kms`. The edge and the relay leave the host from the same address, so the fence (`possessio-fence`) and the Shirudo ingress lock on the legacy host cannot tell them apart: `apps.sh relay-lock on` (Docker, chain `DOCKER-USER`) drops new connections that leave the edge's `public` network, so only the relay reaches the applications. It is refused while any application has `RELAY=off`. On the legacy host the fence's allowed source and the Shirudo profile's `edge` stay the protection host's address. |
| BK-RY33 | The relay reads only the gate's public JWKS (`possessio-gate jwks`, through `start.sh --gate-jwks`, into `/etc/possessio/relay/gate-jwks.json`), re-read every 5 minutes. No key that can sign reaches the relay or the edge. |
| BK-RY40 | The relay runs as 65532, read-only root, no capabilities, `no-new-privileges`, its own seccomp (`possessio-relay.json`: the WAF's allow list plus the observation file's `fchmod`, `renameat`, `renameat2`, `unlinkat`; sockets only `AF_INET`/`AF_INET6` stream or datagram) and its own AppArmor profile (no exec; writes only `/var/lib/possessio-relay/*`, the one exception `check-edge-sandbox.sh` grants, and only to this profile). It speaks only HTTP/1.1 to the application, without the environment's proxy; with `https` it checks the name, TLS 1.2 or higher. |

## 4. Threats (`ST-771..ST-776`)

| ID | Threat | Treatment | Rules | Residual |
|---|---|---|---|---|
| ST-771 | An attacker who controls the edge (new Envoy flaw) sends requests straight to the legacy application | The application is reachable only through the relay (networks, relay-lock, fence/Shirudo on the legacy host); the relay needs a mark the edge cannot sign | BK-RY13, BK-RY32, BK-RY33 | Low |
| ST-772 | The controlled edge reuses or adapts a mark it saw: replay, other method, other path, changed query or body, old mark, another user in the identity header | `jti` once, `htm`, `htu`, `hq`, `bh`, 30 s lifetime; identity headers equal to the mark's claims | BK-RY10..RY13, BK-RY15 | Medium: a legitimate request held back still passes once, and its query or body can be another one: the DPoP proof covers method and path only, and it is the edge that tells the gate the query and the body, so the gate signs what the edge shows. One live proof buys one request, on the same method and path. The edge stays trusted for the content, availability and confidentiality of requests in transit |
| ST-773 | The controlled edge asks the gate for a mark for a request it builds | The gate signs `checks: passed` only after the client's proof of possession; the relay in `block` refuses `checks: failed`; `block` requires `enforce` | BK-RY13, BK-RY31 | Medium while a route stays in `monitor` or `off` (the relay can only observe there) |
| ST-774 | `block` is switched on with a wrong key, origin or audience and cuts the application | Block starts only with a recorded observation that saw passes; `check` before `apply`; rollback to `observe` | BK-RY21, BK-RY23 | Low |
| ST-775 | The mark reaches the application and is reused by it or leaks in its logs | Removed under every spelling before forwarding | BK-RY14 | Low |
| ST-776 | The relay itself is exploited | Small Go process, standard `net/http`, no signing key, own seccomp and AppArmor, no exec, no route to `edge`, `core` or `kms` | BK-RY33, BK-RY40 | Low: an exploited relay reaches its application; it needs a second, independent flaw after the edge's |

Out of scope: bodies above 64 KiB on a `block` route are refused (the gate did not see them whole); WebSocket and streamed bodies are not covered by a per-request mark.

## 5. Tests

`go test ./relay ./pcontext ./gate ./cmd/possessio-relay ./cmd/possessio-gate` and `deploy/container/test/installer.test.sh`, `deploy/hardening/test/check-edge-sandbox.test.sh`:

1. RY-T01: the 7 normal requests of the lab (GET, UTF-8 query, form, JSON, PUT, DELETE, cookie) pass in `block`; the application gets Host, `X-Forwarded-For` and cookie as sent and never the mark (BK-RY13, BK-RY14).
2. RY-T02: in `block`, refused with the reason in the log and not in the response: no mark, spent mark, other method, other path, changed query, changed body, `checks: failed`, gate without `bh`/`hq`, body not seen whole, other audience, mark signed by another key (BK-RY12, BK-RY13, BK-RY20, BK-RY22; ST-771..ST-773).
3. RY-T03: a mark 36 s old and a mark from the future are refused (BK-RY13).
4. RY-T04: a second mark under another spelling is `MULTIPLE`; an alternate spelling alone is checked and stripped (BK-RY14; ST-775).
5. RY-T05: a body above 64 KiB is refused with 413 in `block` and forwarded whole in `observe`; with `-body-limit` 256 KiB, 256 KiB passes and 256 KiB+1 is 413 (BK-RY12, BK-RY20, BK-UL01).
6. RY-T06: `observe` forwards everything, strips the mark and records passes and would-refuse reasons in the file (BK-RY20, BK-RY21).
7. RY-T07 and RY-T10: `block` is refused for another application, no pass, a short or stale observation; `serve -mode block` exits 3 without it; `-min-observe` under 1 h is a usage error (BK-RY23; ST-774).
8. RY-T08: `CheckBinding` table (BK-RY12). RY-T09: the gate emits `bh` and `hq` as BK-RY10 and BK-RY11 say, and no `bh` for a body seen in part, declared and not sent, or chunked and not seen.
9. RY-T11: `possessio-gate jwks` prints only the public key (BK-RY33).
10. Shell: `apps.sh` points the edge only at the relays, keeps the fixed Host, writes one hardened relay per application on the `relay` and `legacy` networks with no key, refuses `block` outside `enforce` and unknown values, removes the relay file when every relay is off; `relay-lock status` builds the `DOCKER-USER` rule for the `public` bridge; the installer writes `RELAY=observe` (BK-RY30..RY32). `check-edge-sandbox.sh` accepts the relay profiles and refuses the observation directory in another profile or with `**` (BK-RY40).
11. RY-T12: with a valid mark, a changed, repeated, empty or alternately spelled identity header is refused in `block` and recorded in `observe`; the mark's own values pass (BK-RY15; ST-772).

Not proven here: AppArmor and the `DOCKER-USER` rule on a real Linux host (the Mac has neither); the relay inside the production Compose profile with SPIFFE certificates.
