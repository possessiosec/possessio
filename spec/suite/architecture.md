# Architecture

**English** · [Português (Brasil)](architecture.pt-BR.md)

> Draft 0.1.0 · 2026-11-27 · design document; which components have code is in [docs/roadmap.md](../../docs/roadmap.md). Diagrams follow the [C4 model](https://c4model.com/) and are written in Mermaid flowcharts so they render on any Git host.

The suite separates **deciding** from **enforcing**. One decision service, `possessio-gate`, built on `possessio-server`, decides whether a request carries valid possession proof. Proxies and gateways that already exist enforce that decision. The legacy backend receives the request plus a signed context assertion and changes nothing else.

**Login by default needs no extra identity server.** The passkey is verified by the gate itself, the device is registered by `possessio-enroll`, and the access token comes from the customer's own identity provider; the gate binds the device on every call ([ADR S-0018](adr/S-0018-reonboard.md) variant 1A, BK-S5). Keycloak with `possessio-keycloak` is an **optional** integration, for a customer who wants an IdP from the suite or needs to broker one that cannot bind the token to the device (variant 1B). The device CA defaults to step-ca; EJBCA is the enterprise option when the edge needs OCSP. Server components are Go ([ADR S-0015](adr/S-0015-implementation-languages.md)); JVM remains only in the Keycloak extension and in `possessio-context` for JVM backends.

## 1. System context (C4 level 1)

```mermaid
flowchart TB
    user([End user])
    app["Mobile app<br/>with Possessio SDK"]
    browser["Browser<br/>(DBSC when supported)"]
    suite["<b>Possessio adoption suite</b><br/>gate, adapters, IdP extensions,<br/>enrollment, PKI, CLI"]
    legacy[("Legacy API or web app<br/>no DPoP, mTLS, passkey or DBSC")]
    idp["Customer identity provider<br/>(Keycloak optional)"]
    credsync["Passkey provider<br/>(iCloud Keychain, Google Password Manager)"]
    attest["Platform attestation<br/>(App Attest, Play Integrity, Key Attestation)"]
    ops([Operator])
    siem["SIEM and monitoring"]

    user --> app
    user --> browser
    app -- "DPoP + mTLS" --> suite
    browser -- "DBSC, cookies" --> suite
    suite -- "request + context assertion" --> legacy
    app -- "Authorization Code + PKCE + dpop_jkt" --> idp
    idp <--> suite
    app -. "passkey ceremony" .-> credsync
    suite -- "verify attestation" --> attest
    ops -- "init, doctor, mode flags" --> suite
    suite -- "decisions, alarms" --> siem
```

The suite is between every client and the legacy system. It never stores user passwords and never sees passkey private keys.

## 2. Containers (C4 level 2)

```mermaid
flowchart LR
    subgraph clients["Clients"]
        sdk["Possessio SDK<br/>Swift, Kotlin, Android"]
        br["Browser"]
    end

    subgraph edge["Edge (existing or packaged)"]
        tls["TLS terminator<br/>Envoy, nginx, Kong, commercial edge"]
        pep["Enforcement adapter<br/>ext_authz, auth_request, plugin"]
    end

    subgraph dp["Possessio data plane"]
        gate["possessio-gate<br/>Go; passkey relying party by default"]
        cache[("Replay and challenge cache<br/>Redis")]
        reg[("Device and session registry<br/>PostgreSQL")]
    end

    subgraph id["Identity (optional)"]
        kc["Keycloak<br/>+ possessio-keycloak"]
    end

    subgraph pki["Device PKI"]
        enroll["possessio-enroll"]
        ca["step-ca (default) or EJBCA<br/>2 intermediates"]
        kms[("HSM or KMS")]
        crl["CRL and OCSP publisher"]
    end

    subgraph cp["Control plane"]
        cfg["Config and mode flags<br/>(Git or flag service)"]
        cli["possessio CLI<br/>init, doctor"]
        inv["Inventory and expiry alarms"]
        console["Console (commercial, optional)"]
    end

    legacy[("Legacy backend")]

    sdk -- "TLS + client cert" --> tls
    br -- "TLS" --> tls
    tls --> pep
    pep -- "check(request)" --> gate
    gate --> cache
    gate -- "read, cached ≤ 60 s" --> reg
    pep -- "request + context assertion" --> legacy
    kc -- "binding check, events" --> gate
    sdk -- "enroll: attestation + CSR" --> enroll
    enroll -- "only writer" --> reg
    enroll --> ca
    ca --> kms
    ca --> crl
    crl -- "CRL" --> tls
    cfg --> gate
    cfg --> pep
    cli -. "probes" .-> tls
    inv --> ca
    console -.-> cfg
```

| Container | Technology | Responsibility | Owns |
|---|---|---|---|
| Possessio SDK | Swift, Kotlin | Keys in hardware, DPoP proofs, mTLS identity, enrollment, passkey orchestration | Nothing on the server |
| TLS terminator | Envoy, nginx, Kong, or the organization's edge | TLS and client-certificate handshake, CRL check, header sanitization | Edge certificate |
| Enforcement adapter | Envoy `ext_authz` filter, nginx `auth_request`, Kong plugin, JVM callout | Calls the gate, applies its verdict, strips and injects headers | Nothing; stateless |
| `possessio-gate` | Go | DPoP, binding, DBSC, mode, context assertion signing; passkey (WebAuthn) relying party by default | Assertion signing key, nonce HMAC keys |
| Replay and challenge cache | Redis with atomic set-if-absent | `jti`, passkey challenges, DBSC challenges | Ephemeral state |
| Device and session registry | PostgreSQL | Devices (`device_id`, `sub`, `jkt`, certificate serial, state), DBSC sessions, audit log | Possession state |
| Keycloak + `possessio-keycloak` (optional) | Keycloak SPI (JVM) | Passkey bound to `dpop_jkt`, device-binding client policy, certificate lookup from a signed assertion, revocation events | User accounts, passkey credentials |
| `possessio-enroll` | Go | Attestation, CSR checks, issuance, renewal, revocation; sole writer of the registry | Enrollment audit trail |
| step-ca (default) or EJBCA (option, OCSP) | Packaged CA | Signs device certificates with two overlapping intermediates | CA keys (in HSM/KMS) |
| CRL and OCSP publisher | CA feature or `possessio-crl` signer | CRL without Issuing Distribution Point; OCSP where the edge uses it | Published revocation data |
| Control plane | Git-managed config, flag service, CLI | Modes, expiry of `monitor`, inventory, diagnostics | Desired state |

## 3. Components of `possessio-gate` (C4 level 3)

```mermaid
flowchart TB
    in["Adapter API<br/>gRPC ext_authz v3, HTTP check, in-process"]
    norm["Request normalizer<br/>public URL (BK-S3), headers, peer identity"]
    peer["Peer authenticator<br/>which hop is calling (BK-X20)"]
    route["Route policy<br/>mode, required proofs, expiry (BK-X1..X6)"]
    dpop["DPoP verifier<br/>possessio-server (BK-S1..S8)"]
    tok["Access token verifier<br/>JWKS (BK-S7)"]
    cert["Client certificate binding<br/>from edge assertion (BK-E12)"]
    bind["Device binding<br/>registry lookup (BK-S5)"]
    dbsc["DBSC session<br/>possessio-dbsc (BK-D*)"]
    psk["Step-up check<br/>possessio-passkey (BK-W*)"]
    dec["Decision<br/>allow, deny, challenge, monitor-allow"]
    asrt["Context assertion signer<br/>(BK-X10..X15)"]
    tel["Telemetry and audit<br/>reasons, never secrets"]

    in --> peer --> norm --> route
    route --> dpop --> tok --> cert --> bind
    route --> dbsc
    bind --> psk
    dbsc --> dec
    psk --> dec
    bind --> dec
    dec --> asrt
    dec --> tel
```

Order matters and follows the library: signature before cache, binding before recording `jti`, mode only after every check has run, so `monitor` records the exact reason `enforce` would have given.

## 4. Components of `possessio-keycloak` (C4 level 3, optional)

Only when the deployment chooses Keycloak (`install.sh apply --idp keycloak`, which adds `compose.keycloak.yaml`). The default deployment has no Keycloak.

```mermaid
flowchart LR
    subgraph kc["Keycloak process"]
        auth["Passkey authenticator<br/>challenge bound to dpop_jkt"]
        policy["Client policy executor<br/>device-binding on /token"]
        x509["X.509 lookup provider<br/>reads signed edge assertion"]
        evt["Event listener<br/>logout, disable, credential removed"]
        res["Realm resource<br/>registry webhook receiver"]
    end
    gate["possessio-gate"]
    reg[("Registry")]
    edge["Edge"]

    edge -- "signed cert assertion" --> x509
    policy -- "is jkt registered for sub?" --> gate
    evt -- "revoke sessions, devices" --> reg
    reg -- "device revoked" --> res
```

The extensions stay small because they run inside the IdP process: a bug there is a bug in the IdP. Enrollment is not inside Keycloak by default ([ADR S-0004](adr/S-0004-idp-extensions-minimal.md)).

## 5. Deployment profiles

The same gate is deployed in one of four ways. Each profile passes the same contract tests.

| Profile | Shape | When | Latency added (target) |
|---|---|---|---|
| **A. Sidecar decision** | Envoy or nginx in front of the legacy service; `ext_authz` or `auth_request` to a gate on loopback or a Unix socket | Default for Kubernetes and VMs | ≤ 2 ms p99 on loopback (**target, not measured**) |
| **B. Central decision** | Existing API gateway calls a gate cluster over mTLS | Organizations with a central gateway they cannot replace | ≤ 5 ms p99 in the same zone (**target**) |
| **C. Embedded** | Gateway on the JVM hosts `possessio-server` in-process (JVM callout, custom interceptor) | Gateways with JVM extension points | None beyond validation |
| **D. Reverse proxy** | `possessio-gate` itself proxies to the backend | Labs and small deployments only | One hop |

Profile C keeps no state locally: the replay cache and the registry are still shared, otherwise two gateway nodes would each accept the same `jti` once.

```mermaid
flowchart LR
    subgraph A["Profile A · sidecar"]
        a1["Envoy"] -- "ext_authz (UDS)" --> a2["gate"]
        a1 --> a3[("legacy")]
    end
    subgraph B["Profile B · central"]
        b1["API gateway"] -- "mTLS" --> b2["gate cluster"]
        b1 --> b3[("legacy")]
    end
    subgraph C["Profile C · embedded"]
        c1["Gateway + possessio-server"] --> c3[("legacy")]
    end
```

## 6. Trust boundaries

```mermaid
flowchart LR
    subgraph TB0["TB0 · hardware"]
        hw[("Secure Enclave, StrongBox, TPM")]
    end
    subgraph dev["Device"]
        app["App or browser"]
    end
    subgraph TB1z["Internet"]
    end
    subgraph edgez["Edge zone"]
        tls["TLS terminator"]
        pep["Adapter"]
    end
    subgraph dpz["Data plane zone"]
        gate["gate"]
        state[("cache, registry")]
    end
    subgraph appz["Legacy zone"]
        legacy[("backend")]
    end
    subgraph idz["Identity zone (optional)"]
        kc["Keycloak"]
    end
    subgraph pkiz["PKI zone"]
        enroll["enroll"]
        ca["CA + KMS"]
    end
    subgraph cpz["Control plane"]
        cfg["config, flags, CLI"]
    end

    hw --- app
    app -- "TB1" --> tls
    tls -- "TB2" --> pep
    pep -- "TB3" --> gate
    gate -- "TB4" --> state
    pep -- "TB5" --> legacy
    app -- "TB6" --> kc
    tls -- "TB6" --> kc
    app -- "TB7" --> enroll
    enroll -- "TB7" --> ca
    cfg -- "TB8" --> gate
```

| Boundary | Crosses | What must hold | Rules |
|---|---|---|---|
| TB0 | Private key ↔ app | Keys are created in hardware, are non-exportable, never cross | BK-K*, BK-A10 |
| TB1 | Client ↔ edge (internet) | Everything is attacker-visible; TLS, optional client certificate | BK-C*, BK-E10 |
| TB2 | TLS terminator ↔ adapter | Certificate identity travels in a header written only by the terminator; client copies are removed | BK-E11, BK-E12 |
| TB3 | Adapter ↔ gate | The gate knows which adapter is calling; the verdict cannot be forged on the way back | BK-X20, BK-E20 |
| TB4 | Gate ↔ shared state | Cache and registry failures fail closed; only the enrollment service writes devices | BK-X5, BK-A30 |
| TB5 | Adapter ↔ legacy backend | The backend only accepts traffic from the adapter, and identity comes as a verifiable assertion | BK-X10..X15 |
| TB6 | App and edge ↔ IdP | The IdP reads the certificate only from a signed edge assertion; login binds `dpop_jkt` | BK-I10..I22 |
| TB7 | App ↔ enrollment ↔ CA | Attestation before issuance; CA keys in HSM/KMS; registry written by one service | BK-A* |
| TB8 | Control plane ↔ data plane | Mode changes are authenticated, audited and expire; no client chooses a mode | BK-X4, BK-X6, BK-L* |
| TB9 | Third-party code | Plugins inside commercial gateways and IdPs, the passkey provider's sync, browser DBSC implementations | ST-20..ST-24 |
| TB10 | Legacy host (sensor, fence) ↔ collector | The host is not trusted: the sensor only reads and ships signed, hash-chained envelopes outbound; nothing it reports loosens a decision. The optional fence only pulls signed commands of fixed scope | BK-N*, ST-77..ST-97, ST-110, ST-111 |
| TB11 | Suite ↔ SIEM | Events leave redacted and pseudonymized, over TLS with a verified server; the SIEM is never asked for anything and never decides; a hash-chained trail with signed checkpoints stays local | BK-T20..T22, BK-T40..T43, BK-T52 |

## 7. Quality attributes

| Attribute | Target | How |
|---|---|---|
| Correctness | Every implementation agrees on every reason | Contract suite (BK-S8) extended with suite cases (BK-X30) |
| Availability | Gate failure never opens the door; degraded mode is explicit | Fail closed (BK-X5); `monitor` is a decision, not a fallback |
| Latency | See deployment profiles | Local cache of registry (≤ 60 s), JWKS cache, no network call on the hot path except the replay cache |
| Revocation time | ≤ registry cache TTL + certificate CRL refresh | BK-A40 |
| Privacy | No personal data in certificates, assertions or logs | BK-X15, BK-A12 |
| Operability | One command to stand up, one to diagnose | BK-L* |

## 8. Layouts with a load balancer in front

Most systems already have a load balancer. Where it terminates TLS decides who sees the client certificate, and therefore where the certificate identity starts travelling in a header. Three layouts are supported; anything else is a variant of one of them.

### Layout L1 · L4 load balancer, passthrough

```mermaid
flowchart LR
    c["Client"] -- "TLS + client cert<br/>(end to end)" --> lb["L4 load balancer<br/>TCP passthrough,<br/>PROXY protocol v2"]
    lb --> p1["Possessio proxy #1<br/>terminates mTLS"]
    lb --> p2["Possessio proxy #2<br/>terminates mTLS"]
    p1 --> g["gate"]
    p2 --> g
    g --> r[("Redis: jti, nonce,<br/>challenges")]
    p1 -- "request + context assertion" --> be[("legacy")]
    p2 --> be
```

The load balancer never sees inside TLS, so no certificate header exists before the Possessio proxy. This is the strongest layout and the default recommendation. The client IP reaches the proxy only through PROXY protocol v2 (BK-E40); without it, rate limits by IP are blind.

### Layout L2 · L7 load balancer terminates mTLS

```mermaid
flowchart LR
    c["Client"] -- "TLS + client cert" --> lb["L7 load balancer<br/>terminates mTLS,<br/>writes XFCC"]
    lb -- "mTLS LB → proxy<br/>+ XFCC" --> p["Possessio proxy<br/>trusts XFCC only<br/>from the LB's certificate"]
    x["Anyone else"] -. "XFCC forged" .-> p
    p --> g["gate"]
    p -- "context assertion" --> be[("legacy")]
```

The load balancer is now the only party that saw the certificate. The proxy removes any certificate header that does not arrive over a connection authenticated as the load balancer (BK-E11, BK-E41), and refuses XFCC with more than one element (BK-E13). `htu` is checked against the **public** URL, rebuilt from configuration or from the load balancer's forwarded host and port, never from the internal address (BK-S3, BK-E42).

### Layout L3 · multi-tier edge (CDN or WAF → application gateway → API gateway)

```mermaid
flowchart LR
    c["Client"] -- "TLS + client cert" --> e1["Edge / CDN / WAF<br/>terminates mTLS, writes XFCC"]
    e1 -- "mTLS" --> e2["Application gateway<br/>WAF, passes XFCC, DPoP,<br/>Authorization untouched"]
    e2 -- "mTLS" --> e3["API gateway<br/>+ Possessio adapter (plugin)"]
    e3 --> g["gate (profile B or C)"]
    e3 -- "context assertion" --> be[("legacy")]
```

Each hop accepts only the previous hop, by mTLS (preferred) or private network, and every hop removes identity headers it did not write itself (BK-E43). The certificate identity is converted once, at the first hop, into a header; from the API gateway on it becomes the signed context assertion. The CRL must be one the first hop accepts: some TLS stacks (BoringSSL) reject every certificate when the CRL carries an Issuing Distribution Point (BK-A23).

### Layout L4 · third-party CDN or WAF in front (Cloudflare, CloudFront, others)

A CDN or cloud WAF terminates the client's TLS on its own network. The device certificate therefore ends there: the origin never sees it unless the CDN verifies it and forwards the result. Three options, in order of preference:

```mermaid
flowchart LR
    subgraph o1["L4a · mTLS-only host bypasses the CDN"]
        c1["App"] -- "mTLS host (DNS only, not proxied)" --> p1["Possessio proxy<br/>(Envoy, terminates mTLS)"]
        w1["Browser"] -- "web host" --> cdn1["CDN / WAF"] --> p1
    end
    subgraph o2["L4b · CDN verifies the client certificate"]
        c2["App"] -- "mTLS" --> cdn2["CDN with client-cert<br/>verification"]
        cdn2 -- "mTLS origin pull<br/>+ verified cert header" --> p2["Possessio proxy<br/>trusts header only over<br/>the CDN's origin-pull mTLS"]
    end
    subgraph o3["L4c · TCP passthrough at the CDN"]
        c3["App"] -- "TLS + client cert,<br/>end to end" --> cdn3["CDN L4 / TCP proxy"] --> p3["Possessio proxy<br/>terminates mTLS"]
    end
```

- **L4a** (recommended): the host that requires device mTLS is not proxied by the CDN; the web and public hosts stay behind it. WAF inspection of that API host then happens at the Possessio proxy or the organization's own WAF.
- **L4b**: only if the CDN validates client certificates against the device CA uploaded to it, and authenticates to the origin with origin-pull mTLS. The certificate header is trusted only on that mTLS connection, never because the request "came from the CDN's IP ranges", which are shared by every customer of the CDN (BK-E48). Support and header format per vendor are **not verified** and pinned in the compatibility matrix.
- **L4c**: the CDN forwards TCP without terminating TLS (L4 mode), which is layout L1 with the CDN as the balancer. The CDN's WAF does not inspect this traffic.

DPoP works unchanged in every option, because the proof is in an HTTP header and the CDN passes it; only `htu` must use the public URL (BK-E14).

### Rules that hold in every layout

| Concern | Rule | ID |
|---|---|---|
| Replay across instances | `jti`, nonce windows and challenges live in one shared cache with atomic set-if-absent; never per instance. A used `jti` is kept for the longest proof window the configuration accepts (`maxAgeSeconds` up to 300, `skewSeconds` up to 60), not for the current one, so a reload or another instance with a longer window cannot accept it again | BK-E44 |
| Sticky sessions | Not required and not relied on; any instance can serve any request | BK-E45 |
| Health checks | Go to a separate port or path outside mTLS and outside the gate; they never carry identity and never reach the legacy backend through the gate | BK-E46 |
| Clocks | All proxies, gates and the IdP synced by NTP; alarm above 2 s drift, because `iat` windows are seconds | BK-E47 |
| Public URL | One configured public origin per route; forwarded host and port accepted only from the authenticated hop | BK-E42 |
| Client IP | PROXY protocol v2 (L1) or the trusted hop's `X-Forwarded-For` rightmost entry (L2, L3) | BK-E40 |

Threats specific to these layouts are ST-30 to ST-35 in [threat-model.md](threat-model.md#layouts-with-a-load-balancer).

## 9. Adoption scenarios

### 9.1 An existing API with plain bearer tokens

The "doorman" pattern. The API keeps its code; a proxy is placed in front of it.

1. **Insert the proxy in `off` mode.** Traffic flows as before; the gate only parses and records what clients send (version, whether a proof exists).
2. **Ship the SDK in the app** behind a remote flag. New app versions send DPoP proofs and, after enrollment, a client certificate. Old versions keep working.
3. **Switch routes to `monitor`.** The gate validates everything and records the reason it would have refused, without refusing (BK-X2). Bound tokens are already enforced here: a token with `cnf` is never accepted without its proof (BK-X3). So are enrolled users: once a user has enrolled a device, revoked or not, a relaxed mode no longer applies to that user on any route, and a request for that user that does not meet the route's requirement is refused. Routes that do not require a device ask the registry only while they are relaxed, and without an answer the request does not pass; in `enforce` they decide without the registry.
4. **Close the backend.** The backend accepts traffic only from the proxy (mTLS or private network) and reads identity from the context assertion, `Possessio-Context` (BK-X10). The backend verifies it with the verifier library (S-0002). Only if `doctor --probe` shows it cannot, with mTLS on the hop and an explicit, expiring exception confirmed in the wizard, the adapter also writes `X-Possessio-User` and `X-Possessio-Device` (BK-X14).
5. **Switch routes to `enforce`** one by one, when the measured share of valid proofs crosses the gate of the rollout plan. The off switch is moving the route back to `monitor`, which expires on its own (BK-X4).

```mermaid
flowchart LR
    subgraph before["Before"]
        a0["App"] -- "Bearer" --> b0[("API")]
    end
    subgraph after["After"]
        a1["App + SDK"] -- "DPoP + mTLS" --> px["Possessio proxy<br/>off → monitor → enforce"]
        px -- "Possessio-Context (JWS,<br/>verified by the backend)" --> b1[("Same API, only<br/>reachable from the proxy")]
    end
```

### 9.2 A finished web application with cookie sessions

The web app is not changed either. The proxy terminates DBSC in front of it ([web-and-passkey.md §3](web-and-passkey.md#3-dbsc-in-front-of-a-legacy-web-app)).

1. The proxy is configured with the app's login route and the name of its session cookie.
2. When the app's login response sets the session cookie, the proxy adds the DBSC registration header. The browser creates a key (in the TPM when present) and registers it with the proxy.
3. The proxy links the hash of the app's session cookie to the DBSC session and from then on requires the short DBSC cookie, refreshed with a proof from the browser's key, on protected routes. The app's own cookie alone is refused in `enforce` (BK-D30).
4. A stolen session cookie works on another computer only until the short cookie expires (default 10 minutes), and never after a failed refresh.
5. Browsers without DBSC get the "unsupported browser" page in `enforce`, or pass and are counted in `monitor`.

## 10. What a deployment instantiates

The organization's own load balancer, WAF and edge stay in front. The suite adds the parts below; most deployments need only some of them.

```mermaid
flowchart LR
    subgraph theirs["Already there (kept)"]
        lb["Load balancer / WAF / edge<br/>holds the public server certificate key"]
        legacy[("Legacy API or web app")]
        idpx["Existing IdP (optional)"]
    end
    subgraph suite["Instantiated by the suite"]
        px["1 · Possessio proxy<br/>Envoy or nginx + adapter<br/>+ possessio-gate"]
        kc["2 · Optional: Keycloak + possessio-keycloak<br/>(default: passkey in the gate,<br/>token from the existing IdP)"]
        en["3 · possessio-enroll<br/>CSR + attestation"]
        subgraph pki["4 · possessio-pki"]
            dca["Device CA<br/>current + next intermediate"]
            ica["Infrastructure CA<br/>internal hops (edge → proxy)"]
            crl["CRL without IDP, OCSP optional"]
            kms[("HSM / KMS")]
        end
        redis[("5a · Redis<br/>jti, nonce, challenges,<br/>DBSC refresh state")]
        pg[("5b · PostgreSQL<br/>device and session registry, audit")]
        ops["6 · Operations<br/>inventory, alarms 60/30/7,<br/>rotation, logs, metrics"]
        cli["7 · possessio CLI<br/>init, doctor"]
    end
    lb --> px --> legacy
    px --> redis
    px --> pg
    en --> pg
    en --> dca
    dca --> kms
    ica --> kms
    dca --> crl
    crl --> lb
    ica -. "hop certificates" .-> lb
    ica -. "hop certificates" .-> px
    kc --> px
    idpx -. "adapter" .-> px
    ops --> pki
    cli -. "generate, diagnose" .-> suite
```

| Scenario | Minimum set | Why |
|---|---|---|
| Existing API, DPoP only | 1, 5a, 5b, 7 | Gate validates proofs and binds the key; the existing IdP issues `cnf.jkt` or the gate binds by registry |
| Existing API, DPoP + device mTLS | 1, 3, 4, 5a, 5b, 6, 7 | Adds device certificates, enrollment and the CRL the edge checks |
| Finished web app with cookies | 1 (with DBSC), 5a, 5b, 7 | The gate terminates DBSC in front of the app |
| Passwordless login and step-up | 1, 3 | Passkey verified by the gate and bound to `dpop_jkt`; step-up at the gate; no extra service |
| No IdP that can bind DPoP | 1 (default) or add 2 | The gate binds the device on every call; add Keycloak only if the customer wants it to become the IdP or broker the existing one |

Redis holds only state that may be lost (replay windows, challenges). The registry needs durability and an audit trail, so it lives in PostgreSQL (BK-A30..A33).

## 11. Who holds which private key

TLS inspection by a WAF does not require any device key. The edge decrypts with its **own server key**; it verifies the device with **public** material only.

| Key | Generated in | Held by | Never given to |
|---|---|---|---|
| Device DPoP key | Secure Enclave / StrongBox / TPM | The device | Anyone. Not exportable |
| Device mTLS key | Secure Enclave / StrongBox | The device | Anyone. Only the CSR (public key) leaves |
| Public server certificate key (`api.example.com`) | The organization's HSM or edge | Load balancer / WAF / edge that terminates client TLS (decrypts for inspection) | The device CA, the gate |
| Device CA intermediate keys | HSM / KMS | `possessio-pki` (and `possessio-crl` through the same HSM) | The edge, the gate, the enrollment service |
| Infrastructure CA keys | HSM / KMS, separate from the device CA | `possessio-pki` | Devices; never trusted for client authentication from the internet |
| Hop certificate keys (edge → proxy, proxy → backend) | Each hop | Each hop | Other hops |
| Gate assertion key, edge assertion key | KMS | Gate / edge signer | Backends (they get the public JWKS) |

The edge receives only: the device CA **chain** (public), the CRL (public, signed), and its own server and hop keys. Devices receive only: the edge's public server certificate pins and their own certificate. The device CA and the infrastructure CA are separate so that a certificate for an internal hop can never authenticate as a device, and a device certificate can never authenticate as a hop (BK-A26).
