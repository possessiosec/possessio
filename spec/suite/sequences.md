# Sequences

**English** · [Português (Brasil)](sequences.pt-BR.md)

> Draft 0.1.0 · 2026-11-27 · design document; which components have code is in [docs/roadmap.md](../../docs/roadmap.md). Each sequence names the rules it exercises.

## S1. Adopting an existing API: off → monitor → enforce

```mermaid
sequenceDiagram
    autonumber
    participant Op as Operator
    participant CLI as possessio CLI
    participant Cfg as Config / flags
    participant G as gate
    participant T as Telemetry
    Op->>CLI: init --adopt https://api.example.com --layout l1
    CLI->>Cfg: route /v1/** mode=monitor, owner, expiry=+14d
    Note over G: monitor: every check runs, nothing is refused<br/>except bound tokens without proof (BK-X3)
    G->>T: would-deny reasons per route and app version
    Op->>CLI: doctor --probe
    CLI-->>Op: backend unreachable except from proxy? XFCC stripped? CRL ok?
    Op->>Cfg: when valid-proof share ≥ gate: /v1/accounts mode=enforce
    Cfg->>G: signed config, cache ≤ 60 s (BK-X6)
    Note over Cfg,G: monitor expiry reached → enforce + alarm (BK-X4)
```

## S2. Request through the gate to a legacy backend (DPoP + device + mTLS)

```mermaid
sequenceDiagram
    autonumber
    participant A as App (SDK)
    participant E as Envoy (TLS, mTLS)
    participant G as gate
    participant R as Redis
    participant Reg as Registry (cache ≤ 60 s)
    participant B as Legacy backend
    A->>E: GET /v1/accounts<br/>Authorization: DPoP <token>, DPoP: <proof>, client cert
    E->>E: handshake, CRL check, strip client XFCC/Possessio-*
    E->>G: ext_authz check (XFCC from handshake)
    G->>G: route policy → proof → token (JWKS) → cert hash
    G->>Reg: is jkt + cert active for sub?
    Reg-->>G: device D1 active
    G->>R: SETNX jti (after every check)
    R-->>G: new
    G-->>E: allow + Possessio-Context (JWS, exp 30 s)
    E->>B: GET /v1/accounts + Possessio-Context (plain headers only as an expiring exception)
    B->>B: verify assertion (htm, htu, exp, jti) with the verifier library
    B-->>A: 200
```

## S3. Passkey login bound to the device key, first enrollment

```mermaid
sequenceDiagram
    autonumber
    participant A as App (SDK)
    participant Br as System browser
    participant K as Keycloak + possessio-keycloak
    participant G as gate
    participant En as possessio-enroll
    participant CA as CA (step-ca)
    A->>A: new DPoP key for the session
    A->>Br: /authorize?…&code_challenge&dpop_jkt=J
    Br->>K: passkey ceremony (WebAuthn by Keycloak)
    K->>K: store J with the auth session (BK-I30)
    K-->>A: code (via redirect)
    A->>K: /token + DPoP proof (key J)
    K->>K: proof jkt == J? (BK-I31)
    K->>G: device-binding: is J registered for sub? (BK-I20)
    G-->>K: unknown device
    K-->>A: token cnf.jkt=J, scope=enroll (BK-I21)
    A->>En: challenge (DPoP J)
    En-->>A: challenge C
    A->>A: hardware key for mTLS, CSR, attestation over C
    A->>En: CSR + attestation + DPoP J
    En->>En: verify attestation, step-up if user ever had a device (BK-A15)
    En->>CA: sign CSR (provisioner only for enroll)
    CA-->>En: certificate (device_id only)
    En->>En: write registry: device, sub, jkt J, serial (BK-A30)
    En-->>A: certificate
    A->>K: /token refresh with mTLS + DPoP → full scope
```

## S4. Step-up with a passkey for one operation

```mermaid
sequenceDiagram
    autonumber
    participant A as App
    participant G as gate
    participant W as WebAuthn verifier (IdP)
    participant B as Legacy backend
    A->>G: POST /v1/transfers {amount, to} + DPoP
    G->>G: route requires step-up; h = SHA-256(canonical fields)
    G-->>A: 401 insufficient_user_authentication + challenge(jkt, h)
    A->>A: app shows the operation, then passkey (UV required)
    A->>G: POST /v1/transfers {amount, to} + assertion + DPoP (same key)
    G->>W: verify assertion
    W-->>G: valid, credential of sub, UV=1
    G->>G: challenge unused, jkt same, h recomputed same (BK-W12)
    G->>B: POST /v1/transfers + Possessio-Context (amr includes passkey step)
    B-->>A: 201
```

## S5. Device revocation propagation

```mermaid
sequenceDiagram
    autonumber
    participant U as User / fraud team
    participant En as possessio-enroll
    participant Reg as Registry
    participant CA as CA
    participant K as Keycloak
    participant G as gate
    participant E as Edge
    U->>En: revoke device D1
    En->>Reg: state=revoked (audited)
    En->>CA: revoke serial
    CA->>E: CRL (≤ 1 h, no IDP)
    Reg->>K: webhook device revoked
    K->>K: end sessions, refresh tokens bound to jkt (BK-I41)
    Note over G: registry cache ≤ 60 s → D1 refused on DPoP binding<br/>before the CRL reaches the edge (BK-A40)
```

## S6. DBSC in front of a legacy web app

See [web-and-passkey.md §3](web-and-passkey.md#3-dbsc-in-front-of-a-legacy-web-app).

## S7. Rotating the device intermediate

```mermaid
sequenceDiagram
    autonumber
    participant Op as Operator
    participant CA as CA
    participant E as Edges and gates
    participant Inv as Inventory
    Inv-->>Op: intermediate I1 expires in 60 days
    Op->>CA: create I2 (key in HSM)
    Op->>E: trust {I1, I2}
    Note over E: wait one certificate lifetime (30 d)
    Op->>CA: issue from I2
    Note over E: I1 certificates renew to I2 over 30 d
    Op->>E: remove I1 after its last certificate expires
```

## S8. `possessio doctor --probe`

```mermaid
sequenceDiagram
    autonumber
    participant D as doctor
    participant E as Edge / proxy
    participant B as Backend (direct)
    D->>E: GET / with forged XFCC + Possessio-Context (marked Possessio-Doctor)
    E-->>D: refused or stripped (check echo endpoint in lab)
    D->>E: Bearer <cnf.jkt lab token>
    E-->>D: 401 (anti-downgrade)
    D->>B: connect directly
    B--xD: no route (expected)
    D->>E: Host: unknown.example
    E-->>D: refused
    D-->>D: report + exit code
```
