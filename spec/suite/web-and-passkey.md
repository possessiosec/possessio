# Passkey and DBSC in the suite

**English** · [Português (Brasil)](web-and-passkey.pt-BR.md)

> Draft 0.1.0 · 2026-11-27 · design only. Decision: [S-0009](adr/S-0009-dbsc-terminated-at-gate.md). The `possessio-passkey` and `possessio-dbsc` modules are specified in [../passkey-and-dbsc.md](../passkey-and-dbsc.md) (`BK-W1..W9`, `BK-D1..D9`); this page fixes only how the suite deploys them in front of systems that have neither.

## 1. Roles

A passkey proves **the user**. It is usually synced through the user's cloud account and works on any device of that account, so it never proves **the device**. Possessio's DPoP and mTLS keys prove the device. DBSC does for a browser what DPoP does for an app: it binds a web session to a key the browser keeps on the device. The suite keeps the three separate and links them on the server.

| Question | Answered by | Never by |
|---|---|---|
| Who is the user? | Passkey (via the IdP's WebAuthn) | Device key |
| Which device is this? | DPoP key + registry; client certificate | Passkey |
| Is this browser session still on the computer that logged in? | DBSC key | Session cookie |

## 2. Passkey (`BK-W`)

| ID | Rule |
|---|---|
| BK-W10 | Login with a passkey goes through the system browser with PKCE and `dpop_jkt`; the code is redeemed only with a proof of that key (BK-I30, BK-I31). |
| BK-W11 | A passkey login that ends on a device not registered for that user only reaches the enrollment scope (BK-I21) and then enrollment with step-up (BK-A15). |
| BK-W12 | Step-up for a sensitive operation: the gate answers `401` with `error="insufficient_user_authentication"` (RFC 9470) and a challenge bound to the session `jkt` and to a hash of the operation's fields; the assertion must come with a proof of the same key, for the same operation, once, with user verification. |
| BK-W13 | The list of operations that need step-up is gate configuration per route, never decided by the client. |
| BK-W14 | Quarantine: a passkey registered less than the quarantine period ago (deployment setting), used on a device not registered for the user, gives a reduced level until the period ends or the user confirms on another registered device or channel. Once the device is registered, or the passkey is older than the period, the level is full. |
| BK-W20 | Registering a new passkey requires a session bound to a registered device plus a step-up issued and accepted for the operation "register a passkey for this user from this device" (a step-up approved for any other operation does not count, ST-14), and notifies every other device and channel of the user. |
| BK-W21 | Backup flags (`BE`, `BS`), AAGUID and credential age are risk signals passed to the deployment's risk engine; missing attestation is not a refusal by itself and never a device proof. |
| BK-W22 | Losing a device revokes the device, not the passkey; removing a passkey does not revoke devices. |
| BK-W30 | Legacy API with step-up: the backend does not change. It declares which routes and which body fields form the operation; the gate computes the hash and enforces the step-up before forwarding. |

## 3. DBSC in front of a legacy web app

The web app keeps issuing its own session cookie. The gate terminates DBSC in front of it and ties the two together.

| ID | Rule |
|---|---|
| BK-D10 | The gate is configured with the app's login route(s), the name of its session cookie and the protected paths. |
| BK-D11 | When a response from a login route sets the session cookie, the gate adds the DBSC registration header with a challenge and the accepted algorithms. |
| BK-D12 | On registration, the gate stores `hash(app session cookie) ↔ DBSC session id ↔ key thumbprint ↔ sub` in the registry's session table, and sets the short DBSC cookie (`__Host-`, `Secure`, `HttpOnly`, default 10 min). |
| BK-D20 | On every request to a protected path in `enforce`, the gate requires a valid short cookie of a session linked to the app cookie presented; otherwise it answers with the DBSC refresh challenge, never forwarding the request. |
| BK-D21 | Refresh is verified against the **registered** key, never against a key sent in the request. |
| BK-D22 | The first binding wins: registering a DBSC key for an app cookie that already has an active (not revoked, not expired) DBSC session is refused with `ALREADY_BOUND`, so a second registration offer obtained with a stolen cookie never replaces the victim's key (ST-16, ST-492). After logout or expiry a new login may bind again. The check and the write are one conditional insert of the session store, so the rule also holds for several gates sharing one store. |
| BK-D30 | The app's own session cookie alone never authorizes a protected path in `enforce`, and once a session was bound it never authorizes it in `monitor` either (BK-X3). |
| BK-D31 | When the app clears its cookie (logout) the gate revokes the linked DBSC session; the app may also call the gate's revoke endpoint. |
| BK-D40 | Browsers without DBSC are detected by behavior (no registration within a window after login, default 10 s), not by `User-Agent`. In `enforce` they get an "unsupported browser" page or `403 {"error":"unsupported_browser"}` and no full session; in `monitor` they pass and are counted. |
| BK-D41 | The DBSC wire format follows the draft version pinned in the compatibility matrix; header and field names are **not verified** against the current draft until that version is pinned. |
| BK-D42 | Algorithms: ES256, and RS256 with RSA ≥ 2048 bits only in this module (browsers and TPMs commonly use RSA). Never `none` or HMAC. |

```mermaid
sequenceDiagram
    participant B as Browser
    participant G as possessio-gate
    participant W as Legacy web app
    B->>G: POST /login (credentials)
    G->>W: forward
    W-->>G: 302 + Set-Cookie: app_session
    G-->>B: 302 + Set-Cookie: app_session + DBSC registration header (challenge)
    B->>G: POST /.possessio/dbsc/register (JWT signed by new browser key)
    G->>G: verify, store hash(app_session) ↔ session ↔ key
    G-->>B: 200 + Set-Cookie: __Host-psc (10 min)
    B->>G: GET /account (app_session + __Host-psc)
    G->>W: forward + Possessio-Context
    Note over B,G: 10 min later
    B->>G: GET /account (app_session, short cookie expired)
    G-->>B: 401 + DBSC refresh challenge
    B->>G: POST /.possessio/dbsc/refresh (JWT, registered key)
    G-->>B: 200 + new __Host-psc
```

## 4. Acceptance criteria

1. A passkey login whose code is redeemed with another DPoP key is refused (BK-W10).
2. A step-up assertion reused for another operation or another key is refused (BK-W12).
3. The legacy web app's session cookie copied to another computer stops working when the short cookie expires and cannot be refreshed there (BK-D20, BK-D21).
4. In `monitor`, a never-bound session passes and is counted; a bound session without its short cookie is challenged (BK-D30, BK-D40).
5. Logout in the app revokes the DBSC session (BK-D31).
