# Concepts

**English** · [Português (Brasil)](pt-BR/concepts.md) · [Español](es/concepts.md) · [简体中文](zh-Hans/concepts.md)

## The problem: bearer tokens work for whoever holds them

A plain OAuth access token is a bearer token. Anyone who obtains it, from a log, a proxy, a backup, malware on the device or a compromised intermediary, can replay it from any machine until it expires. Refresh tokens make the window longer.

Sender-constrained tokens close that gap. The authorization server records, inside the token, which key the legitimate client holds. The resource server then refuses the token unless the request also proves possession of that key. A stolen token is useless on another device or with `curl`.

Possessio implements the two standardized ways of doing this, and lets you enable each one independently.

## Layer 1: DPoP (RFC 9449)

The device holds an EC P-256 key pair, generated in hardware when available (Secure Enclave on Apple platforms, StrongBox or TEE on Android). The private key cannot be exported.

For **every HTTP request**, the client signs a short JWT, the *DPoP proof*, and sends it in the `DPoP` header:

```text
Header  {"alg":"ES256","jwk":{"crv":"P-256","kty":"EC","x":"…","y":"…"},"typ":"dpop+jwt"}
Claims  {"ath":"…","htm":"GET","htu":"https://api.example.com/v1/accounts","iat":1764220800,"jti":"…","nonce":"…"}
```

| Claim | Meaning |
|---|---|
| `jti` | Unique ID, fresh for every send, including retries |
| `htm` | HTTP method, upper case |
| `htu` | Target URL without query or fragment, normalized (see below) |
| `iat` | Issue time in seconds, corrected by the server clock |
| `ath` | `base64url(SHA-256(access token))`, present when a token is sent |
| `nonce` | Last `DPoP-Nonce` the server sent for this origin, if any |

The **JWK thumbprint** (`jkt`, [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638)) is `base64url(SHA-256)` of the canonical public key JSON. When the client requests a token with a proof, the authorization server puts `cnf.jkt` in the token. From then on:

- requests send `Authorization: DPoP <token>` (not `Bearer`) plus a new proof;
- the resource server verifies the proof signature, that `htm`/`htu` match the request, that `iat` is recent, that `jti` was not seen before, that `ath` matches the token, and that the proof key's `jkt` equals the token's `cnf.jkt`.

DPoP is pure HTTP. It passes through load balancers, WAFs and API gateways unchanged, which makes it the cheapest layer to deploy.

### `htu` normalization

Client and server must compute the same `htu` or every request fails. Possessio applies one rule everywhere (spec rule `BK-P5`): lower-case scheme and host, default port removed (443 for https, 80 for http), path exactly as sent (no decoding, no slash merging), empty path becomes `/`, no query, no fragment.

The server must compare against the **public** URL the client used, not the internal URL after proxies rewrote it. See [Server requirements](server-requirements.md#2-resource-server-or-gateway).

### Nonces

A server can require a server-chosen nonce in proofs, which bounds how long a pre-computed proof stays useful. The server replies `401` with `WWW-Authenticate: DPoP error="use_dpop_nonce"` (or `400 {"error":"use_dpop_nonce"}` at the token endpoint) and a `DPoP-Nonce` header. The client stores the nonce per origin (scheme + host + port) and retries once with a new proof. Possessio does this automatically and updates the stored nonce from any response that carries `DPoP-Nonce`.

### Clock correction

Device clocks are often wrong. Possessio reads the `Date` header of every response and keeps an offset, so `iat` is computed in server time. If the server rejects a proof with `invalid_dpop_proof` and the `Date` header moved the offset by at least the threshold (5 seconds by default), the client retries once.

## Layer 2: certificate-bound tokens over mTLS (RFC 8705)

The device holds a second key pair, also in hardware, and a short-lived X.509 certificate issued by your device CA. The certificate is presented as the client certificate in the TLS handshake.

The recommended way to tie the device to the session is on the server: a device registry records the device certificate and the registered DPoP `jkt` values, and the resource server checks both on every request (`DeviceBinding.check`). Optionally, when the token is issued over a mutually authenticated connection, the authorization server can also record `cnf.x5t#S256 = base64url(SHA-256(certificate DER))` in the token, and the resource server compares it with the certificate seen in the handshake.

mTLS adds things DPoP alone cannot: the edge can refuse unknown devices before any HTTP is parsed, and revoking a certificate cuts a device off at the TLS layer. It also needs much more infrastructure: a PKI, an enrollment service and an edge that terminates and forwards client certificates. See [Server requirements](server-requirements.md).

## Independent layers, one API

| DPoP | mTLS | On the wire | Token carries |
|---|---|---|---|
| off | off | `Authorization: Bearer` (legacy mode) | nothing |
| on | off | `Authorization: DPoP` + `DPoP` header | `cnf.jkt` |
| off | on | `Authorization: Bearer` + client certificate | `cnf.x5t#S256` |
| on | on | both | `cnf.jkt`; optionally `cnf.x5t#S256` too. Device binding through the server-side registry (recommended) |

**Recommended default:** DPoP mandatory, device binding in the server-side registry by the registered `jkt`, and `cnf.x5t#S256` as an optional extra layer. See [Server requirements](server-requirements.md#recommended-pattern-dpop-mandatory-device-binding-on-the-server).

The same client object is configured with an optional DPoP section and an optional mTLS section. You can ship DPoP first and add mTLS later without changing call sites. See [Rollout](rollout.md).

## What each layer proves

DPoP proves possession of a key. It does not prove that the app is genuine, that the user is present or that the user meant this operation. Each of those has its own mechanism:

| Question | Answered by | What it does not answer |
|---|---|---|
| **Possession**: is the request made with the key of the registered device? | The DPoP proof (and the device certificate over mTLS) bound to the token and to the device registry | Whether the device is controlled by an attacker |
| **Integrity**: is it the genuine app on a genuine device? | Platform attestation at enrollment (App Attest, Android Key Attestation and Play Integrity), verified by the server. The attestation key is not the DPoP key | What the app does after enrollment |
| **Presence**: is the user there now? | A passkey with user verification (step-up) | Whether the user read what they approved |
| **Intent**: is this the operation the user approved? | A step-up bound to the operation hash (method, path and the declared fields), computed by the server from the request it is about to run | Fields left out of the operation hash |

**The body is not signed by DPoP.** The proof covers method, URL, time, a unique id and the hash of the access token, not the request body. On routes where the body carries the decision (amount, destination account, new phone number), declare those fields in the operation hash so the step-up covers them ([passkey-and-dbsc.md](../spec/passkey-and-dbsc.md), BK-W4, BK-W9). A signature over the whole message (HTTP Message Signatures, RFC 9421, with Content-Digest, RFC 9530) is not part of Possessio today.

**A compromised app is a signing oracle.** On a rooted or jailbroken device, or with an instrumented app, the attacker cannot copy a hardware key but can ask it to sign. Possession then proves the device, not the person or the intent. That is why sensitive operations need the step-up above, and why attestation is checked at enrollment.

## Keys and their lifecycles

| Key | Created | Destroyed | Stored |
|---|---|---|---|
| DPoP key | At the start of every login | At logout, or when a new login starts | Secure Enclave, or StrongBox/TEE |
| mTLS key | For every certificate generation (enrollment and each renewal) | After the next generation is installed, on revocation, or on user change | Secure Enclave, or StrongBox/TEE |

The two keys are never shared (`BK-K4`). Keys do not require user authentication per use (`BK-K3`): biometrics belong to the app's login flow, not to every signature.

Every key reports where it actually lives through `KeyProtection` (`secureEnclave`/`software` on Apple, `STRONGBOX`/`TRUSTED_ENVIRONMENT`/`SOFTWARE` on Android). Send it to telemetry and decide what to do with devices that only have software keys.

## What a request looks like

```mermaid
sequenceDiagram
    participant App
    participant Lib as Possessio
    participant Edge as Edge (TLS)
    participant API as Resource server
    App->>Lib: data(for: request, accessToken)
    Lib->>Lib: proof = sign(htm, htu, iat, jti, ath, nonce)
    Lib->>Edge: TLS handshake (client certificate, if mTLS)
    Lib->>Edge: Authorization: DPoP token, DPoP: proof
    Edge->>API: request + forwarded client certificate
    API->>API: validate proof, check cnf.jkt and the device registry (and cnf.x5t#S256 if present)
    API-->>Lib: 401 use_dpop_nonce + DPoP-Nonce (sometimes)
    Lib->>Lib: store nonce, new proof (one retry at most)
    Lib->>Edge: retry
    API-->>Lib: 200
    Lib-->>App: (data, response)
```

## What the library guarantees on the client

- Every send, including a retry, gets a new proof and `jti` (`BK-C1`).
- At most one automatic retry per call, only for `use_dpop_nonce` or a clock correction (`BK-C3`).
- `invalid_token` is never retried by the library; refreshing tokens is the app's job (`BK-C4`).
- Redirects are not followed when DPoP is on, because the proof was signed for the original URL (`BK-C5`).
- Non-replayable bodies (streams, one-shot bodies) disable the retry (`BK-C6`).
- A `DPoP` header set by the caller is always replaced (`BK-C7`).
- The mTLS identity is read on every handshake, so a renewed certificate is used after `resetConnections()` (`BK-M1`).

## What stays with the app and the server

- Login, token storage and refresh. Use single-flight refresh on `invalid_token`.
- App and device attestation (App Attest, Play Integrity, Android Key Attestation). The library hands you the attestation chain and the CSR; verifying them is the server's job.
- The device PKI and certificate issuance.
- A distributed replay cache in production.

## Glossary

| Term | Meaning |
|---|---|
| Proof | The signed `dpop+jwt` sent in the `DPoP` header |
| `jkt` | JWK SHA-256 thumbprint of the DPoP public key |
| `cnf` | Confirmation claim in the token that names the bound key or certificate |
| `x5t#S256` | SHA-256 thumbprint of the client certificate, base64url |
| `ath` | Hash of the access token, binding the proof to one token |
| XFCC | `x-forwarded-client-cert`, a header many edges use to forward the client certificate |
| Generation | One mTLS key and certificate pair; renewal creates a new generation |
| Anti-downgrade | A bound token never passes as a plain bearer token |
