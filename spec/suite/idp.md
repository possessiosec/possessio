# Identity provider integration

**English** · [Português (Brasil)](idp.pt-BR.md)

> Draft 0.2.0 · 2026-11-28 · wire formats added (BK-I14, I24, I25, I43..I45). Decision: [S-0004](adr/S-0004-idp-extensions-minimal.md). Evidence marks follow the project rule: **confirmed** (source or test), **probable**, **not verified**.

> **Optional.** The default deployment runs no Keycloak: the gate verifies the passkey, `possessio-enroll` registers the device, the token comes from the customer's IdP and the gate binds the device on every call ([S-0018](adr/S-0018-reonboard.md) variant 1A, §4 below). This document applies when the deployment chooses Keycloak (`install.sh apply --idp keycloak`).

## 1. Why

The identity provider issues the token that the gate checks, so it must issue it bound to the device key (`cnf.jkt`) and must know which certificate presented itself at `/token`. Off-the-shelf IdPs get parts of this wrong in ways found in the lab:

- Keycloak 26.4 does not read Envoy's XFCC; it reads the certificate from `x-ssl-client-cert` and `ssl-client-verify` through its nginx lookup provider (**confirmed**, lab test).
- An IdP reachable by any path other than the edge issues a certificate-bound token for a certificate injected in that header (**confirmed**, lab offensive test).
- Keycloak does not put `cnf.jkt` and `cnf.x5t#S256` in the same token, and its certificate binding is all-or-nothing per client (**confirmed**, lab test).

The extensions fix the first two by changing **where** the certificate comes from and bind the device on the server instead of relying on the third.

## 2. `possessio-keycloak` (`BK-I`)

One JAR, deployed in `providers/`, each feature enabled separately. Targets Keycloak 26.x; each release lists the tested Keycloak versions.

### Certificate from a signed edge assertion

| ID | Rule |
|---|---|
| BK-I10 | An `X509ClientCertificateLookup` provider named `possessio` reads the client certificate from a `Possessio-Edge-Cert` header holding a JWS signed by the edge (or the gate) with `x5t#S256`, the leaf certificate, `iat`, `exp` ≤ 30 s and the request id. |
| BK-I11 | The provider verifies the signature against a configured JWKS, the expiry, the hash of the certificate against `x5t#S256`, and rejects reuse of the request id. Any failure means "no certificate", never "certificate accepted". |
| BK-I12 | Raw headers such as `x-ssl-client-cert`, `ssl-client-cert` or XFCC are ignored by this provider even when present. |
| BK-I13 | The Keycloak endpoints are still reachable only through the edge (network rule); the signed assertion is a second layer, not a replacement. |
| BK-I14 | Assertion format: compact JWS, header `alg` `ES256`, `typ` `possessio-edge-cert+jwt`, `kid`, no `crit`; claims `x5c` (array with exactly the leaf, standard base64 DER), `x5t#S256` (base64url SHA-256 of that DER), `iat`, `exp` (`exp - iat` ≤ 30 s, clock skew ≤ 5 s), `rid` (request id, single use within the assertion lifetime, cluster-wide), and `iss` when the deployment configures one. The verified result is kept for the rest of the request, so a second lookup in the same request does not count as reuse. |

### Device binding on `/token`

| ID | Rule |
|---|---|
| BK-I20 | A client policy executor `possessio-device-binding` runs on the token endpoint for configured clients: it requires a DPoP proof (Keycloak's own DPoP support, **probable** GA in 26.x, to be pinned in the compatibility matrix) and asks the gate whether the proof's `jkt` belongs to an active device of the user. |
| BK-I21 | Outcomes: registered → token issued with `cnf.jkt`; unregistered and enrollment allowed for this client → token issued with a restricted scope (`enroll` only); revoked → refused. The executor never issues a full-scope token for an unknown key. |
| BK-I22 | When a signed certificate assertion is present (BK-I10), the executor sends its `x5t#S256` too, and the gate records `device_id ↔ jkt` for that `sub` (BK-A31). |
| BK-I23 | The client uses no Keycloak certificate binding (`tls_client_certificate_bound_access_tokens` off): binding is to the device through the registry, and `cnf.x5t#S256` is not required. |
| BK-I24 | Binding call: `POST /v1/device-binding` on the gate's internal listener, JSON body `{"sub", "jkt", "client_id", "x5t#S256"?}`, authenticated by mTLS or by a signed body (BK-I43). The answer is HTTP 200 with `{"status": "registered" \| "unregistered" \| "revoked" \| "mismatch", "device_id"?}`; `mismatch` means the key or certificate belongs to another user or another device. Any other status, body, timeout or connection error is "unavailable" and the token is refused (BK-I50). The call is also the binding observation of BK-A30. |
| BK-I25 | The enrollment-only scope is applied by a protocol mapper `possessio-binding-scope` attached to the same clients: it replaces the access token `scope` by the enrollment scope (default `enroll`) unless the executor recorded "registered" for this request, so a grant the executor did not see never yields a full-scope token. On refresh the executor runs again, so a device enrolled since login gets the full scope on its next refresh. The mapper records the `jkt` on the user session for BK-I41. |

### Passkey bound to the session key

| ID | Rule |
|---|---|
| BK-I30 | A browser-flow authenticator `possessio-passkey` wraps Keycloak's WebAuthn passwordless authenticator (it does not reimplement it): it allows the passkey step only when the authorization request carried `dpop_jkt`, and stores that `jkt` with the authentication session. |
| BK-I31 | The authorization code issued after a passkey step can only be redeemed with a DPoP proof of the same `jkt`; mismatch is refused. |
| BK-I32 | Registering a new passkey requires an authenticated session bound to a registered device plus step-up (`BK-W20`); the authenticator raises a user event and a notification hook on registration. |
| BK-I33 | The token records the passkey step in `amr` (values agreed per deployment) so the gate can require it per route. |

### Revocation events

| ID | Rule |
|---|---|
| BK-I40 | An event listener forwards logout, user disabled, credential removed and password change to the registry webhook, signed and retried with backoff; delivery failure raises an alarm. |
| BK-I41 | A realm resource `possessio-events` receives "device revoked" from the registry and revokes the user's sessions and refresh tokens bound to that `jkt`. |
| BK-I42 | Webhooks in both directions are authenticated by mTLS or a signed body with a rotating key; neither accepts unauthenticated calls. |
| BK-I43 | Signed body: header `Possessio-Signature: t=<unix seconds>,kid=<key id>,v1=<base64url HMAC-SHA256(key, t + "." + body)>`, keys of at least 32 bytes, the current and the previous key accepted during a rotation, `t` within 300 s of the receiver's clock. Comparison is constant time. |
| BK-I44 | Outgoing events are JSON `{"event", "event_id", "realm", "sub", "at"}` with `event` one of `logout`, `user_disabled`, `user_deleted`, `credential_removed`, `password_changed`; they carry no token, password, credential data or personal data. Delivery is asynchronous (off the login path), retried with exponential backoff, and after the last attempt raises an alarm (`possessio.alarm=webhook_delivery_failed`). |
| BK-I45 | `POST /realms/{realm}/possessio-events/device-revoked` takes `{"event": "device_revoked", "event_id", "sub", "jkt", "device_id"}`, signed (BK-I43); an `event_id` seen before is acknowledged and not applied twice. It ends the user sessions (online and offline) whose recorded `jkt` matches, which invalidates their refresh tokens, and answers `{"revoked_sessions": n}`. An unsigned, badly signed, stale or malformed call is refused with 401 or 400 and changes nothing. |

### Constraints

| ID | Rule |
|---|---|
| BK-I50 | The extensions add no dependency to Keycloak beyond `possessio-server` and run no network call on the login hot path other than the gate binding check (BK-I20), with a 500 ms timeout that fails closed. |
| BK-I51 | Enrollment (attestation, CSR, issuance) is not inside Keycloak. A Keycloak-hosted enrollment facade is possible later only with its own ADR. |

## 3. Acceptance criteria

1. A forged `x-ssl-client-cert` sent to Keycloak never produces a certificate-bound token; only a valid `Possessio-Edge-Cert` does (BK-I10..I13).
2. `/token` with a DPoP key that is not registered returns an `enroll`-only token or a refusal, never a full token (BK-I21).
3. A code obtained after a passkey step cannot be redeemed with another key (BK-I31).
4. Revoking a device in the registry ends its Keycloak sessions within the webhook retry window (BK-I41).

## 4. Other identity providers

Later adapters, after Keycloak. What each can carry is not verified yet; the table is the investigation plan, not a promise.

| Capability | Auth0 | Okta | Microsoft Entra ID |
|---|---|---|---|
| DPoP-bound access tokens | **probable** (DPoP support announced) | **probable** (DPoP for custom authorization servers) | **not verified** |
| Hook on `/token` to check device binding | Actions (**probable**) | Token inline hook (**probable**) | Custom claims provider / authentication extensions (**not verified**) |
| Passkey bound to `dpop_jkt` | **not verified** | **not verified** | **not verified** |
| Certificate from signed edge assertion | Not applicable (hosted; mTLS at the vendor edge) | Same | Same |

Where the hosted IdP cannot bind the device at `/token`, the gate still binds it on every API call (BK-S5), and the enrollment-only scope is enforced by the gate instead of the IdP.
