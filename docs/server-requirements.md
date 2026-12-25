# Server requirements

**English** · [Português (Brasil)](pt-BR/server-requirements.md) · [Español](es/server-requirements.md) · [简体中文](zh-Hans/server-requirements.md)

Inside the app, Possessio is self-contained: it creates and stores keys, builds proofs, handles nonces and the clock, and performs the mTLS handshake. What it cannot do is decide whether a token is bound, issue certificates or check them at the edge. This page lists what your backend must provide.

| Component | DPoP only | DPoP + mTLS |
|---|---|---|
| [1. Authorization server (IdP)](#1-authorization-server-idp) | Required | Required |
| [2. Resource server or gateway](#2-resource-server-or-gateway) | Required | Required |
| [3. Device PKI](#3-device-pki) | | Required |
| [4. Enrollment service](#4-enrollment-service) | | Required |
| [5. Edge and TLS termination](#5-edge-and-tls-termination) | Pass headers through | Required |

## 1. Authorization server (IdP)

### For DPoP

- **Supports RFC 9449 at the token endpoint**: accepts a `DPoP` header on `authorization_code`, `refresh_token` and any other grant your apps use, validates the proof (same rules as [§2](#2-resource-server-or-gateway)), and returns `token_type: DPoP`.
- **Binds the access token**: `cnf.jkt` in JWT access tokens, or in the introspection response for opaque tokens.
- **Binds the refresh token** for public clients (mobile apps are public clients). RFC 9449 §5 requires it: a refresh must carry a proof from the same key. Without this, a stolen refresh token mints fresh tokens for the attacker's key.
- **Binds the authorization code** when possible, through `dpop_jkt` in the authorization or PAR request. The app gets the value from `publicJWK.thumbprint` (Swift) or `publicJwk.thumbprint()` (Kotlin).
- **Answers errors in the format the client understands**: `400 {"error":"invalid_dpop_proof"}` or `{"error":"use_dpop_nonce"}` with a `DPoP-Nonce` header.
- **Can require DPoP per client**, so that a client registered as DPoP cannot obtain unbound tokens. Without this, the anti-downgrade rule at the resource server is the only barrier.
- Sends a `Date` header (almost every server does). The clients use it to correct their clock.

### For mTLS

- **Optionally supports RFC 8705 certificate-bound tokens** (`tls_client_certificate_bound_access_tokens`), writing `cnf.x5t#S256` from the client certificate of the token request. Not required for the recommended pattern below, where the device binding lives in the server-side registry.
- **Knows the client certificate even when it does not terminate TLS.** In most deployments the edge terminates TLS, so the IdP must read the certificate from a header set by the trusted edge, and only from it. Check the header formats your IdP accepts (XFCC, PEM, URL-encoded PEM, base64 DER) and configure the edge to match.
- **Accepts the device certificate for client authentication or only for binding.** Mobile apps usually keep `none` (PKCE) as client authentication and use the certificate only for binding; check that your IdP allows that combination.

### Recommended pattern: DPoP mandatory, device binding on the server

The recommended default is:

- **DPoP mandatory** for the app's clients: every token carries `cnf.jkt`, and anti-downgrade (`BK-S1`) applies in every phase;
- **device binding on the server**: a device registry (device id, user, registered DPoP `jkt` values, and the certificate when the device uses mTLS) written only by the enrollment service. The gateway or API checks that the proof's `jkt` is registered for an active device of the token's subject (`DeviceBinding.check` in `possessio-server`, `BK-S5`), with a short cache invalidated on revocation and fail-closed behavior when the registry is unreachable;
- **`cnf.x5t#S256` in the token is optional**, an extra layer. Add it when your IdP can write `cnf.jkt` and `cnf.x5t#S256` into the same token. Anti-downgrade still applies to it: once a token carries `cnf.x5t#S256`, it never passes without the matching certificate.

This pattern works with any IdP that supports RFC 9449, keeps revocation immediate (the registry is checked on every request), and does not depend on RFC 8705 support or on how the IdP reads the client certificate behind the edge. What it does not give you is a token bound inside itself to one specific certificate; with mTLS on, `DeviceBinding.check` still requires the presented certificate to be the registered one. Write the decision down: it is part of your threat model.

## 2. Resource server or gateway

Validation can live in each API, in an API gateway plugin or in a sidecar. `possessio-server` covers it in the gate (Go) and in the JVM integration library; other stacks must implement the same rules ([`spec/README.md` §6](../spec/README.md#6-server-validation)) and test against the shared vectors.

Requirements:

1. **Validate the proof** on every request that uses the `DPoP` scheme or carries a DPoP-bound token: signature, `typ`, `alg`, `htm`, `htu`, `iat`, `jti`, `ath`, `jkt`.
2. **Enforce anti-downgrade** in every rollout phase (`BK-S1`): a token with `cnf.jkt` never passes as `Bearer`, and a token with `cnf.x5t#S256` never passes without the matching certificate.
   With the recommended pattern, also **check the device registry** on every request (`BK-S5`): the proof's `jkt` registered for an active device of the token's subject, and, when a client certificate arrives, that it is the registered one.
3. **Use the public `htu`** (`BK-S3`). Proxies rewrite host, port and path. Reconstruct the URL the client used from configuration (the route's public base URL) or from forwarding headers that only your edge can set. Never trust a client-supplied `Host` for this.
4. **Share the replay cache** across all nodes that serve the same audience. The `firstSeen` operation must be atomic. Decide and document behavior when it is unavailable; prefer failing closed.
5. **Share the nonce keys** across nodes if you use `StatelessNonceService`, and rotate them with overlap (`BK-S6`): the nonce carries the key id, so deploy `[new, old]`, wait two windows, then retire the old key.
6. **Answer with the right errors** (`BK-S2`): `401` + `WWW-Authenticate: DPoP error="invalid_dpop_proof"|"use_dpop_nonce"|"invalid_token", algs="ES384 ES256"`. Add `DPoP-Nonce` when asking for a nonce.
7. **Log safely** (`BK-S4`): rejection reason and `jkt`, never the proof, the token or the certificate.
8. **Do not redirect** DPoP-protected endpoints. Clients do not follow redirects when DPoP is on.
9. **Synchronize clocks** (NTP) on every validating node. `iat` windows are seconds wide.
10. **Verify access tokens against the IdP JWKS with several keys** (`BK-S7`): an unknown `kid` triggers a rate-limited refetch, never an immediate rejection and never acceptance without a key. `possessio-server` does this with its JWKS resolver.
11. **Pass the contract suite** (`BK-S8`): any implementation, including a gateway plugin wrapping Possessio, runs [`spec/contract/`](../spec/contract/README.md) and gets the same results.

## 3. Device PKI

A dedicated CA that issues one certificate per device key. Do not use a publicly trusted CA, and do not reuse the CA of your servers.

| Topic | Recommendation |
|---|---|
| Hierarchy | Offline root, online issuing intermediate. The edge trusts only the intermediate (or the root, with name constraints) |
| Key type | EC P-256, matching the device keys |
| Validity | Short: days to a few weeks. Short validity reduces dependence on revocation |
| Profile | `keyUsage = digitalSignature`, `extendedKeyUsage = clientAuth`, no `CA` flag. A SAN URI with an opaque device identifier (for example `urn:example:device:<id>`) is convenient for logs and registries |
| Subject | Empty or a pseudonymous CN. Never personal data |
| Revocation | CRL or OCSP that your edge can actually consume. Test the exact format: some edges reject CRLs with extensions they do not support, which can make every handshake fail |
| Issuance | Only through the enrollment service, never by direct API calls from devices |
| Audit | Log every issuance, renewal and revocation with device, user and attestation result |

The library produces a CSR with an empty subject (or only CN), a P-256 SPKI, empty attributes and `ecdsa-with-SHA256` (`BK-M4`), or a P-384 SPKI with `ecdsa-with-SHA384` (`BK-CA07`). The CA must accept that profile and set every extension itself.

## 4. Enrollment service

An authenticated endpoint that turns a CSR into a certificate after proving that the key lives on a genuine device running your genuine app.

### Enrollment

1. The user is logged in. The enrollment call itself is protected by DPoP.
2. The server issues a one-time **challenge** bound to the session.
3. The app creates the mTLS key (with the challenge in Android Key Attestation), builds the CSR and gathers attestation:
   - **iOS**: an App Attest assertion over the CSR hash and challenge.
   - **Android**: the Key Attestation chain from `attestationChain(alias)` and a Play Integrity token.
4. The server verifies:
   - the CSR self-signature and that the key is P-256 with SHA-256 or P-384 with SHA-384, never mixed;
   - the attestation: genuine app and device, challenge matches, and (Android) the attested key equals the CSR key, with the expected security level;
   - rate limits per user and per device.
5. The server records the device (certificate thumbprint, DPoP `jkt` if relevant, user, attestation result, key protection level) and returns the certificate chain without the root.

### Renewal

- The app renews before expiry (for example at two thirds of the validity) with a **new key and a new CSR**: a new generation, never a re-signature of the old key.
- The renewal request is authenticated by the current certificate (over mTLS) and the DPoP token.
- After success, the app calls `resetConnections` and refreshes its token.

### Revocation

- Revoke on logout from all devices, account recovery, device loss, failed attestation and reinstall.
- Publish to CRL/OCSP and update the device registry. With short-lived certificates, refusing renewal is often the fastest effective revocation.

### Recovery when an intruder enrolled first

With first-device step-up turned off (`POSSESSIO_ENROLL_FIRST_DEVICE_STEP_UP=false`; it is on by default), someone with the password can enroll a device before the user does. With it on, that takes the second factor too. Either way, the user is then refused with the old, unbound client on every route, in every mode, and revoking the hostile device does not change that: a revoked device still counts as enrolled. Recover in this order:

1. At the identity provider: reset the credential and revoke the sessions and tokens of the account. This is what stops the intruder on routes that require only a bound token; the gate does not look up the device there.
2. Revoke the hostile device (`devices.sh revoke ID` on the server, or `POST /v1/operator/devices/{id}/revoke`). This stops it on routes that require a device.
3. The user signs in again with step-up authentication and enrolls their own device. Without step-up, nobody enrolls a new device on that account.

The sequence is exercised by `TestRecoveryAfterHostileFirstEnrollment` (`go/gate/recovery_hostile_test.go`), with the real enrollment service, device registry and gate.
## 5. Edge and TLS termination

### For DPoP

DPoP travels in HTTP headers. The edge must:

- pass `DPoP`, `Authorization`, `DPoP-Nonce`, `WWW-Authenticate` and `Date` through unchanged;
- not strip or merge repeated `DPoP` headers;
- set trustworthy forwarding headers (`X-Forwarded-Proto`, `X-Forwarded-Host`, or `Forwarded`) and overwrite any value sent by the client, so the validator can rebuild the public `htu`;
- not rewrite the path in a way the validator cannot reverse.

### For mTLS

- **Require client certificates** on the mTLS hostname and validate the chain against the device CA only, with revocation.
- **Use a separate hostname** for mTLS (for example `mtls-api.example.com`). Optional client certificates on a shared hostname make old app versions and browsers fail unpredictably, and TLS session resumption can carry the wrong identity.
- **Forward the certificate** to the next hop in a header (XFCC with `Hash` and/or `Cert`, or your own header). The IdP and the resource server must both receive it.
- **Delete any incoming copy** of that header on every request from the outside. A forwarded-certificate header that the client can set is a full bypass.
- **Make the origin reachable only through the edge**: mTLS between edge and origin, or a strict network allowlist. If an intermediate layer (WAF, application gateway, API manager) can be reached directly, it must also refuse forged headers.
- **Preserve the header through every intermediate layer.** Test it hop by hop: some gateways drop unknown headers or limit header size, and a full PEM certificate is around 1 KB.

## Checklist

- [ ] IdP issues `token_type: DPoP` with `cnf.jkt` and binds refresh tokens.
- [ ] IdP can require DPoP per client.
- [ ] Device registry checked on every request (`DeviceBinding.check`), cache invalidated on revocation, fail closed.
- [ ] (optional, mTLS) IdP writes `cnf.x5t#S256` from a header that only the edge can set.
- [ ] Validators enforce anti-downgrade in every phase.
- [ ] `htu` is rebuilt from trusted edge values.
- [ ] Replay cache is shared and atomic; failure mode decided.
- [ ] Clocks synchronized.
- [ ] (mTLS) Device CA, short validity, working CRL/OCSP at the edge.
- [ ] (mTLS) Enrollment verifies attestation and records the device.
- [ ] (mTLS) Separate hostname; edge strips incoming forwarded-certificate headers; origin reachable only through the edge.

Next: [Rollout](rollout.md).
