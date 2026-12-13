# Shared Signals to the customer's identity provider (CAEP)

**English** · [Português (Brasil)](shared-signals.pt-BR.md)

> Decision [S-0059](adr/S-0059-shared-signals.md) (proposed). Rules `BK-SSF01` to `BK-SSF07`, threats ST-830 to ST-836. Code: `go/ssf`, `go/cmd/possessio-enroll/ssf.go`.

## 1. Why

When the device registry revokes a device (lost phone, suspicion, administrator), the gate refuses that device's keys at once. The customer's identity provider does not know: refresh tokens and web sessions it issued keep working until they expire. The OpenID Shared Signals Framework (SSF 1.0) and its Continuous Access Evaluation Profile (CAEP 1.0) are the standard way to tell it, and the large identity providers already receive these events.

## 2. What is sent

| Registry event | CAEP event | Effect expected at the identity provider |
|---|---|---|
| Device revoked | `session-revoked`, `initiating_entity: system` | End the user's sessions and refresh tokens |
| Device enrolled | `credential-change`, `change_type: create`, `credential_type: x509` | Record that the user gained a device credential; may notify the user |

Each event is a Security Event Token (RFC 8417): JWT `typ: secevent+jwt`, ES256 with the key referenced in `POSSESSIO_SSF_KEY`, `iss` the public origin of the enrollment service, `aud` the receiver, `sub_id` in `iss_sub` format (the identity provider's issuer and the `sub` of its token), no `exp`. Delivery is push (RFC 8935) to each configured receiver.

Nothing about the device goes out: no device id, key, certificate or name.

## 3. Configuration

`possessio-enroll` with `POSSESSIO_SSF_CONFIG` (file) and `POSSESSIO_SSF_KEY` (`go/keys` reference; `generate` only in the laboratory):

```json
{"issuer":"https://enroll.example.com","subjectIssuer":"https://idp.example.com","queueSize":1000,
 "receivers":[{"url":"https://idp.example.com/ssf/push","audience":"https://idp.example.com",
               "authorizationFile":"/etc/possessio/ssf-idp.token"}]}
```

The public listener serves `/.well-known/ssf-configuration` (transmitter metadata) and `/.well-known/ssf-jwks.json` (the public key). Receiving signals from the identity provider is a later step.

## 4. Rules

| Rule | Text |
|---|---|
| BK-SSF01 | Each SET is signed ES256 by a key from `go/keys` (KMS, Vault, virtual KMS); `typ` is `secevent+jwt`, there is no `exp`, `jti` is random and `aud` names one receiver. |
| BK-SSF02 | The subject is `iss_sub` with the identity provider's issuer and the user's `sub`; the event carries no device data. |
| BK-SSF03 | Revocation maps to `session-revoked`; a new device maps to `credential-change` (`create`). An event without a subject is not sent. |
| BK-SSF04 | Delivery runs in the background on a bounded queue (default 1000, at most 100000); when full, the oldest event is dropped and counted. Delivery never blocks or undoes a registry write. |
| BK-SSF05 | Push only to `https` receivers, without following redirects, with hybrid post-quantum TLS offered first; up to 6 attempts with exponential backoff (capped at 1 min); `400` from the receiver is final. Failures are counted. |
| BK-SSF06 | Off without `POSSESSIO_SSF_CONFIG`. With it, an invalid file, a receiver without `https`, a missing key or `generate` outside the laboratory stops the service at start. The receiver's `Authorization` value is read from a file, never from the JSON. |
| BK-SSF07 | Metadata and public key are served read-only (`GET`, `HEAD`); the private key never leaves `go/keys`. |

## 5. Limits

- Push is best effort: a long outage of the identity provider can lose events beyond the queue. The gate still refuses the revoked device on its own.
- The identity provider has to be configured as a receiver (stream created on its side, trust in `jwks_uri`).
- Polling delivery (RFC 8936) and receiving events are not implemented.

## 6. Threats

| ID | TB | STRIDE | Threat | Mitigation | Rules | P×I | Risk |
|---|---|---|---|---|---|---|---|
| ST-830 | TB3 | S | Someone forges a `session-revoked` to log users out, or a `credential-change` to confuse the identity provider | SETs signed with a managed key; public key only at the service's own origin | BK-SSF01, BK-SSF07 | 2×3 | Medium |
| ST-831 | TB3 | I | The receiver token or the configuration leaks through logs or the JSON | Token read from a file, never logged; strict JSON | BK-SSF06 | 2×3 | Medium |
| ST-832 | TB3 | I | Events reveal which devices a user has | Only the subject and the event; no device data | BK-SSF02 | 2×2 | Low |
| ST-833 | TB3 | D | A slow or down identity provider makes the registry slow or fills memory | Background queue with a cap, oldest dropped and counted | BK-SSF04 | 3×2 | Medium |
| ST-834 | TB3 | D | Transient receiver failures lose a revocation | Retries with backoff; the gate refuses the revoked device regardless | BK-SSF05 | 3×2 | Medium |
| ST-835 | TB3 | I, T | A redirect sends the SETs (with the receiver token) to another host | Redirects never followed; `https` only | BK-SSF05 | 2×3 | Medium |
| ST-836 | TB3 | S | A replayed old SET makes the identity provider act again | Random `jti` and `iat` in each SET for the receiver's replay check | BK-SSF01 | 2×2 | Low |
