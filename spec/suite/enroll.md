# Enrollment service (`possessio-enroll`)

**English** · [Português (Brasil)](enroll.pt-BR.md)

> Draft 0.1.0 · 2026-11-28 · implemented in `go/enroll`. Complements [pki.md §2 and §3](pki.md#2-enrollment-possessio-enroll), which hold BK-A10..A15 and BK-A30..A33. The rules below close gaps found while implementing them. BK-A16 (`device_id` format) and BK-A17 (profile check of every issued certificate) are in pki.md and are applied here through `possessio-pki`.

## 1. Rules added

| ID | Rule |
|---|---|
| BK-A18 | The CSR stays in the BK-M4 format (no attributes, subject empty or only CN). The challenge reaches the CSR through the attestation: on iOS the App Attest `clientDataHash` is `SHA-256(challenge ‖ CSR DER)`; on Android the Key Attestation `attestationChallenge` of the mTLS key is the challenge and the attested key must be the CSR key, and a Play Integrity `requestHash`, when used, is `SHA-256(challenge ‖ CSR DER)`. The service consumes the challenge on the first attempt, successful or not. |
| BK-A19 | A new login on an enrolled device creates a new DPoP key. The app binds it with a `rebind` call that presents the current device certificate over mTLS and a DPoP proof of the new key for the same `sub`; the new `jkt` becomes current and the old one previous. Observations from the gate or the IdP (BK-I22) are recorded, never bind a key, and an observation that contradicts the registry is audited as refused. |
| BK-A34 | One hardware key per device, ever: a CSR whose key was already used by any device (including the same device in an earlier renewal) is refused, and a `jkt` already bound to another device is refused. The CSR subject is empty at first enrollment (the device has no `device_id` yet) and empty or `CN=<device_id>` at renewal; anything else is refused, and the CA builds the certificate from the profile, never from the CSR's subject, attributes or extension requests. |
| BK-A35 | The response carries `renewAfter` = `notBefore` + ⅔ of the effective lifetime (day 20 of 30), which drives BK-M5. If the issuing intermediate leaves less than a minimum lifetime (default 1 day), enrollment is refused instead of issuing a certificate that dies at once. |

## 2. Operations

The HTTP layer validates the access token and the DPoP proof with `possessio-server` and hands the service a verified caller (`sub`, `jkt`, whether step-up happened, request id). The certificate of the handshake reaches the service only as an `x5t#S256` from a trusted source (sanitized XFCC or a signed edge assertion, BK-E11).

| Operation | Needs | Effect | Rules |
|---|---|---|---|
| `challenge` | token (`enroll` scope or full) + DPoP | single-use challenge bound to `jkt`, ≤ 5 min | BK-A11 |
| `enroll` | DPoP, challenge, CSR, attestation (optional only when the reduced level is allowed); step-up when the user has ever had a device, revoked ones included, and also on the first enrollment when `firstDeviceStepUp` is on (the `possessio-enroll` binary turns it on by default) | new opaque `device_id`, certificate, registry record, audit, notification to the other devices | BK-A10..A13, A15, A16, A18, A19 |
| `renew` | current certificate over mTLS + DPoP of a `jkt` of the device, CSR with a new key | new certificate for the same `device_id`; old serial revoked after the grace period | BK-A14, A18, A19 |
| `rebind` | current certificate over mTLS + DPoP of the new key, same `sub` | new `jkt` current, old one previous | BK-A19 |
| `suspend`, `resume` | operator | `active` ↔ `suspended`; the gate refuses a suspended device; asking for the state the device already has changes nothing and adds no audit line | BK-A31, BK-CD82 |
| `revoke` | user or operator | `revoked` (final), CA revokes the current and pending serials, IdP notified | BK-A30, S5 |
| `sweep` | periodic | revokes serials whose grace ended; retries what the CA refused | BK-A14 |

## 3. Interfaces with the other modules

| Interface | Implemented by | Contract |
|---|---|---|
| `CertificateIssuer` | `PkiCertificateIssuer` over `possessio-pki`: `CheckedIssuer` around `StepCaIssuer` (JWK provisioner reserved to this service) | `issue(CSR, device_id, notBefore, notAfter, level)`, `revoke(serial, cause)` (superseded or device revoked → `CRLReason` 4 or 5), `issuingCaNotAfter()`; a certificate outside the profile is revoked by the PKI and the enrollment fails with `ISSUANCE_FAILED` (BK-A17) |
| `AttestationVerifier` | one per platform format | checks the evidence against the challenge and the CSR as BK-A18 states, returns the level |
| `RegistryReader` | this module, given to the gate and the IdP extensions | `findByJkt`, `findByDeviceId`, `findByX5t`, `hasBoundDevice`, `observe`; reads throw when the registry is down; names match the gate SPI `DeviceRegistry` |
| `DeviceRegistry` | PostgreSQL (planned), in memory | write side, held only by this service; optimistic `replace` |
| `ChallengeStore` | Redis with set-if-absent (planned), in memory | atomic `take` |
| `DeviceNotifier` | deployment | new device for the user's other devices (BK-A15); revocation for the IdP (BK-I41) |

## 4. Refusal reasons

`CHALLENGE_UNKNOWN`, `CHALLENGE_EXPIRED`, `CHALLENGE_KEY_MISMATCH`, `BAD_CSR`, `ATTESTATION_REQUIRED`, `ATTESTATION_INVALID`, `STEP_UP_REQUIRED`, `KEY_REUSED`, `JKT_ALREADY_BOUND`, `CERTIFICATE_REQUIRED`, `DEVICE_UNKNOWN`, `DEVICE_NOT_ACTIVE`, `USER_MISMATCH`, `KEY_NOT_REGISTERED`, `CA_EXPIRES_TOO_SOON`, `ISSUANCE_FAILED`. An invalid attestation is refused even when the reduced level is allowed: only a missing one can fall back.

## 5. The service

`go/cmd/possessio-enroll` runs the library behind `go/enroll/httpapi`: a public TLS listener (device certificate optional in the handshake, verified against the device CA) and an operator listener on loopback. Registry and audit live in PostgreSQL; the device CA is step-ca behind `pki.CheckedIssuer`; App Attest and Key Attestation come from `go/attest` with the vendor roots pinned. Endpoints and environment variables are in `go/enroll/README.md`.

A stolen bearer token alone cannot enroll: every call needs a DPoP proof, a user who has ever had a device needs step-up, and with `firstDeviceStepUp` the first device needs it too. Without `firstDeviceStepUp` the first enrollment is trust on first use: whoever holds a valid token of a user with no device can enroll one.

## 6. Not done yet

- Challenges and the DPoP replay cache are in process memory, so the service runs as a single instance. A Redis challenge store is pending.
- Attestation sent together with the enrollment request has no platform verifier; platform attestation happens on the installed key (`/v1/enroll/attestation`). Play Integrity is not implemented.
- The platform verifiers are tested against recorded and synthetic evidence. Evidence from physical devices is the M2 exit criterion and has not been collected.
- The operator listener has no authentication of its own and only binds to loopback.
- Step-up is a claim of the access token (`acr` by default) with a bounded age (`auth_time`, five minutes by default). It is not bound to the enrollment challenge or to the key being enrolled: a stolen token from a session that did a second factor within that window still counts. Binding the step-up to the enrollment needs the identity provider to sign the challenge and is pending.
- A pending device that is never attested is revoked by the sweep, and a revoked device counts as "has had a device" for the gate and for the step-up rule. With first-device step-up turned off, a stolen token can therefore move a user into the enrolled class (refused in relaxed modes until they enroll with step-up). The service binary turns first-device step-up on by default and only defers attestation in formats it can verify; a separate state for "never became active" is pending.
- The same audience and scope serve the gate and the enrollment service in the lab. A deployment should issue enrollment tokens with their own audience.
