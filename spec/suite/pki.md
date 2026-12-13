# Enrollment, registry and device PKI

**English** · [Português (Brasil)](pki.pt-BR.md)

> Draft 0.2.0 · 2026-11-28 · `possessio-pki` implemented in `go/pki` (§6); enrollment and registry implemented in `go/enroll`, see [enroll.md](enroll.md). Decisions: [S-0005](adr/S-0005-pki-by-packaging.md), [S-0006](adr/S-0006-registry-single-writer.md).

## 1. Why

mTLS for devices needs a CA that issues short-lived certificates from CSRs whose keys were generated in hardware, a registry that ties each certificate and DPoP key to a device and a user, and revocation that the edge actually enforces. Writing a CA is out of the question. The suite packages step-ca (default) or EJBCA and adds only what they lack for this use: attestation-gated enrollment, the registry, CA overlap, a CRL the edge accepts, and an inventory that warns before anything expires.

## 2. Enrollment (`possessio-enroll`)

Implementation notes and the rules BK-A18, BK-A19, BK-A34 and BK-A35 found while building it: [enroll.md](enroll.md).

| ID | Rule |
|---|---|
| BK-A10 | Enrollment accepts a PKCS#10 CSR (RFC 2986) signed by a key generated in the device's hardware, with platform attestation (App Attest or DeviceCheck on iOS, Key Attestation and Play Integrity on Android) bound to a server challenge. Without valid attestation the request is refused or, by configuration, issued at a reduced level that the gate can tell apart. |
| BK-A11 | The challenge is single-use, ≥ 16 random bytes, valid ≤ 5 min, requested with a DPoP proof and recorded with that `jkt`; the attestation and the CSR must cover it. |
| BK-A12 | The certificate carries only an opaque `device_id` (subject and SAN URI `urn:possessio:device:<id>`, configurable namespace); never a name, tax id, e-mail or phone. |
| BK-A13 | Validity is short and configurable (default 30 days) with jitter (± 10 %), and never ends after the issuing intermediate. |
| BK-A14 | Renewal uses a new key, presented with the current certificate over mTLS and a DPoP proof of the session; the old certificate is revoked after a grace period (default 10 min). |
| BK-A15 | Enrollment of a device for a user who has ever had a device, revoked ones included, requires step-up (passkey or another factor chosen by the deployment) and notifies the other devices. A deployment may require step-up for the first device too; without it the first enrollment is trust on first use. |
| BK-A16 | A `device_id` is 16 to 64 characters of `A-Z a-z 0-9 _ -` and is not made only of digits, so that a tax id, a phone number or a card number can never pass as one. The namespace is an absolute URN prefix ending in `:`. |
| BK-A17 | `possessio-enroll` checks every certificate the CA returns against the device profile before handing it to the device: subject is exactly `CN=<device_id>`; the only SAN is the URI of BK-A12; no e-mail, DNS or IP SAN; `basicConstraints` CA false; `keyUsage` critical with `digitalSignature` only; `extendedKeyUsage` `clientAuth` only; the public key is the CSR's; validity within BK-A13 and never after the issuer. A mismatch revokes the certificate and refuses the enrollment, so a drifting CA template cannot leak data or widen what a device certificate can do. |

## 3. Registry

| ID | Rule |
|---|---|
| BK-A30 | `possessio-enroll` is the only writer of device records. The gate and the IdP extensions read; they write only binding observations (`jkt` seen at `/token`) through an append-only call that cannot change a device's state. |
| BK-A31 | A device record holds `device_id`, `sub`, the current and previous `jkt`, certificate serial and `x5t#S256`, attestation level, state (`active`, `suspended`, `revoked`), timestamps. DBSC sessions and passkey credentials live in separate tables and are never merged with devices. |
| BK-A32 | Every write is audited in an append-only log (who, what, before, after, request id), exported to the SIEM; the log has no tokens, proofs or certificates. |
| BK-A33 | Readers cache records for at most 60 s; a registry outage makes `enforce` routes fail closed (BK-X5). |

## 4. CA packaging (`possessio-pki`)

| ID | Rule |
|---|---|
| BK-A20 | Default: step-ca with a provisioner restricted to `possessio-enroll` (only that service can request issuance). Enterprise option: EJBCA, with OCSP. Both run with CA keys in an HSM or a cloud KMS (PKCS#11, AWS KMS, Azure Key Vault, Google Cloud KMS; support per CA is **probable** and pinned in the compatibility matrix). |
| BK-A21 | Two device intermediates are trusted in overlap at all times. Rotation: publish the new intermediate in every trust store, wait one full certificate lifetime, switch issuance, keep trusting the old one until its last certificate expires. |
| BK-A22 | The root is offline; its ceremony is M-of-N and documented; it signs only intermediates. |
| BK-A23 | The CRL has no Issuing Distribution Point extension, because BoringSSL-based edges reject every certificate when it is present (**confirmed** in the lab with Envoy). step-ca always adds a critical IDP to the CRL it generates and has no option to omit it (**verified** in its source, `authority/tls.go`, November 2026), so with step-ca the CA's own CRL stays disabled and is never given to an edge. If the packaged CA cannot omit it, a `possessio-crl` signer in the PKI zone builds the CRL and signs it with the same intermediate key through the same HSM/KMS; the key is never copied out. Re-signing with another key is not allowed. |
| BK-A24 | CRL published at least every hour with `nextUpdate` ≤ 24 h; the edge refreshes it at least every hour and alarms when it is older than `nextUpdate`. |
| BK-A26 | Device certificates and infrastructure certificates (hop mTLS between edge, proxy, gate and backend) come from separate CAs with separate keys. Edges trust only the device CA for client authentication from the internet; hops trust only the infrastructure CA, pinned to the expected peer. No component ever receives a CA private key or a device private key (key custody in [architecture.md §11](architecture.md#11-who-holds-which-private-key)). |
| BK-A27 | A CRL built by `possessio-crl` is X.509 v2 with `cRLNumber` and `authorityKeyIdentifier` only, both non-critical; no IDP, no delta indicator, no other extension. It is signed by the intermediate whose certificates it lists, through a signer that never exposes the key (PKCS#11 or KMS behind the JCA), with ECDSA SHA-256/384 or RSA SHA-256. The issuer certificate must have `keyUsage` `cRLSign`. `nextUpdate − thisUpdate` ≤ 24 h. The `cRLNumber` of each intermediate only grows: `BuildCRL` is stateless, and the counter is kept by the publisher, `pki.CRLPublisher`, keyed by the intermediate's key identifier (the AKI of its CRL), in a `CRLNumberStore` (an atomic 0600 strict-JSON file, or the `possessio_crl_numbers` table in the registry PostgreSQL, without `DELETE` for the role and with a trigger that refuses a lower number). The next number is reserved before signing, a lower or equal number is refused (`ErrCRLNumberRegression`), and two concurrent publications never get the same number (mutex plus compare-and-set in the store). (Decision C, 2026-11-29, ST-193.) Entries already expired may be dropped. Each of the two overlapping intermediates has its own CRL. |
| BK-A28 | A CRL check (used by `possessio doctor` and by the edge-side monitor) reports, as errors: unparseable, issuer not among the trusted intermediates, bad signature, IDP present, any critical extension, `nextUpdate` missing or in the past, `nextUpdate − thisUpdate` > 24 h; as warnings: `thisUpdate` older than 1 h (publication late, BK-A24), less than 1 h left before `nextUpdate`. Against the last record seen for the same intermediate (`InspectCRLAgainst`; the edge monitor is `CRLMonitor`, with its own `CRLNumberStore`, separate from the publisher's), also as errors: `CRL_NUMBER_REGRESSION` (lower `cRLNumber`), `CRL_NUMBER_REPEATED` (same number with another `tbsCertList`, when the previous digest is known) and `NO_CRL_NUMBER`; the same CRL fetched again passes, and only a CRL that passes every check moves the monitor state, so a forged one cannot poison it. `possessio doctor` keeps no state across runs: its `crl.number` check fails on a CRL without a positive `cRLNumber` or on two different CRLs of the same intermediate in the published file; regression against the previous publication is left to the publisher and the edge monitor. |
| BK-A29 | An overlap check reports, as errors: fewer than two device intermediates trusted, the issuing intermediate not trusted, the issuing intermediate expiring before a full certificate lifetime from now (certificates would be cut short); as warnings: the next intermediate published less than one certificate lifetime ago, the older intermediate expiring within twice the certificate lifetime (time to prepare a new one). Issuance may switch to the next intermediate only after it has been trusted for one full certificate lifetime, and the old one may leave the trust stores only after the last certificate it issued expires. |
| BK-A25 | OCSP is optional and offered only with a CA that implements it (EJBCA); edges that only support CRL keep the CRL. |

## 5. Inventory and alarms

| ID | Rule |
|---|---|
| BK-A40 | The real revocation time is the registry cache TTL (≤ 60 s) for DPoP and binding, plus the CRL refresh interval for the TLS handshake. Both are reported by `possessio doctor`. |
| BK-A41 | An inventory lists every expiring item with owner and date: root, intermediates, edge server certificates and their pins, hop mTLS certificates, gate assertion keys, nonce HMAC keys, JWKS keys, enrollment service credentials. |
| BK-A42 | Alarms at 60, 30 and 7 days before expiry, and on any item without owner. Renewal is automated where the item allows it, and rehearsed in staging before production. |
| BK-A43 | Each item raises the alarm of the closest threshold it has crossed: `notice` at 60 days, `warning` at 30, `critical` at 7 and when already expired. An item without owner raises its own alarm, whatever its date. The report is deterministic for a given instant, so an alarm is the same in staging and in production. |
| BK-A44 | `possessio doctor` reports the revocation window as two numbers: binding (registry cache TTL, ≤ 60 s) and handshake (CRL publication interval plus the edge's refresh interval); a cache TTL above 60 s or a publication or refresh interval above 1 h is an error. |

## 6. Interfaces (`possessio-pki`, `go/pki`, S-0015 §14)

Key custody (maintainer decision, 2026-11-29): the CRL signer and the step-ca provisioner sign through a generic `crypto.Signer` over a KMS or network HSM (`pki.CryptoCaSigner`, `pki.NewStepCaIssuer`); a PKCS#11-only HSM gets a KMS proxy in front. No cgo and no in-process PKCS#11. The intended implementation is `go/keys` (AWS KMS, Vault Transit; a file key only in the lab), through a `crypto.Signer` adapter. The key material never reaches the PKI (BK-A20, BK-A23).

Other modules depend on these types only; step-ca, EJBCA or a cloud CA sit behind them.

| Type | Used by | What it does | Rules |
|---|---|---|---|
| `CaSigner` | `possessio-crl`, tests | Signs bytes with an intermediate's key and returns its certificate; never exposes the key. `CryptoCaSigner` wraps any `crypto.Signer` (KMS or network HSM; software only in tests) | BK-A20, BK-A23 |
| `DeviceCertificateIssuer` | `possessio-enroll` | `issue(csr, deviceId, validity)` and `revoke(serial, reason)`. `StepCaIssuer` talks to step-ca with a JWK provisioner reserved to the enrollment service | BK-A20 |
| `DeviceProfile` | `possessio-enroll`, gate | `deviceUri`, `deviceIdOf(cert)`, `validity(now, issuer, random)`, `check(cert, deviceId, csrKey, issuer, now)` | BK-A12, BK-A13, BK-A16, BK-A17 |
| `BuildCRL` | `possessio-crl` | Builds and signs a CRL without IDP from `RevokedEntry` items | BK-A23, BK-A27 |
| `InspectCRL` | CLI `doctor`, edge monitor | Inspects a CRL against the trusted intermediates | BK-A24, BK-A28 |
| `CRLPublisher`, `CRLNumberStore` | `possessio-crl` | Keeps the last `cRLNumber` per intermediate, reserves the next before signing, refuses a lower or equal one; stores: `FileCRLNumberStore`, `enroll.PostgresCRLNumberStore` | BK-A27 |
| `InspectCRLAgainst`, `CRLMonitor` | edge monitor | `InspectCRL` plus the comparison with the last number seen per intermediate | BK-A28 |
| `CheckOverlap` | CLI `doctor`, operations | Checks the two device intermediates and the rotation steps | BK-A21, BK-A29 |
| `Inventory` | operations, CLI | Lists expiring items and computes alarms | BK-A41..A43 |
| `RevocationWindow` | CLI `doctor` | Reports the real revocation time | BK-A40, BK-A44 |
| `CaJSONFragment` | CLI `init` | Writes the step-ca provisioner and certificate template for devices | BK-A12, BK-A13, BK-A20, BK-A23 |

## 7. Acceptance criteria

1. A CSR without attestation is refused (or issued at the reduced level when so configured) (BK-A10).
2. No certificate contains personal data (BK-A12).
3. A certificate from either overlapping intermediate passes at the edge; rotating issuance breaks no device (BK-A21).
4. The published CRL has no IDP and the edge accepts certificates with it loaded (BK-A23).
5. The gate cannot change a device's state; an attempt is refused and audited (BK-A30).
6. An item 30 days from expiry raises an alarm (BK-A42).
7. A certificate with an e-mail SAN, an extra EKU or a validity past its issuer is refused by the profile check (BK-A17).
8. A CRL from `possessio-crl` parses in the JDK and in OpenSSL, verifies with the intermediate's public key, and has no IDP (BK-A27).
