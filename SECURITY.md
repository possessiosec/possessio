# Security policy

**English** · [Português (Brasil)](SECURITY.pt-BR.md) · [Español](SECURITY.es.md) · [简体中文](SECURITY.zh-Hans.md)

## Supported versions

| Version | Support |
|---|---|
| 0.x | security fixes on the latest minor version |

Before 1.0 the API may change between minor versions.

## How to report

Do not open a public issue for vulnerabilities. Send the report privately with:

<!-- security-contact:start (swap this block if the channel changes) -->
**Security contact:** [report a vulnerability privately on GitHub](https://github.com/possessiosec/possessio/security/advisories/new) (GitHub Security Advisories).
<!-- security-contact:end -->

Include:

- affected version and platform;
- steps to reproduce or a proof of concept;
- expected impact.

Initial response within 5 business days. Coordinated disclosure: we agree on a date after the fix, with a maximum of 90 days.

## Scope and guarantees

Possessio implements the client side and the server-side validation of DPoP (RFC 9449) and of certificate-bound tokens (RFC 8705). It does **not** replace:

- app and device attestation;
- protection against reverse engineering and hooking of the app;
- the PKI that issues device certificates;
- the session and refresh policy of the authorization server.

On a rooted or jailbroken device, a software key can be extracted. Record `KeyProtection` in telemetry and decide your policy for devices without hardware keys.

## Design rules that protect you

- ES256 only. The validator rejects `none`, `HS*`, `crit`, JWKs with a private member and points off the curve.
- Strict JSON on the server: duplicate members, deep nesting and data after the object are rejected.
- A proof is never reused: every send, including a retry, gets a new `jti`. An invalid proof does not "burn" the `jti`.
- At most one retry per call (`use_dpop_nonce` or a wrong clock).
- No redirects with DPoP: the proof was signed for the original URL.
- Anti-downgrade: a token with `cnf.jkt` never passes as Bearer; a token with `cnf.x5t#S256` never passes without the certificate.
- Errors and logs never carry the proof, the token or the key.

See also [Security and threat model](docs/security.md).
