# Security and threat model

**English** · [Português (Brasil)](pt-BR/security.md) · [Español](es/security.md) · [简体中文](zh-Hans/security.md)

This page describes what Possessio protects, against whom, and where its guarantees stop. To report a vulnerability, follow [SECURITY.md](../SECURITY.md). Do not open a public issue.

> 0.1.0 is pre-release and has not had an external security audit.

## Assets

| Asset | Where it lives |
|---|---|
| DPoP private key | Secure Enclave, or StrongBox/TEE; software fallback when no hardware exists |
| mTLS private key and certificate | Same, plus the certificate in the Keychain or app storage |
| Access and refresh tokens | App storage (not managed by the library) |
| Proofs | Built per request, never stored |
| Replay cache, nonce secret | Server side |
| Forwarded certificate header | Between edge and origin |

## Trust boundaries

```mermaid
flowchart LR
    subgraph Device
        App --> Lib[Possessio]
        Lib --> HW[(Secure Enclave / Keystore)]
    end
    Lib -- "TLS (+ client cert)" --> Edge
    Edge -- "forwarded cert header" --> GW[Gateway / API]
    Edge -- "forwarded cert header" --> IdP
    GW --> RC[(Replay cache)]
```

1. **Hardware boundary**: the private keys never cross it. Signing happens inside.
2. **Device to edge**: the public internet. Everything here is attacker-visible.
3. **Edge to origin**: the forwarded certificate header is only as trustworthy as the guarantee that nobody else can reach the origin or set the header.

## Adversaries

| Adversary | Capabilities | Covered |
|---|---|---|
| Token thief | Obtains a token from logs, proxies, backups, a compromised server or another app | Yes: the token is useless without the key |
| Network attacker | Observes or modifies traffic (for example, with a rogue CA the user installed) | Yes for replay and token theft; pin the server for confidentiality |
| Proof thief | Captures a proof in transit or in a log | Mostly: `jti`, `iat`, `htm`/`htu`, `ath` and nonce limit reuse to the same request within seconds, once |
| Cloned-app attacker | Copies app data to another device | Yes: keys are non-exportable and not backed up |
| Malware on a non-rooted device | Runs as another app | Yes: Keychain and Keystore isolate keys per app |
| Attacker with root/jailbreak and the app running | Hooks the app, calls the key to sign | **No.** The key cannot be extracted from hardware, but it can be used while the attacker controls the device. Software keys can be extracted |
| Attacker who can reach the origin directly | Bypasses the edge | **No**, unless the deployment prevents it (see [Server requirements §5](server-requirements.md#5-edge-and-tls-termination)) |

## Threats and mitigations

| # | Threat | Mitigation | Where |
|---|---|---|---|
| T1 | Replay a stolen access token from another device | `cnf.jkt` and/or `cnf.x5t#S256`; proof or certificate required | Client, IdP, validator |
| T2 | Present a bound token as `Bearer` (downgrade) | `TokenBinding.check` rejects it in every phase (`BK-S1`) | Validator |
| T3 | Replay a captured proof | `jti` unique per `jkt` in the window; `iat` window; optional server nonce | Validator, shared replay cache |
| T4 | Use a proof for another URL or method | `htm` and `htu` checked against the public URL | Validator, edge headers |
| T5 | Use a proof with another token | `ath` must match | Validator |
| T6 | Forge a proof with another key | Signature verified; `jkt` must equal `cnf.jkt` | Validator |
| T7 | Algorithm confusion (`none`, `HS256`, embedded private key) | Only the algorithms of the configured list (default ES384 and ES256); the curve is fixed by `alg`, `jwk` must be public, on that curve, no `d`; `crit` rejected | Validator |
| T8 | Parser differentials (duplicate members, trailing data) | Strict JSON parser | Validator |
| T9 | Poison the replay cache with invalid proofs | The `jti` is recorded only after every other check, and the signature is checked before nonce and cache (proved in Lean: `bad_signature_rejected_early`) | Validator |
| T10 | Stolen refresh token | Refresh token bound to the DPoP key | IdP |
| T11 | Forged forwarded-certificate header | Edge deletes incoming copies; origin reachable only through the edge | Deployment |
| T12 | Old certificate keeps working after renewal or revocation | New key per generation; `resetConnections`; short validity; CRL/OCSP | Client, PKI, edge |
| T13 | Enrollment of a fake device or emulator | Attestation verified before issuance; challenge bound to the session | Enrollment service |
| T14 | Wrong device clock causing failures or long-lived proofs | `iat` from server-corrected clock; one retry on clock correction | Client, validator |
| T15 | Infinite retry loops | At most one retry per call; never on `invalid_token` | Client |
| T16 | Redirect sends proof and token to another host | Redirects disabled with DPoP | Client |
| T17 | Secrets in logs and errors | Errors carry only reasons; log `jkt`, never proofs or tokens | All |
| T18 | Keys restored on a new device or after reinstall | `ThisDeviceOnly` items; Keystore keys not backed up; `ReinstallGuard` | Client |
| T19 | Replay cache unavailable | Deployment decides fail-closed | Deployment |

## Design rules that protect you

- Only the configured algorithms (default ES384 and ES256, S-0064). The curve is fixed by `alg`; nothing else is negotiated.
- Every send, including retries, carries a new proof.
- Proofs are never cached or reused.
- Anti-downgrade applies in every rollout phase.
- Keys are per purpose: one DPoP key per login session, one mTLS key per certificate generation.
- No per-use user authentication on keys: it would make every request depend on biometrics without adding protection against an attacker who already controls the unlocked device.
- No runtime dependencies in `core`, `server` and the Swift package.

## Formal verification

The validator, anti-downgrade, freshness, client retry logic and encodings are modeled in Lean 4 with 43 theorems and no `sorry`. Highlights:

- `validate_sound`: an accepted proof satisfies every check.
- `no_replay`: after acceptance, no proof with the same `(jkt, jti)` passes.
- `jkt_bound_requires_dpop`, `x5t_bound_requires_certificate`: anti-downgrade.
- `ttl_suffices`: expiring cache entries after `maxAge + skew` opens no window.
- `at_most_two_sends`, `invalid_token_not_retried`: client retry bounds.

The trusted base matters as much as the proofs: cryptography is assumed, the link between the model and the Swift, Kotlin, Go and JVM integration code is not mechanized (it rests on shared vectors and tests), and JSON parsing, `htu` normalization, TLS stacks and secure hardware are outside the model. Read [`formal/README.md`](../formal/README.md) before citing the proofs in an assessment.

## Out of scope

Possessio does **not** provide:

- app or device attestation (it exposes the material; the server verifies it);
- protection against reverse engineering, hooking or runtime tampering of the app;
- the PKI that issues device certificates;
- session, refresh and logout policy at the authorization server;
- confidentiality of traffic beyond TLS (use certificate pinning for that).

## Rooted and jailbroken devices

A hardware key cannot be copied off the device, but an attacker who controls the device can ask it to sign. Software keys, used where no hardware exists, can be extracted. Record `KeyProtection` in telemetry, combine it with attestation results, and decide your policy for devices without hardware keys (allow, restrict features, or refuse).

## Hardening checklist

- [ ] Anti-downgrade enforced everywhere bound tokens are accepted.
- [ ] Shared, atomic replay cache; fail-closed.
- [ ] Short `maxAge` (60 s) with required nonces for sensitive APIs.
- [ ] Refresh tokens bound to the DPoP key.
- [ ] Edge strips incoming forwarded-certificate headers; origin not reachable directly.
- [ ] Device certificates short-lived and revocable.
- [ ] Attestation verified at enrollment.
- [ ] `KeyProtection` and rejection reasons in telemetry.
- [ ] Server certificate pinning in the app.
- [ ] No tokens or proofs in logs, crash reports or analytics.
