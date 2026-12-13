# Rollout without breaking existing app versions

**English** · [Português (Brasil)](pt-BR/rollout.md) · [Español](es/rollout.md) · [简体中文](zh-Hans/rollout.md)

Old app versions stay installed for months. They send plain bearer tokens and no client certificate. A safe rollout lets them keep working while new versions are protected, and then closes the door in steps you control.

The rule that holds in **every** phase: a bound token is never accepted without its proof (anti-downgrade, `BK-S1`). That rule never breaks old versions, because old versions never receive bound tokens.

## Phases for DPoP

| Phase | App | IdP | Resource server | Exit criteria |
|---|---|---|---|---|
| 0. Prepare | Ship the library with DPoP **off** (legacy mode) | No change | Deploy the validator in observe mode: log what would fail, reject nothing | Validator logs show zero false positives on real traffic |
| 1. Bind new clients | New version turns DPoP **on** | Accepts DPoP proofs; returns bound tokens to clients that send them | Validates proofs when present; enforces anti-downgrade for bound tokens; still accepts unbound bearer tokens | Rejection reasons are understood; `htu` and clock issues fixed |
| 2. Require for new versions | Same | Requires DPoP for the new client registration (or app version) | Same | Most active users on DPoP versions |
| 3. Enforce | Force-upgrade old versions | Stops issuing unbound tokens to mobile clients | Rejects unbound tokens on protected routes | Legacy traffic below your threshold |

Use a **separate client registration** (`client_id`) for DPoP app versions where your IdP allows it. It makes phase 2 a configuration change instead of a code change.

Turn on required nonces only after phase 1 is stable. They add one round trip per new origin and per nonce window.

## Adding mTLS

mTLS comes after DPoP is enforced, on top of it.

| Phase | App | Infrastructure | Exit criteria |
|---|---|---|---|
| 4. Enroll | New version enrolls in the background after login and stores the certificate, but keeps calling the old hostname | Device CA and enrollment live; mTLS hostname available | Enrollment success rate by device model and OS version |
| 5. Use mTLS | Enrolled clients call the mTLS hostname; non-enrolled clients stay on the old one | Gateway checks the presented certificate against the device registry; optionally the IdP also writes `cnf.x5t#S256` | Handshake failures and renewal success understood |
| 6. Enforce | Clients that cannot enroll follow your policy (for example, restricted features) | Sensitive routes only on the mTLS hostname | Policy for devices without hardware keys decided |

Keep the hostnames separate during the whole transition, so that old versions never see a client certificate request.

## Feature flags

Both clients make each layer optional at runtime: `dpop: nil` / `mtls: nil` in Swift, omitting `.dpop()` / `.mtls()` in Kotlin. Drive them from remote configuration so you can turn a layer off for one app version, OS version or device model without a release. When you turn DPoP off for a client, also make sure it gets unbound tokens, or anti-downgrade will reject it.

## What to monitor

- Rejections by `DPoPValidationException.Reason` and `TokenBindingException.Reason`, per app version.
- Share of `use_dpop_nonce` retries and of clock-corrected retries.
- `KeyProtection` distribution (hardware versus software keys).
- `KeyLostException` and Keychain errors (restores, reinstalls).
- Enrollment, renewal and handshake failures, per device model.
- Latency of proof signing on low-end Android devices with StrongBox.
