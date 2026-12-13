# Troubleshooting

**English** · [Português (Brasil)](pt-BR/troubleshooting.md) · [Español](es/troubleshooting.md) · [简体中文](zh-Hans/troubleshooting.md)

Start from the rejection reason the server logged (`DPoPValidationException.reason()` or `TokenBindingException.reason()`).

## DPoP rejections

| Reason | Usual cause | Fix |
|---|---|---|
| `MISSING` | No `DPoP` header reached the validator. A proxy dropped it, or the app used a client without Possessio | Check every hop forwards `DPoP`; use the Possessio client for protected calls |
| `MULTIPLE` | Two `DPoP` headers, or one with a comma. Often a proxy that merged headers, or app code that also sets `DPoP` | Do not set `DPoP` yourself; check proxy header merging |
| `MALFORMED` | Truncated header (size limit on a proxy), invalid base64url, `jti` of the wrong length | Raise header size limits; check for re-encoding by intermediaries |
| `TYP`, `ALG`, `JWK` | Proof not produced by Possessio, or altered | Check the client; nothing to tune |
| `SIGNATURE` | Altered proof, or a non-Possessio signer returning DER instead of raw R ‖ S | Use `ECDSASignature.raw(fromDER:)` / `EcdsaSignatures.derToJose` in custom signers |
| `HTM` | Method changed by an intermediary (for example, method override) | Do not rewrite methods on DPoP routes |
| `HTU` | The server compared against the internal URL, the host or port differs, or the path was rewritten or decoded | Build the expected value with `PublicHtu.from` from trusted edge headers; compare the logged expected value with the claim in a decoded test proof |
| `IAT` | Server clock off, or proof older than `maxAge` (often a slow retry queue) | NTP on servers; the client corrects its own clock from `Date` |
| `NONCE` | Nonce required and missing, expired, or from another node with a different secret | Same nonce secret on every node; send `DPoP-Nonce` on responses |
| `JTI` | A real replay, or a retry layer outside Possessio resending the same request | Do not resend DPoP requests from proxies or service meshes; retries must go back through the library |
| `ATH` | Token in `Authorization` differs from the one the proof was made for, or the app sent `Bearer` (Kotlin: `ath` is computed only from `Authorization: DPoP`) | Send `Authorization: DPoP <token>` |
| `JKT_MISMATCH` | Token bound to a previous key (new login created a new key, but the old token is still used) | Clear tokens when creating a new DPoP key |

## Binding rejections

| Reason | Usual cause | Fix |
|---|---|---|
| `DOWNGRADE` | DPoP-bound token sent as `Bearer` | Client must use the `DPoP` scheme; check feature flags |
| `MISSING_PROOF` | `cnf.jkt` present, but no validated proof was passed to `check` | Validate the proof before calling `TokenBinding.check` |
| `MISSING_CERTIFICATE` | Token has `cnf.x5t#S256` but the request arrived without a forwarded certificate | Call the mTLS hostname; check the edge forwards the header to this hop |
| `CERTIFICATE_MISMATCH` | Token issued under the previous certificate generation | Refresh the token after renewal and `resetConnections` |

## Client-side symptoms

| Symptom | Cause | Fix |
|---|---|---|
| Every first call after launch takes two round trips | Server requires nonces; the first call has none | Expected. Nonces are stored per origin for the life of the client; reuse the client |
| Calls fail after certificate renewal | Pooled connections or resumed TLS sessions still use the old certificate | Call `resetConnections()` (Swift) or `resetConnections(client)` (OkHttp) |
| Handshake fails on some Android devices with mTLS | StrongBox rejects `DIGEST_NONE` signing during TLS | `createMtlsKey(..., preferStrongBox = false)` |
| `KeyLostException` after restore or OS update | Keystore entry unusable | Delete tokens, go to login; never retry in a loop |
| `load()` throws on iOS after restore | Secure Enclave blob from another device | Same: treat as a lost key |
| `secureEnclaveUnavailable` in tests | Simulator has no Secure Enclave | Do not pass `requireSecureEnclave: true` in the Simulator; test hardware paths on devices |
| Redirects stop working | Redirects are disabled with DPoP | Call the final URL directly |

## Name clashes

Possessio keeps short names (`DPoP`, `PinSet`, `ServerClock`, `X509`…) and relies on the module and package for namespacing, as the Swift and Kotlin API guidelines recommend. No public Swift type is named `Possessio`, so `Possessio.<Type>` always resolves to the library.

| Symptom | Cause | Fix |
|---|---|---|
| `'X' is ambiguous for type lookup` in Swift | Your app or another module has a type with the same name | Qualify it (`Possessio.PinSet`) or import only what you use (`import struct Possessio.PinSet`, `import enum Possessio.CertificateDateClassifier`) |
| `Possessio.<Type>` resolves to your own code | Your app target (module) is also named `Possessio` | Rename the app target (for example `PossessioDemo`); a module named like a library you import cannot be disambiguated |
| Clash with your own `Possessio`, `PinSet` or `RetryAfter` in Kotlin | Same simple name in another package | Import with an alias: `import dev.possessio.okhttp.Possessio as PossessioOkHttp` |
| `Module was compiled with an incompatible version of Kotlin` or AGP refuses the metadata | Old Kotlin/AGP in the app | Possessio publishes Kotlin metadata 2.2 (`languageVersion`/`apiVersion` 2.2, stdlib 2.2.0); use Kotlin 2.1+ / AGP 9.x. Do not use `-Xskip-metadata-version-check` |
