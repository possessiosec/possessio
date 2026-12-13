# React Native, Flutter and Web

**English** · [Português (Brasil)](bindings.pt-BR.md) · [Español](bindings.es.md) · [简体中文](bindings.zh-Hans.md)

> Draft 0.1.0 · 2026-11-28. Rules `BK-B1..B29`, threats `ST-98..ST-109`, `ST-210..ST-216`. English prevails.
> Basis: the rules in [README.md](README.md) (`BK-K`, `BK-J`, `BK-P`, `BK-C`, `BK-M`), [passkey-and-dbsc.md](passkey-and-dbsc.md) (`BK-W`, `BK-D`), W3C WebCrypto, W3C WebAuthn Level 3, Apple App Attest, Android Key Attestation, the WICG DBSC draft.

React Native and Flutter get **thin layers over the native SDKs** (Swift and Kotlin). The key is created, kept and used only in native code; JavaScript and Dart see the result of a request, never the key and never a proof. The Web gets its **own TypeScript implementation** of the client rules, because a browser has no native SDK to call.

## 1. What each platform can really guarantee

Checked against the platform APIs, not assumed. "Native" is the Swift or Kotlin SDK running underneath.

| Function | iOS / Android native | React Native | Flutter | Web |
|---|---|---|---|---|
| Non-exportable key in hardware | Yes: Secure Enclave; StrongBox, then TEE (`KeyProtection`) | **Yes**, the native key; JS sees only `jkt` and `protection` | **Yes**, same as React Native | **No.** WebCrypto `extractable: false` stops JavaScript from reading the key, but the browser keeps it in the profile, usually in software. Reported as `protection: "browser"`. |
| Client certificate in TLS (mTLS) | Yes (URLSession, OkHttp) | **Only through `Possessio.fetch`**, which runs URLSession/OkHttp natively. The global `fetch`, `XMLHttpRequest`, `<Image>`, `WebSocket` and WebView do **not** present the certificate | **Only through `Possessio.fetch`** (platform channel to the native client). `dart:io` `HttpClient`, `package:http`, `dio`, `Image.network` and `WebSocket` do **not**: `SecurityContext.usePrivateKey` needs the private key bytes, which a non-exportable key never gives | **No.** A page cannot provision a client certificate with a device key, and the browser chooses certificates from the OS store on its own. Guarantee comes from DBSC and DPoP instead. |
| DPoP proof | Yes | Yes, native, per send, inside `Possessio.fetch` | Yes, same as React Native | **Yes**, in TypeScript with WebCrypto, same rules and vectors |
| Attestation | App Attest; Key Attestation | **Yes**, native, bound to the session key (BK-B8) | **Yes**, same as React Native | **No** app or device attestation in browsers. WebAuthn attestation describes the authenticator, not the device or the page, and is usually `none` for passkeys. |
| Passkey | AuthenticationServices; Credential Manager | **Yes**, native call, JSON in and out | **Yes**, same as React Native | **Yes**, WebAuthn (`navigator.credentials`) |
| Session bound to the device in the browser | n/a | n/a | n/a | **DBSC**, done by the browser itself and terminated on the server (`BK-D`). Only where the browser ships DBSC; others fall under BK-D40. |

Platform floors: iOS 16 (the Swift package), App Attest iOS 14+, Android minSdk 23 (Key Attestation 24+, StrongBox 28+, passkeys through Credential Manager 28+). React Native with the new architecture (interop layer for the Swift module). Flutter 3.24+ on iOS and Android only; Flutter Web and desktop are out of scope (Flutter Web would inherit the Web column). Expo works only with a development build or prebuild, never in Expo Go.

**Not verified yet:** the native bridge code was not compiled or run on a device in this round (no Android SDK or Xcode in the build environment). App Attest needs a paid Apple Developer team. StrongBox is still untested on a physical device. Until those are checked, the React Native and Flutter columns are design, backed by the native SDK tests and the bridge tests below, not by device runs.

## 2. Native bindings (React Native and Flutter)

| ID | Rule |
|---|---|
| BK-B1 | Private keys exist only in native code. The JS/Dart API has no operation that returns key material, a signature over bytes chosen by the caller, or a DPoP proof. |
| BK-B2 | A protected request goes only through the binding's `fetch`, which runs on the native SDK (`PossessioClient` on iOS, `Possessio` + OkHttp on Android). All `BK-C*` and `BK-M*` rules are applied natively: new proof per send, nonce per origin, one retry, no redirects, pinning, typed TLS errors. |
| BK-B3 | The allowed origins are fixed in the native `PossessioBridge` configuration that the app hands to the module at startup. The binding refuses a request to any other origin with `originNotAllowed` before signing anything. JS/Dart cannot add origins. |
| BK-B4 | If the native module is missing (Expo Go, a failed link, an unsupported platform), every call fails with `nativeModuleMissing`. The binding never falls back to the framework's HTTP stack or to a key in JS/Dart. |
| BK-B5 | What crosses the bridge back to JS/Dart: status, response headers, response body, `jkt`, `protection`, `x5t#S256`, certificate dates, the CSR, attestation evidence and WebAuthn responses. Never the request's `DPoP` or `Authorization` header. |
| BK-B6 | A `DPoP` header set by the caller is dropped; `Authorization` set by the caller is dropped too, and the token goes in the `accessToken` field so the native side builds `DPoP <token>` or `Bearer <token>` (BK-C7) and computes `ath`. |
| BK-B7 | Bodies cross the bridge as base64, up to 8 MiB each way by default. Streams are not supported, so every body is replayable and BK-C6 never applies. |
| BK-B8 | Attestation is bound to the session: `clientDataHash` = SHA-256 of the ASCII string `possessio-attest-v1.<challenge>.<jkt>.<spki>`, where `challenge` is the server's challenge in base64url, `jkt` is the DPoP key thumbprint and `spki` is base64url(SHA-256(SPKI)) of the installed mTLS key, or `-` when there is none (vectors `attestBinding`). `attest` uses it as the App Attest `clientDataHash` on iOS and as the Key Attestation challenge of a fresh attestation-only key on Android. When `createMtlsKey` is called with a challenge on Android, the new key's own Key Attestation uses `spki` = `-`, because the key does not exist yet; its SPKI is in the attestation leaf. A Secure Enclave key has no attestation of its own, so on iOS the app calls `attest` after installing the certificate. |
| BK-B9 | Passkey: the binding passes the server's WebAuthn options (JSON) to the platform API and returns the platform's response (JSON). The app must publish the association files (`webcredentials` in `apple-app-site-association`, `assetlinks.json`). A passkey is never a device proof (BK-W3). |
| BK-B10 | Errors have the same codes in every binding: `nativeModuleMissing`, `notConfigured`, `originNotAllowed`, `invalidUrl`, `noSession`, `keyLost`, `pinning` (with `host`), `deviceClockSuspect`, `network`, `bodyTooLarge`, `attestationUnavailable`, `passkeyCancelled`, `passkeyFailed`, `unsupported`. No error carries a token, proof, key or body. |
| BK-B11 | `startSession` creates a new DPoP key (deleting the previous one, BK-K4) and returns `jkt` for `dpop_jkt` (BK-W1). `endSession` deletes the key and the nonces. |
| BK-B12 | mTLS enrollment through the binding: `createMtlsKey` makes the key natively and returns the CSR (BK-M4) and the attestation; `installCertificate` stores the issued chain and resets connections (BK-M1). The private key never leaves the Keychain or the Keystore. |
| BK-B13 | The bridge protocol (operation names, fields, error codes) is the same for React Native and Flutter and is tested by the cases in [`contract/bridge-cases.json`](contract/bridge-cases.json) on both sides. |

### 2.1 Verifying attestation on the server

The verifier is `go/attest`: App Attest (`apple-appattest`) and Key Attestation (`android-key`), strict CBOR and DER, chains only to the configured roots and in the order sent, Apple and Google roots pinned by the SHA-256 of the DER. The `clientDataHash` of BK-B8 binds the session `jkt` and the mTLS SPKI, and the verifier always recomputes it. Enrollment (`go/enroll`) uses it through `enroll.PlatformAttestation`, which implements `InstalledKeyAttestationVerifier`. For Keycloak and JVM gateways, which call it in process, the JVM integration library `possessio-server` carries the same verifier (package `dev.possessio.server.attest`). The passkey server in the gate verifies WebAuthn, which is a different format.

| ID | Rule |
|---|---|
| BK-B14 | The attestation challenge is 32 random bytes in base64url, issued by the server for one session (`jkt`), used once and valid for at most 5 minutes (default 2). It is consumed by the first verification attempt, successful or not. An unknown, expired, reused or other-session challenge is refused before the evidence is parsed. |
| BK-B15 | The server never takes `clientDataHash` from the client. It recomputes it with BK-B8 from the challenge it issued, the session `jkt` and the SPKI of the mTLS key it knows (`-` when there is none) (vectors `attestBinding`). |
| BK-B16 | App Attest (`apple-appattest`) is accepted only if all of these hold: the attestation object is strict CBOR (definite lengths, no duplicate map keys, no trailing bytes, at most 64 KiB); `fmt` is `apple-appattest`; `x5c` (leaf, then intermediate) chains to the pinned Apple App Attestation Root CA and every certificate is valid at verification time; the leaf extension `1.2.840.113635.100.8.2` holds the nonce SHA-256(`authData` ‖ `clientDataHash`); `rpIdHash` is SHA-256(`<teamId>.<bundleId>`) from configuration; the counter is 0; `aaguid` is `appattest` followed by seven zero bytes, or `appattestdevelop` only when the development environment is enabled in configuration (off by default); the credential id equals SHA-256 of the leaf public key (uncompressed X9.62 point) and equals the `keyId` sent by the app; the COSE key in `authData` is the leaf key; the AT flag (0x40) is set; when the ED flag (0x80) is set, exactly one strict CBOR map with text keys follows the COSE key and ends `authData` (current iOS versions add one, e.g. `apple_bundle_version_01`), and without ED nothing follows the COSE key; the extensions are not trusted for any decision. The receipt is returned to the caller unverified. |
| BK-B17 | Android Key Attestation (`android-key`) is accepted only if: the chain (leaf first) verifies signature by signature up to one of the configured roots and every certificate is valid at verification time; the leaf carries the extension `1.3.6.1.4.1.11129.2.1.17`; its `attestationChallenge` equals `clientDataHash`; `attestationSecurityLevel` is TrustedEnvironment or StrongBox, unless software attestation is enabled in configuration (emulators and tests only, off by default). The result reports the security level, the attested public key and, when present, `verifiedBootState` and `deviceLocked`. The revocation status list is not fetched by the library; the deployment checks it. |
| BK-B18 | Roots come only from configuration. A root certificate inside the evidence is never used as a trust anchor. Production uses the Apple root and Google's hardware attestation roots; an emulator chain ends in a different root and is refused unless that root is configured on purpose. The library ships the official roots pinned by SHA-256 of the DER and refuses to load a copy that differs: Apple App Attestation Root CA `1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932`; Google hardware attestation roots `cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc` (RSA, serial f92009e853b6b045, 2022–2042) and `6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0` (Key Attestation CA1, EC P-384, 2025–2035). They are still passed to the configuration explicitly; there is no implicit default. Changing the list is a reviewed change to the spec and the code. **Pending:** the Apple App Attestation Root CA pin has not yet been confirmed against an independent source (only the copy downloaded from apple.com/certificateauthority); do not treat it as verified until that check is recorded. |
| BK-B19 | A refusal carries one reason (`challenge`, `malformed`, `format`, `chain`, `nonce`, `rpId`, `counter`, `environment`, `keyId`, `securityLevel`) and never the evidence. A failed verification is never turned into acceptance without attestation by the library; whether to continue without attestation is the server's policy. |

## 3. Web (`@possessio/web`)

| ID | Rule |
|---|---|
| BK-B20 | The DPoP key is WebCrypto ECDSA P-256, generated with `extractable: false` and kept as a `CryptoKey` in IndexedDB. Its `protection` is `browser`; the SDK never reports it as hardware. |
| BK-B21 | Proofs follow BK-J and BK-P exactly and are tested against the same vectors (`thumbprints`, `rfc7638`, `htu`, `htuInvalid`, `ath`, `proof`). WebCrypto already returns R ‖ S, so the `der` vectors do not apply. |
| BK-B22 | The client follows BK-C1 to BK-C7: new proof per send, nonce per origin, at most one retry, `redirect: "manual"` with DPoP, and a non-replayable body (a `ReadableStream`) disables the retry. A cross-origin API must allow the `DPoP` and `Authorization` request headers in CORS and expose `DPoP-Nonce`, `WWW-Authenticate` and `Date`; without that the browser hides them and the nonce and clock rules cannot work. |
| BK-B23 | No mTLS on the Web. A Web `jkt` binds tokens to the browser session; it is never registered as a device (BK-S5). The server records the session as assurance level `browser`. |
| BK-B24 | DBSC is done by the browser. The SDK adds nothing in the page; the server side is `possessio-dbsc` and the gate (`BK-D*`). |
| BK-B25 | One key per login session: `startSession` replaces the key, `endSession` deletes it. Storage cleared by the user or the browser (for example Safari deleting script storage after days without interaction) means a lost key and a new login, never a silent new key with the old tokens. |
| BK-B26 | The client refuses origins outside its `allowedOrigins`. In the browser this guards against mistakes and confused-deputy calls, not against script running on the page (ST-104). |
| BK-B27 | Passkey helpers convert the server's WebAuthn options JSON to the browser types and the response back to JSON, using `parseCreationOptionsFromJSON` and `toJSON` when the browser has them. |
| BK-B28 | No attestation on the Web: the SDK exposes no attestation call and the server does not ask a browser for one. |
| BK-B29 | Errors reuse the BK-B10 codes that apply (`originNotAllowed`, `invalidUrl`, `noSession`, `keyLost`, `network`, `passkeyCancelled`, `passkeyFailed`, `unsupported`). |

## 4. Threats

Same format as [suite/threat-model.md](suite/threat-model.md). TB1 is the client boundary.

| ID | TB | STRIDE | Threat | Mitigation | Rules | P×I | Risk |
|---|---|---|---|---|---|---|---|
| ST-98 | TB1 | S, E | A compromised JS/Dart bundle (over-the-air update, malicious package) uses the binding as a signing oracle for another origin | Origins fixed natively; no raw-sign or proof-export call; the proof is made inside the native send | BK-B1, BK-B3 | 3×4 | High |
| ST-99 | TB1 | S, E | The app sends a protected call through the framework's stack (`fetch`, `dio`, `Image`) and the request goes without mTLS or DPoP | The server refuses it (BK-S1); the binding has no bearer fallback for protected origins; docs list the stacks that do not apply | BK-B2, BK-S1 | 4×2 | Medium |
| ST-100 | TB1 | I | Tokens or proofs leak through JS/Dart debugging tools (network inspectors, logs, crash reports) | Proof never crosses the bridge; request headers are not returned; errors carry no secrets | BK-B5, BK-B10 | 3×3 | Medium |
| ST-101 | TB1 | S | Attestation evidence is produced for a key other than the session key and replayed with a stolen key | `clientDataHash` binds challenge, `jkt` and mTLS SPKI; the server recomputes it | BK-B8 | 2×4 | Medium |
| ST-102 | TB1 | E | The binding silently falls back to a JS/Dart key or to the framework's HTTP stack when the native module is missing | Every call fails with `nativeModuleMissing`; there is no JS/Dart key implementation in the packages | BK-B4 | 2×4 | Medium |
| ST-103 | TB1 | T | Code that exports the key to feed `dart:io` `SecurityContext` or a JS TLS library is added "to make mTLS work" | No export API; hardware keys cannot be exported anyway; any such change breaks BK-B1 and is refused in review | BK-B1 | 2×4 | Medium |
| ST-104 | TB1 | S, E | Web: script injected in the page (XSS, a compromised third-party script) uses the non-extractable key while the page is open | CSP and Trusted Types; short token lifetime; step-up for sensitive operations (BK-W4); residual: a non-extractable key prevents copying, not use in place | BK-B20, BK-B26 | 3×4 | High |
| ST-105 | TB1 | S | Web: malware copies the browser profile, and with it the WebCrypto key, to another computer | Web `jkt` is never a device (BK-B23); DBSC keeps the cookie session bound where the browser uses a TPM; assurance level `browser` | BK-B23, BK-D9 | 2×4 | Medium |
| ST-106 | TB1 | E | Web: a browser without DBSC is used to keep a stolen cookie session alive | Behavior-based detection and `unsupported_browser` in `enforce` | BK-D40 | 3×3 | Medium |
| ST-107 | TB1 | T, I | On a rooted or jailbroken device, instrumentation (Frida and similar) hooks the bridge to read tokens or drive requests | Same residual risk as the native SDK: the key stays in hardware, attestation flags the device, tokens stay short | BK-B8, BK-K2 | 2×3 | Medium |
| ST-108 | TB1 | D | Web: the browser clears IndexedDB and the app silently creates a new key under old tokens | Lost key means a new login; tokens bound to the old `jkt` fail closed | BK-B25 | 3×2 | Medium |
| ST-109 | TB1 | I | A large response body copied through the bridge exhausts memory on low-end devices | 8 MiB default limit each way, `bodyTooLarge` error | BK-B7 | 2×2 | Low |
| ST-210 | TB7 | S | An attestation object captured from one session is replayed in another, or twice | Single-use challenge bound to the session; `clientDataHash` recomputed by the server with the session `jkt` and SPKI | BK-B14, BK-B15 | 3×4 | High |
| ST-211 | TB7 | S | Evidence produced by a different app (another team or bundle id) is presented as ours | `rpIdHash` compared with the configured app id | BK-B16 | 2×4 | Medium |
| ST-212 | TB7 | E | A development-environment App Attest object is accepted in production | `appattestdevelop` refused unless enabled in configuration, off by default | BK-B16 | 3×3 | Medium |
| ST-213 | TB7 | S | A forged chain ending in a self-made root, or a root placed inside `x5c`, passes verification | Roots pinned in configuration; roots in the evidence ignored | BK-B18 | 2×5 | High |
| ST-214 | TB7 | D, T | Crafted CBOR or DER exhausts the parser or is read differently by two parsers | Strict decoder: definite lengths, no duplicate keys, no trailing bytes, size and depth limits | BK-B16 | 2×3 | Medium |
| ST-215 | TB7 | S | An emulator or a software-only Key Attestation is accepted as hardware | Security level checked; software allowed only by configuration; emulator roots are not Google's | BK-B17, BK-B18 | 3×4 | High |
| ST-216 | TB7 | S | A leaked attestation key of a device model (revoked by Google) still signs valid-looking chains | Deployment checks Google's revocation status list; the library documents that it does not | BK-B17 | 2×4 | Medium (residual) |

## 5. Tests

- React Native and Flutter: the native bridge cores (`kotlin/bridge`, `swift/Sources/PossessioBridge`) are tested against `spec/vectors` (thumbprint, `htu`, `htuInvalid`, `ath`, `attestBinding`), and the Kotlin core's proofs are checked by the JVM integration's validator. The JS and Dart layers are tested against `contract/bridge-cases.json`, generated by `bun tools/contract/bridge.ts`.
- Web: `web/` is tested against `spec/vectors` directly (`bun test`), and `bun run test:browser` checks in a real Chromium that the IndexedDB key survives a reload, cannot be exported and signs proofs that verify.
- Attestation on the server: `go/attest` and the JVM integration library are tested against `spec/vectors/attestation.json`, made by `bun tools/vectors/generate.ts` with OpenSSL: a synthetic App Attest chain and a synthetic Key Attestation chain under test roots, which the tests inject in place of the Apple and Google roots, plus one negative case per check. The real objects from a device and an emulator are checked locally and never committed.

## 6. Acceptance criteria

1. No public JS, Dart or Web API returns a private key, a raw signature or a DPoP proof (BK-B1).
2. A binding request to an origin not configured natively is refused before signing (BK-B3).
3. With the native module missing, every call fails and no request is sent (BK-B4).
4. The proof made through the bridge validates in the JVM integration's validator, with the vector `jkt` (BK-B2).
5. `clientDataHash` matches the `attestBinding` vectors on every platform (BK-B8).
6. The Web SDK passes the `thumbprints`, `rfc7638`, `htu`, `htuInvalid` and `ath` vectors, and its key cannot be exported (BK-B20, BK-B21).
7. With DPoP on, the Web client never follows a redirect and retries at most once (BK-B22).
8. The server refuses attestation evidence whose challenge is unknown, expired, reused or from another session, and recomputes `clientDataHash` itself (BK-B14, BK-B15).
9. Every negative case in `attestation.json` is refused with its expected reason, and the valid App Attest and Key Attestation cases pass only with their configured roots (BK-B16 to BK-B19).
