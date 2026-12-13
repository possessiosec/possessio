# API reference: Swift (`Possessio`)

**English** · [Português (Brasil)](../pt-BR/api/swift.md) · [Español](../es/api/swift.md) · [简体中文](../zh-Hans/api/swift.md)

`import Possessio`. All public types are `Sendable`. Errors are `PossessioError` and never carry key material, tokens or proofs.

## Client

### `PossessioClient`

The HTTP client for protected APIs. Applies DPoP and/or mTLS according to the configuration.

| Member | Description |
|---|---|
| `init(configuration: PossessioConfiguration, sessionConfiguration: URLSessionConfiguration = .ephemeral)` | Client over `URLSession`, with the delegate that applies mTLS, pinning and the redirect rule |
| `init(configuration: PossessioConfiguration, transport: any HTTPTransport)` | Client over your own transport. mTLS and pinning become the transport's job |
| `data(for: URLRequest, accessToken: String? = nil) async throws -> (Data, HTTPURLResponse)` | Sends the request. With DPoP: `Authorization: DPoP <token>`, new proof per send, nonce and clock handling, at most one retry. Without DPoP: `Authorization: Bearer <token>`. Pass `nil` at the token endpoint |
| `resetConnections()` | Replaces the `URLSession` so pooled connections and resumed TLS sessions are dropped. Call after renewing or revoking the mTLS certificate |
| `configuration` | The configuration in use |

### `PossessioConfiguration`

| Member | Description |
|---|---|
| `init(dpop: DPoPConfiguration? = nil, mtls: MTLSConfiguration? = nil, serverTrust: (any ServerTrustEvaluator)? = nil)` | Each layer is optional |
| `followsRedirects: Bool` | `false` when DPoP is on |

### `DPoPConfiguration`

| Member | Description |
|---|---|
| `init(key: any DPoPSigningKey, clock: ServerClock = ServerClock(), nonces: NonceStore = NonceStore(), skewRetryThreshold: TimeInterval = 5)` | `skewRetryThreshold`: how far (seconds) the server `Date` must move the clock for an `invalid_dpop_proof` to be retried |
| `factory`, `nonces`, `clock`, `skewRetryThreshold` | Components in use |

### `MTLSConfiguration`

| Member | Description |
|---|---|
| `init(identityProvider: any ClientIdentityProvider)` | The identity is read on every handshake |

### `HTTPTransport`, `URLSessionTransport`

`protocol HTTPTransport: Sendable { func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) }`. `URLSessionTransport` is the default implementation.

### `ServerTrustEvaluator`

`func evaluate(_ challenge: URLAuthenticationChallenge) -> (URLSession.AuthChallengeDisposition, URLCredential?)`. Receives only server trust challenges. `nil` in the configuration means default system evaluation.

## DPoP keys

### `DPoPSigningKey`

| Member | Description |
|---|---|
| `publicJWK: ECPublicJWK` | Public key as JWK |
| `protection: KeyProtection` | Where the private key lives |
| `sign(_ message: Data) throws -> Data` | ECDSA P-256 with SHA-256, returns raw R ‖ S (64 bytes) |

Implementations:

| Type | Description |
|---|---|
| `SecureEnclaveP256SigningKey(privateKey:)` | CryptoKit Secure Enclave key. Not on tvOS |
| `SoftwareP256SigningKey(privateKey: = .init())` | CryptoKit software key. Tests and fallback |
| `SecKeyP256SigningKey(privateKey: SecKey, protection:) throws` | Any `SecKey` in the Keychain |

### `KeyProtection`

`secureEnclave`, `software`. `String` raw values, `Codable`. Report it to telemetry.

### `KeychainDPoPKeyStore`

Stores the session's DPoP key as a Keychain item with `AfterFirstUnlockThisDeviceOnly` (no backup, no migration).

| Member | Description |
|---|---|
| `init(service: String, account: String = "session-key")` | `service` identifies your app, for example `com.example.app.dpop` |
| `createNew(requireSecureEnclave: Bool = false) throws -> any DPoPSigningKey` | Deletes the previous key, creates a new one (Secure Enclave when available). Throws `.secureEnclaveUnavailable` if required and absent |
| `load() throws -> (any DPoPSigningKey)?` | Current key or `nil`. Throws if the stored blob cannot be opened: treat as a lost key |
| `delete()` | Removes the key |

### `ReinstallGuard`

`static func runOnFirstLaunch(defaults: UserDefaults = .standard, marker: String, cleanup: () throws -> Void) rethrows -> Bool`. Runs `cleanup` once per installation and returns `true` if it ran.

## DPoP building blocks

### `DPoPProofFactory`

| Member | Description |
|---|---|
| `init(key:, clock: = ServerClock(), jti: @Sendable () -> String = UUID)` | `jti` is injectable for tests only |
| `makeProof(method: String, url: URL, accessToken: String? = nil, nonce: String? = nil) throws -> String` | Compact JWS. New `jti` on every call |

### `DPoP`

| Member | Description |
|---|---|
| `static htu(for: URL) throws -> String` | Normalized `htu` (`BK-P5`) |
| `static ath(for: String) -> String` | `base64url(SHA-256(token))` |

### `ServerClock`

| Member | Description |
|---|---|
| `init(now: @Sendable () -> Date = { Date() })` | |
| `epochSeconds() -> Int` | Device time plus server offset |
| `update(dateHeader: String?) -> TimeInterval` | Parses an IMF-fixdate `Date` header; returns how much the offset moved (0 if invalid) |
| `currentOffset: TimeInterval` | |

### `NonceStore` (actor)

| Member | Description |
|---|---|
| `nonce(for: URL) -> String?` | Last nonce for the URL's origin (scheme + host + port) |
| `store(_ nonce: String, for: URL)` | |
| `removeAll()` | Call at logout |

### `DPoPChallenge`

`useNonce`, `invalidProof`, `invalidToken`, `none`. `static classify(statusCode: Int, wwwAuthenticate: String?, body: Data) -> DPoPChallenge` reads `401` + `WWW-Authenticate: DPoP error=…` or `400` + JSON `{"error":…}`.

## mTLS

### `ClientIdentity`

| Member | Description |
|---|---|
| `init(identity: SecIdentity, intermediates: [SecCertificate] = [])` | Intermediates are sent in the handshake; never include the root |
| `certificateDER: Data?` | Device certificate |
| `x5tS256: String?` | `cnf.x5t#S256` of the device certificate |

### `ClientIdentityProvider`

`func currentIdentity() -> ClientIdentity?`, called on every handshake. Implementations: `FixedIdentityProvider(_:)` and `MutableIdentityProvider(_:)` with `set(_:)` for enrollment, renewal and revocation.

### `KeychainIdentityStore`

| Member | Description |
|---|---|
| `init(namespace: String)` | Prefix for key tags and certificate labels |
| `createKey(generation: String, requireSecureEnclave: Bool = false) throws -> (SecKey, KeyProtection)` | Permanent key for one generation; Secure Enclave when available |
| `static publicKeyX963(of: SecKey) throws -> Data` | Uncompressed public point for the CSR |
| `static signCSR(_ tbs: Data, with: SecKey) throws -> Data` | DER ECDSA signature over the CSR info |
| `storeCertificate(der: Data, generation: String) throws` | The Keychain pairs it with the key into a `SecIdentity` |
| `identity(certificateDER: Data, intermediates: [SecCertificate] = []) throws -> ClientIdentity?` | Identity whose certificate is exactly `certificateDER` |
| `delete(generation: String)` | Removes key and certificate |

### `CertificateSigningRequest`

| Member | Description |
|---|---|
| `static make(publicKey: P256.Signing.PublicKey, commonName: String? = nil, sign: (Data) throws -> Data) throws -> Data` | PKCS#10 DER |
| `static make(publicKeyX963: Data, commonName: String? = nil, sign:) throws -> Data` | Same, from an X9.63 point. `sign` returns a DER ECDSA signature |
| `static split(_ csr: Data) throws -> (info: Data, signature: Data)` | For tests and servers |

The CSR has an empty subject (or only CN), a P-256 SPKI, empty attributes and `ecdsa-with-SHA256` (`BK-M4`).

### `CertificateThumbprint`

`static x5tS256(der: Data) -> String` and `static x5tS256(sha256Hex: String) throws -> String` (from an XFCC `Hash`).

## Encoding

| Type | Members |
|---|---|
| `ECPublicJWK` | `init(x:y:) throws`, `init(publicKey:)`, `init(x963:) throws`, `kty`, `crv`, `x`, `y`, `canonicalJSON`, `thumbprint` |
| `Base64URL` | `encode(_:)`, `decode(_:) throws` (no padding) |
| `ECDSASignature` | `raw(fromDER:) throws`, `der(fromRaw:) throws` |

## Pinning and TLS errors

| Type | Description |
|---|---|
| `PinSet(_ pins: [String: Set<String>]) throws` | Host → SPKI pins (base64 SHA-256 of SubjectPublicKeyInfo). At least 2 per host: current key and an offline backup (`BK-C8`). `pins(for:)` |
| `SPKIPinningEvaluator(pinSet:requireSystemTrust:)` | `ServerTrustEvaluator`: system evaluation with the host name, then some certificate of the chain must match a pin. Unpinned hosts get system evaluation only. `check(trust:host:)`, `takeFailure(for:)` |
| `PinningError` | `systemTrustFailed`, `certificateDateInvalid`, `noPinMatch` (with host) |
| `X509.subjectPublicKeyInfo(_:)`, `X509.spkiSHA256(_:)` | SPKI and pin from a certificate DER |
| `PossessioClient.serverClockOffset` | Current server clock offset in seconds (`BK-C9`) |
| `CertificateDateClassifier.classify(chain:at:)`, `classify(trust:at:)`, `X509.validity(_:)` | Explicit date classification (`valid`, `notYetValid`, `expired`). `SPKIPinningEvaluator` checks dates first, so a date failure becomes `deviceClockSuspect`, never a refused certificate (`BK-C9`) |

## Certificate renewal

`RenewalPolicy(baseDelay:maxDelay:jitter:random:)`, `decide(now:window:state:)` → `RenewalDecision` (`notYet`, `wait`, `renewNow`, `expired`), `backoff(failures:)`; `RenewalWindow`, `RenewalState` (persist between app launches); `RetryAfter.parse(_:now:)`, `RetryAfter.applies(toStatus:)` (`BK-M5`).

## Errors

`PossessioError`: `invalidBase64URL`, `invalidKey(String)`, `invalidSignature(String)`, `invalidURL`, `keychain(status: Int32)`, `secureEnclaveUnavailable`, `encoding(String)`, `invalidPinSet(host:)`, `pinning(host:)` (the handshake was cancelled by the pinning evaluator), `deviceClockSuspect` (TLS failed on certificate dates: show a "check your clock" message, do not wipe identity or ask for login).
