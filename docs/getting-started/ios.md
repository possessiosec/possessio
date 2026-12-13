# Getting started: iOS and other Apple platforms

**English** · [Português (Brasil)](../pt-BR/getting-started/ios.md) · [Español](../es/getting-started/ios.md) · [简体中文](../zh-Hans/getting-started/ios.md)

Requirements: Xcode 26+, Swift 6. Platforms: iOS 16+, macOS 13+, watchOS 9+, tvOS 16+, visionOS 1+. The package has no runtime dependencies.

## 1. Add the package

```swift
// Package.swift
dependencies: [
    .package(url: "<repository URL>", from: "0.1.0"),
],
targets: [
    .target(name: "App", dependencies: [.product(name: "Possessio", package: "possessio")]),
]
```

In Xcode: File > Add Package Dependencies, then paste the repository URL.

## 2. DPoP only

### Create a key at login

Create a new key at the start of every login. `createNew()` deletes the previous key for the same service and account.

```swift
import Possessio

let keys = KeychainDPoPKeyStore(service: "com.example.app.dpop")
let key = try keys.createNew()          // Secure Enclave; software on the Simulator
log("dpop_key_protection", key.protection.rawValue)
```

Pass `requireSecureEnclave: true` if your policy refuses software keys. It throws `PossessioError.secureEnclaveUnavailable` on devices without one.

On later launches, reload it:

```swift
do {
    if let key = try keys.load() { /* reuse */ } else { /* no session: show login */ }
} catch {
    // The blob cannot be opened (restore to another device, Secure Enclave reset).
    // Treat the key as lost: delete tokens and send the user to login.
}
```

### Build the client

```swift
let client = PossessioClient(configuration: .init(
    dpop: DPoPConfiguration(key: key),
    serverTrust: nil   // or your existing pinning, see below
))
```

Use one `PossessioClient` per login session and reuse it. It holds the corrected clock and the per-origin nonces.

### Get a DPoP-bound token

Call the token endpoint without `accessToken`. The proof goes in the `DPoP` header; the authorization server answers with `token_type: DPoP` and puts `cnf.jkt` in the token.

```swift
var token = URLRequest(url: URL(string: "https://auth.example.com/oauth2/token")!)
token.httpMethod = "POST"
token.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
token.httpBody = formEncoded([
    "grant_type": "authorization_code", "code": code,
    "redirect_uri": redirectURI, "client_id": clientID, "code_verifier": verifier,
])
let (body, response) = try await client.data(for: token)
```

If your authorization server supports binding the authorization code too, send `dpop_jkt` in the authorization (or PAR) request:

```swift
let dpopJKT = key.publicJWK.thumbprint
```

Refresh the token the same way: `grant_type=refresh_token`, no `accessToken`, same client.

### Call the API

```swift
let request = URLRequest(url: URL(string: "https://api.example.com/v1/accounts")!)
let (data, response) = try await client.data(for: request, accessToken: accessToken)
```

The client sets `Authorization: DPoP <token>`, signs a proof with `ath`, applies the stored nonce and retries once on `use_dpop_nonce` or a clock correction. It never retries `invalid_token`: run your refresh (single-flight, so concurrent calls wait for one refresh) and call again.

### Logout

```swift
keys.delete()
await client.configuration.dpop?.nonces.removeAll()
// delete your stored tokens
```

## 3. Adding mTLS

mTLS needs a device CA and an enrollment endpoint. See [Server requirements](../server-requirements.md#4-enrollment-service).

### Enroll

```swift
let store = KeychainIdentityStore(namespace: "com.example.app.mtls")
let generation = UUID().uuidString            // new on every enrollment and renewal

// 1. Key for this generation (Secure Enclave when available).
let (mtlsKey, protection) = try store.createKey(generation: generation)

// 2. CSR (PKCS#10), signed inside the Secure Enclave.
let csr = try CertificateSigningRequest.make(
    publicKeyX963: KeychainIdentityStore.publicKeyX963(of: mtlsKey),
    sign: { try KeychainIdentityStore.signCSR($0, with: mtlsKey) })

// 3. Send the CSR, with an App Attest assertion, to your enrollment service
//    over the DPoP-protected client. It returns the certificate (DER) and intermediates.
let (certDER, intermediates) = try await enroll(csr: csr, using: client)

// 4. Store the certificate; the Keychain pairs it with the key into a SecIdentity.
try store.storeCertificate(der: certDER, generation: generation)
guard let identity = try store.identity(certificateDER: certDER, intermediates: intermediates)
else { throw EnrollmentError.identityNotFound }
```

Persist `generation` (for example in `UserDefaults`) so you can find and delete it later.

### Use the identity

```swift
let identities = MutableIdentityProvider(identity)

let client = PossessioClient(configuration: .init(
    dpop: DPoPConfiguration(key: key),                  // keep DPoP on, or pass nil
    mtls: MTLSConfiguration(identityProvider: identities)
))
```

The identity is read on every TLS handshake. Without one, the handshake continues without a client certificate, and a host that requires mTLS will refuse it.

### Renew

Renew well before expiry (for example at two thirds of the validity period):

```swift
let next = UUID().uuidString
// ... createKey(generation: next), CSR, enroll, storeCertificate, identity(...) as above
identities.set(newIdentity)
client.resetConnections()          // drop pooled connections and resumed TLS sessions
store.delete(generation: previous)
```

Without `resetConnections()`, existing connections and resumed TLS sessions keep presenting the old certificate.

Because the token is bound to the certificate through `cnf.x5t#S256`, a token issued under the old certificate stops matching after renewal. Refresh the token over the new connection right after `resetConnections()`.

## 4. Server trust (pinning)

`serverTrust` takes your own `ServerTrustEvaluator`. It only receives server trust challenges; client certificate challenges are handled by the library.

```swift
struct Pinning: ServerTrustEvaluator {
    func evaluate(_ challenge: URLAuthenticationChallenge) -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        guard let trust = challenge.protectionSpace.serverTrust, isPinned(trust) else {
            return (.cancelAuthenticationChallenge, nil)
        }
        return (.useCredential, URLCredential(trust: trust))
    }
}
```

Pass `nil` to use the system's default evaluation.

## 5. Reinstalls

The iOS Keychain survives app deletion; `UserDefaults` does not. On first launch after a reinstall, delete what the previous installation left behind:

```swift
ReinstallGuard.runOnFirstLaunch(marker: "possessio.installed") {
    keys.delete()
    if let old = storedGeneration { store.delete(generation: old) }
    deleteStoredTokens()
}
```

## 6. Custom transport and tests

`PossessioClient(configuration:transport:)` accepts any `HTTPTransport`. Use it in unit tests, or to plug another HTTP stack. With a custom transport, mTLS and pinning are the transport's responsibility.

## Checklist

- [ ] New DPoP key at every login, deleted at logout.
- [ ] `key.protection` sent to telemetry.
- [ ] Token endpoint and refresh called through the same `PossessioClient`, without `accessToken`.
- [ ] Single-flight refresh on `invalid_token`.
- [ ] No redirect-dependent endpoints on DPoP-protected hosts.
- [ ] (mTLS) Renewal before expiry, followed by `resetConnections()` and a token refresh.
- [ ] `ReinstallGuard` on first launch.
- [ ] Tested on a physical device: the Simulator has no Secure Enclave.

Next: [API reference (Swift)](../api/swift.md).
