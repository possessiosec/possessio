# Inicio rápido: iOS y otras plataformas Apple

[English](../../getting-started/ios.md) · [Português (Brasil)](../../pt-BR/getting-started/ios.md) · **Español** · [简体中文](../../zh-Hans/getting-started/ios.md)

> Traducción de la versión en inglés. Si difieren, prevalece la [versión en inglés](../../getting-started/ios.md).

Requisitos: Xcode 26+, Swift 6. Plataformas: iOS 16+, macOS 13+, watchOS 9+, tvOS 16+, visionOS 1+. El paquete no tiene dependencias en tiempo de ejecución.

## 1. Agregue el paquete

```swift
// Package.swift
dependencies: [
    .package(url: "<URL del repositorio>", from: "0.1.0"),
],
targets: [
    .target(name: "App", dependencies: [.product(name: "Possessio", package: "possessio")]),
]
```

En Xcode: File > Add Package Dependencies, y pegue la URL del repositorio.

## 2. Solo DPoP

### Cree una clave en el login

Cree una clave nueva al inicio de cada login. `createNew()` borra la clave anterior del mismo service y account.

```swift
import Possessio

let keys = KeychainDPoPKeyStore(service: "com.example.app.dpop")
let key = try keys.createNew()          // Secure Enclave; software en el Simulador
log("dpop_key_protection", key.protection.rawValue)
```

Pase `requireSecureEnclave: true` si su política rechaza claves en software. En dispositivos sin Secure Enclave lanza `PossessioError.secureEnclaveUnavailable`.

En los arranques siguientes, vuelva a cargarla:

```swift
do {
    if let key = try keys.load() { /* reutilizar */ } else { /* sin sesión: mostrar el login */ }
} catch {
    // El blob no se puede abrir (restauración en otro dispositivo, reinicio del Secure Enclave).
    // Trate la clave como perdida: borre los tokens y envíe al usuario al login.
}
```

### Arme el cliente

```swift
let client = PossessioClient(configuration: .init(
    dpop: DPoPConfiguration(key: key),
    serverTrust: nil   // o su pinning actual, vea abajo
))
```

Use un `PossessioClient` por sesión de login y reutilícelo. Guarda el reloj corregido y los nonces por origen.

### Obtenga un token vinculado a DPoP

Llame al token endpoint sin `accessToken`. La prueba va en el encabezado `DPoP`; el servidor de autorización responde con `token_type: DPoP` y pone `cnf.jkt` en el token.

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

Si su servidor de autorización también vincula el authorization code, envíe `dpop_jkt` en la solicitud de autorización (o de PAR):

```swift
let dpopJKT = key.publicJWK.thumbprint
```

Renueve el token de la misma forma: `grant_type=refresh_token`, sin `accessToken`, mismo cliente.

### Llame a la API

```swift
let request = URLRequest(url: URL(string: "https://api.example.com/v1/accounts")!)
let (data, response) = try await client.data(for: request, accessToken: accessToken)
```

El cliente define `Authorization: DPoP <token>`, firma una prueba con `ath`, aplica el nonce guardado y reintenta una vez ante `use_dpop_nonce` o una corrección de reloj. Nunca reintenta `invalid_token`: ejecute su refresh (single-flight, para que las llamadas concurrentes esperen un único refresh) y vuelva a llamar.

### Logout

```swift
keys.delete()
await client.configuration.dpop?.nonces.removeAll()
// borre los tokens guardados
```

## 3. Agregar mTLS

mTLS necesita una CA de dispositivos y un endpoint de enrolamiento. Vea [Requisitos del servidor](../server-requirements.md#4-servicio-de-enrolamiento).

### Enrolamiento

```swift
let store = KeychainIdentityStore(namespace: "com.example.app.mtls")
let generation = UUID().uuidString            // nueva en cada enrolamiento y renovación

// 1. Clave de esta generación (Secure Enclave cuando exista).
let (mtlsKey, protection) = try store.createKey(generation: generation)

// 2. CSR (PKCS#10), firmado dentro del Secure Enclave.
let csr = try CertificateSigningRequest.make(
    publicKeyX963: KeychainIdentityStore.publicKeyX963(of: mtlsKey),
    sign: { try KeychainIdentityStore.signCSR($0, with: mtlsKey) })

// 3. Envíe el CSR, con una aserción de App Attest, a su servicio de enrolamiento
//    por el cliente protegido con DPoP. Devuelve el certificado (DER) y las intermedias.
let (certDER, intermediates) = try await enroll(csr: csr, using: client)

// 4. Guarde el certificado; el Keychain lo une con la clave en una SecIdentity.
try store.storeCertificate(der: certDER, generation: generation)
guard let identity = try store.identity(certificateDER: certDER, intermediates: intermediates)
else { throw EnrollmentError.identityNotFound }
```

Persista `generation` (por ejemplo en `UserDefaults`) para encontrarla y borrarla después.

### Use la identidad

```swift
let identities = MutableIdentityProvider(identity)

let client = PossessioClient(configuration: .init(
    dpop: DPoPConfiguration(key: key),                  // mantenga DPoP activo, o pase nil
    mtls: MTLSConfiguration(identityProvider: identities)
))
```

La identidad se lee en cada handshake TLS. Sin ella, el handshake continúa sin certificado de cliente, y un host que exige mTLS lo rechazará.

### Renovación

Renueve bastante antes del vencimiento (por ejemplo a dos tercios del período de validez):

```swift
let next = UUID().uuidString
// ... createKey(generation: next), CSR, enrolamiento, storeCertificate, identity(...) como arriba
identities.set(newIdentity)
client.resetConnections()          // descarta conexiones del pool y sesiones TLS reanudadas
store.delete(generation: previous)
```

Sin `resetConnections()`, las conexiones existentes y las sesiones TLS reanudadas siguen presentando el certificado antiguo.

Como el token está vinculado al certificado por `cnf.x5t#S256`, un token emitido con el certificado antiguo deja de coincidir después de la renovación. Renueve el token por la conexión nueva justo después de `resetConnections()`.

## 4. Confianza en el servidor (pinning)

`serverTrust` recibe su propio `ServerTrustEvaluator`. Solo recibe desafíos de confianza en el servidor; los desafíos de certificado de cliente los maneja la biblioteca.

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

Pase `nil` para usar la evaluación por defecto del sistema.

## 5. Reinstalaciones

El Keychain de iOS sobrevive a la eliminación de la app; `UserDefaults` no. En el primer arranque después de una reinstalación, borre lo que dejó la instalación anterior:

```swift
ReinstallGuard.runOnFirstLaunch(marker: "possessio.installed") {
    keys.delete()
    if let old = storedGeneration { store.delete(generation: old) }
    deleteStoredTokens()
}
```

## 6. Transporte propio y pruebas

`PossessioClient(configuration:transport:)` acepta cualquier `HTTPTransport`. Úselo en pruebas unitarias o para conectar otra pila HTTP. Con un transporte propio, mTLS y pinning pasan a ser responsabilidad del transporte.

## Lista de verificación

- [ ] Clave DPoP nueva en cada login, borrada en el logout.
- [ ] `key.protection` enviado a la telemetría.
- [ ] Token endpoint y refresh llamados con el mismo `PossessioClient`, sin `accessToken`.
- [ ] Refresh single-flight ante `invalid_token`.
- [ ] Ningún endpoint que dependa de redirecciones en hosts protegidos con DPoP.
- [ ] (mTLS) Renovación antes del vencimiento, seguida de `resetConnections()` y un refresh del token.
- [ ] `ReinstallGuard` en el primer arranque.
- [ ] Probado en un dispositivo físico: el Simulador no tiene Secure Enclave.

Siguiente: [Referencia de la API (Swift)](../api/swift.md).
