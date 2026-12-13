# Início rápido: iOS e outras plataformas Apple

[English](../../getting-started/ios.md) · **Português (Brasil)** · [Español](../../es/getting-started/ios.md) · [简体中文](../../zh-Hans/getting-started/ios.md)

Requisitos: Xcode 26+, Swift 6. Plataformas: iOS 16+, macOS 13+, watchOS 9+, tvOS 16+, visionOS 1+. O pacote não tem dependências em runtime.

## 1. Adicione o pacote

```swift
// Package.swift
dependencies: [
    .package(url: "<URL do repositório>", from: "0.1.0"),
],
targets: [
    .target(name: "App", dependencies: [.product(name: "Possessio", package: "possessio")]),
]
```

No Xcode: File > Add Package Dependencies, e cole a URL do repositório.

## 2. Só DPoP

### Crie uma chave no login

Crie uma chave nova no início de cada login. `createNew()` apaga a chave anterior do mesmo service e account.

```swift
import Possessio

let keys = KeychainDPoPKeyStore(service: "com.example.app.dpop")
let key = try keys.createNew()          // Secure Enclave; software no Simulador
log("dpop_key_protection", key.protection.rawValue)
```

Passe `requireSecureEnclave: true` se a sua política recusa chaves em software. Em aparelhos sem Secure Enclave, a chamada lança `PossessioError.secureEnclaveUnavailable`.

Nos launches seguintes, recarregue a chave:

```swift
do {
    if let key = try keys.load() { /* reaproveita */ } else { /* sem sessão: mostra o login */ }
} catch {
    // O blob não abre (restauração em outro aparelho, reset do Secure Enclave).
    // Trate como chave perdida: apague os tokens e mande o usuário para o login.
}
```

### Monte o cliente

```swift
let client = PossessioClient(configuration: .init(
    dpop: DPoPConfiguration(key: key),
    serverTrust: nil   // ou o seu pinning atual, veja abaixo
))
```

Use um `PossessioClient` por sessão de login e reaproveite. Ele guarda o relógio corrigido e os nonces por origem.

### Obtenha um token vinculado ao DPoP

Chame o token endpoint sem `accessToken`. O proof vai no cabeçalho `DPoP`; o servidor de autorização responde com `token_type: DPoP` e grava `cnf.jkt` no token.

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

Se o servidor de autorização também vincula o authorization code, mande `dpop_jkt` na requisição de autorização (ou de PAR):

```swift
let dpopJKT = key.publicJWK.thumbprint
```

Renove o token do mesmo jeito: `grant_type=refresh_token`, sem `accessToken`, mesmo cliente.

### Chame a API

```swift
let request = URLRequest(url: URL(string: "https://api.example.com/v1/accounts")!)
let (data, response) = try await client.data(for: request, accessToken: accessToken)
```

O cliente define `Authorization: DPoP <token>`, assina um proof com `ath`, aplica o nonce guardado e repete uma vez em `use_dpop_nonce` ou na correção de relógio. Ele nunca repete `invalid_token`: rode o seu refresh (single-flight, para que chamadas concorrentes esperem um único refresh) e chame de novo.

### Logout

```swift
keys.delete()
await client.configuration.dpop?.nonces.removeAll()
// apague os tokens guardados
```

## 3. Acrescentando mTLS

O mTLS precisa de uma CA de dispositivos e de um endpoint de matrícula. Veja [Requisitos de servidor](../server-requirements.md#4-serviço-de-matrícula).

### Matrícula

```swift
let store = KeychainIdentityStore(namespace: "com.example.app.mtls")
let generation = UUID().uuidString            // nova a cada matrícula e renovação

// 1. Chave desta geração (Secure Enclave quando houver).
let (mtlsKey, protection) = try store.createKey(generation: generation)

// 2. CSR (PKCS#10), assinado dentro do Secure Enclave.
let csr = try CertificateSigningRequest.make(
    publicKeyX963: KeychainIdentityStore.publicKeyX963(of: mtlsKey),
    sign: { try KeychainIdentityStore.signCSR($0, with: mtlsKey) })

// 3. Mande o CSR, com uma asserção do App Attest, ao seu serviço de matrícula
//    pelo cliente protegido por DPoP. Ele devolve o certificado (DER) e as intermediárias.
let (certDER, intermediates) = try await enroll(csr: csr, using: client)

// 4. Grave o certificado; a Keychain junta com a chave numa SecIdentity.
try store.storeCertificate(der: certDER, generation: generation)
guard let identity = try store.identity(certificateDER: certDER, intermediates: intermediates)
else { throw EnrollmentError.identityNotFound }
```

Guarde `generation` (por exemplo no `UserDefaults`) para encontrar e apagar depois.

### Use a identidade

```swift
let identities = MutableIdentityProvider(identity)

let client = PossessioClient(configuration: .init(
    dpop: DPoPConfiguration(key: key),                  // mantenha o DPoP ligado, ou passe nil
    mtls: MTLSConfiguration(identityProvider: identities)
))
```

A identidade é lida a cada handshake TLS. Sem ela, o handshake segue sem certificado de cliente, e um host que exige mTLS recusa.

### Renovação

Renove bem antes do vencimento (por exemplo a dois terços da validade):

```swift
let next = UUID().uuidString
// ... createKey(generation: next), CSR, matrícula, storeCertificate, identity(...) como acima
identities.set(newIdentity)
client.resetConnections()          // descarta conexões do pool e sessões TLS retomadas
store.delete(generation: previous)
```

Sem `resetConnections()`, as conexões abertas e as sessões TLS retomadas continuam apresentando o certificado antigo.

Como o token está vinculado ao certificado por `cnf.x5t#S256`, um token emitido sob o certificado antigo deixa de bater depois da renovação. Renove o token pela conexão nova logo depois de `resetConnections()`.

## 4. Confiança no servidor (pinning)

`serverTrust` recebe o seu próprio `ServerTrustEvaluator`. Ele só recebe desafios de confiança no servidor; os desafios de certificado de cliente ficam com a biblioteca.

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

Passe `nil` para usar a avaliação padrão do sistema.

## 5. Reinstalações

A Keychain do iOS sobrevive à remoção do app; o `UserDefaults`, não. No primeiro launch depois de uma reinstalação, apague o que a instalação anterior deixou:

```swift
ReinstallGuard.runOnFirstLaunch(marker: "possessio.installed") {
    keys.delete()
    if let old = storedGeneration { store.delete(generation: old) }
    deleteStoredTokens()
}
```

## 6. Transporte próprio e testes

`PossessioClient(configuration:transport:)` aceita qualquer `HTTPTransport`. Use em testes unitários, ou para plugar outra pilha HTTP. Com transporte próprio, mTLS e pinning passam a ser responsabilidade do transporte.

## Checklist

- [ ] Chave DPoP nova em cada login, apagada no logout.
- [ ] `key.protection` enviado para a telemetria.
- [ ] Token endpoint e refresh chamados pelo mesmo `PossessioClient`, sem `accessToken`.
- [ ] Refresh single-flight em `invalid_token`.
- [ ] Nenhum endpoint que dependa de redirect nos hosts protegidos por DPoP.
- [ ] (mTLS) Renovação antes do vencimento, seguida de `resetConnections()` e de um refresh do token.
- [ ] `ReinstallGuard` no primeiro launch.
- [ ] Testado em aparelho físico: o Simulador não tem Secure Enclave.

Próximo: [Referência da API (Swift)](../api/swift.md).
