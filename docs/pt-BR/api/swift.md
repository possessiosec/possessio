# Referência da API: Swift (`Possessio`)

[English](../../api/swift.md) · **Português (Brasil)** · [Español](../../es/api/swift.md) · [简体中文](../../zh-Hans/api/swift.md)

`import Possessio`. Todos os tipos públicos são `Sendable`. Os erros são `PossessioError` e nunca carregam material de chave, tokens ou proofs.

## Cliente

### `PossessioClient`

O cliente HTTP das APIs protegidas. Aplica DPoP e/ou mTLS conforme a configuração.

| Membro | Descrição |
|---|---|
| `init(configuration: PossessioConfiguration, sessionConfiguration: URLSessionConfiguration = .ephemeral)` | Cliente sobre `URLSession`, com o delegate que aplica mTLS, pinning e a regra de redirect |
| `init(configuration: PossessioConfiguration, transport: any HTTPTransport)` | Cliente sobre um transporte próprio. mTLS e pinning passam a ser do transporte |
| `data(for: URLRequest, accessToken: String? = nil) async throws -> (Data, HTTPURLResponse)` | Envia a requisição. Com DPoP: `Authorization: DPoP <token>`, proof novo por envio, nonce e relógio, no máximo uma repetição. Sem DPoP: `Authorization: Bearer <token>`. Passe `nil` no token endpoint |
| `resetConnections()` | Troca a `URLSession`, descartando conexões do pool e sessões TLS retomadas. Chame depois de renovar ou revogar o certificado mTLS |
| `configuration` | A configuração em uso |

### `PossessioConfiguration`

| Membro | Descrição |
|---|---|
| `init(dpop: DPoPConfiguration? = nil, mtls: MTLSConfiguration? = nil, serverTrust: (any ServerTrustEvaluator)? = nil)` | Cada camada é opcional |
| `followsRedirects: Bool` | `false` com DPoP ligado |

### `DPoPConfiguration`

| Membro | Descrição |
|---|---|
| `init(key: any DPoPSigningKey, clock: ServerClock = ServerClock(), nonces: NonceStore = NonceStore(), skewRetryThreshold: TimeInterval = 5)` | `skewRetryThreshold`: quanto (em segundos) o `Date` do servidor precisa mover o relógio para um `invalid_dpop_proof` ser repetido |
| `factory`, `nonces`, `clock`, `skewRetryThreshold` | Componentes em uso |

### `MTLSConfiguration`

| Membro | Descrição |
|---|---|
| `init(identityProvider: any ClientIdentityProvider)` | A identidade é lida a cada handshake |

### `HTTPTransport`, `URLSessionTransport`

`protocol HTTPTransport: Sendable { func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) }`. `URLSessionTransport` é a implementação padrão.

### `ServerTrustEvaluator`

`func evaluate(_ challenge: URLAuthenticationChallenge) -> (URLSession.AuthChallengeDisposition, URLCredential?)`. Recebe só desafios de confiança no servidor. `nil` na configuração significa a avaliação padrão do sistema.

## Chaves DPoP

### `DPoPSigningKey`

| Membro | Descrição |
|---|---|
| `publicJWK: ECPublicJWK` | Chave pública como JWK |
| `protection: KeyProtection` | Onde a chave privada está |
| `sign(_ message: Data) throws -> Data` | ECDSA P-256 com SHA-256, devolve R ‖ S (64 bytes) |

Implementações:

| Tipo | Descrição |
|---|---|
| `SecureEnclaveP256SigningKey(privateKey:)` | Chave CryptoKit no Secure Enclave. Não existe no tvOS |
| `SoftwareP256SigningKey(privateKey: = .init())` | Chave CryptoKit em software. Testes e fallback |
| `SecKeyP256SigningKey(privateKey: SecKey, protection:) throws` | Qualquer `SecKey` da Keychain |

### `KeyProtection`

`secureEnclave`, `software`. Valores `String`, `Codable`. Mande para a telemetria.

### `KeychainDPoPKeyStore`

Guarda a chave DPoP da sessão como item da Keychain com `AfterFirstUnlockThisDeviceOnly` (sem backup, sem migração).

| Membro | Descrição |
|---|---|
| `init(service: String, account: String = "session-key")` | `service` identifica o seu app, por exemplo `com.example.app.dpop` |
| `createNew(requireSecureEnclave: Bool = false) throws -> any DPoPSigningKey` | Apaga a chave anterior e cria outra (Secure Enclave quando houver). Lança `.secureEnclaveUnavailable` se exigido e ausente |
| `load() throws -> (any DPoPSigningKey)?` | Chave atual ou `nil`. Lança erro se o blob guardado não abrir: trate como chave perdida |
| `delete()` | Remove a chave |

### `ReinstallGuard`

`static func runOnFirstLaunch(defaults: UserDefaults = .standard, marker: String, cleanup: () throws -> Void) rethrows -> Bool`. Roda `cleanup` uma vez por instalação e devolve `true` se rodou.

## Peças do DPoP

### `DPoPProofFactory`

| Membro | Descrição |
|---|---|
| `init(key:, clock: = ServerClock(), jti: @Sendable () -> String = UUID)` | `jti` injetável só para testes |
| `makeProof(method: String, url: URL, accessToken: String? = nil, nonce: String? = nil) throws -> String` | JWS compacto. `jti` novo a cada chamada |

### `DPoP`

| Membro | Descrição |
|---|---|
| `static htu(for: URL) throws -> String` | `htu` normalizado (`BK-P5`) |
| `static ath(for: String) -> String` | `base64url(SHA-256(token))` |

### `ServerClock`

| Membro | Descrição |
|---|---|
| `init(now: @Sendable () -> Date = { Date() })` | |
| `epochSeconds() -> Int` | Hora do aparelho mais o deslocamento do servidor |
| `update(dateHeader: String?) -> TimeInterval` | Lê um cabeçalho `Date` IMF-fixdate; devolve quanto o deslocamento mudou (0 se inválido) |
| `currentOffset: TimeInterval` | |

### `NonceStore` (actor)

| Membro | Descrição |
|---|---|
| `nonce(for: URL) -> String?` | Último nonce da origem da URL (esquema + host + porta) |
| `store(_ nonce: String, for: URL)` | |
| `removeAll()` | Chame no logout |

### `DPoPChallenge`

`useNonce`, `invalidProof`, `invalidToken`, `none`. `static classify(statusCode: Int, wwwAuthenticate: String?, body: Data) -> DPoPChallenge` lê `401` + `WWW-Authenticate: DPoP error=…` ou `400` + JSON `{"error":…}`.

## mTLS

### `ClientIdentity`

| Membro | Descrição |
|---|---|
| `init(identity: SecIdentity, intermediates: [SecCertificate] = [])` | As intermediárias vão no handshake; nunca inclua a raiz |
| `certificateDER: Data?` | Certificado do aparelho |
| `x5tS256: String?` | `cnf.x5t#S256` do certificado do aparelho |

### `ClientIdentityProvider`

`func currentIdentity() -> ClientIdentity?`, chamado a cada handshake. Implementações: `FixedIdentityProvider(_:)` e `MutableIdentityProvider(_:)`, com `set(_:)` para matrícula, renovação e revogação.

### `KeychainIdentityStore`

| Membro | Descrição |
|---|---|
| `init(namespace: String)` | Prefixo das tags de chave e dos rótulos de certificado |
| `createKey(generation: String, requireSecureEnclave: Bool = false) throws -> (SecKey, KeyProtection)` | Chave permanente de uma geração; Secure Enclave quando houver |
| `static publicKeyX963(of: SecKey) throws -> Data` | Ponto público não comprimido, para o CSR |
| `static signCSR(_ tbs: Data, with: SecKey) throws -> Data` | Assinatura ECDSA em DER sobre o info do CSR |
| `storeCertificate(der: Data, generation: String) throws` | A Keychain junta com a chave numa `SecIdentity` |
| `identity(certificateDER: Data, intermediates: [SecCertificate] = []) throws -> ClientIdentity?` | Identidade cujo certificado é exatamente `certificateDER` |
| `delete(generation: String)` | Remove chave e certificado |

### `CertificateSigningRequest`

| Membro | Descrição |
|---|---|
| `static make(publicKey: P256.Signing.PublicKey, commonName: String? = nil, sign: (Data) throws -> Data) throws -> Data` | PKCS#10 em DER |
| `static make(publicKeyX963: Data, commonName: String? = nil, sign:) throws -> Data` | Igual, a partir de um ponto X9.63. `sign` devolve uma assinatura ECDSA em DER |
| `static split(_ csr: Data) throws -> (info: Data, signature: Data)` | Para testes e servidores |

O CSR tem subject vazio (ou só CN), SPKI P-256, atributos vazios e `ecdsa-with-SHA256` (`BK-M4`).

### `CertificateThumbprint`

`static x5tS256(der: Data) -> String` e `static x5tS256(sha256Hex: String) throws -> String` (a partir do `Hash` de um XFCC).

## Codificação

| Tipo | Membros |
|---|---|
| `ECPublicJWK` | `init(x:y:) throws`, `init(publicKey:)`, `init(x963:) throws`, `kty`, `crv`, `x`, `y`, `canonicalJSON`, `thumbprint` |
| `Base64URL` | `encode(_:)`, `decode(_:) throws` (sem padding) |
| `ECDSASignature` | `raw(fromDER:) throws`, `der(fromRaw:) throws` |

## Pinning e erros de TLS

| Tipo | Descrição |
|---|---|
| `PinSet(_ pins: [String: Set<String>]) throws` | Host → pins SPKI (SHA-256 em base64 do SubjectPublicKeyInfo). Pelo menos 2 por host: a chave atual e uma reserva offline (`BK-C8`). `pins(for:)` |
| `SPKIPinningEvaluator(pinSet:requireSystemTrust:)` | `ServerTrustEvaluator`: avaliação do sistema com o nome do host, e depois algum certificado da cadeia precisa bater com um pin. Hosts sem pin recebem só a avaliação do sistema. `check(trust:host:)`, `takeFailure(for:)` |
| `PinningError` | `systemTrustFailed`, `certificateDateInvalid`, `noPinMatch` (com o host) |
| `X509.subjectPublicKeyInfo(_:)`, `X509.spkiSHA256(_:)` | SPKI e pin a partir do DER de um certificado |
| `PossessioClient.serverClockOffset` | Deslocamento atual do relógio do servidor, em segundos (`BK-C9`) |
| `CertificateDateClassifier.classify(chain:at:)`, `classify(trust:at:)`, `X509.validity(_:)` | Classificação explícita da data (`valid`, `notYetValid`, `expired`). O `SPKIPinningEvaluator` confere as datas primeiro, então uma falha de data vira `deviceClockSuspect`, nunca um certificado recusado (`BK-C9`) |

## Renovação do certificado

`RenewalPolicy(baseDelay:maxDelay:jitter:random:)`, `decide(now:window:state:)` → `RenewalDecision` (`notYet`, `wait`, `renewNow`, `expired`), `backoff(failures:)`; `RenewalWindow`, `RenewalState` (persista entre launches do app); `RetryAfter.parse(_:now:)`, `RetryAfter.applies(toStatus:)` (`BK-M5`).

## Erros

`PossessioError`: `invalidBase64URL`, `invalidKey(String)`, `invalidSignature(String)`, `invalidURL`, `keychain(status: Int32)`, `secureEnclaveUnavailable`, `encoding(String)`, `invalidPinSet(host:)`, `pinning(host:)` (o handshake foi cancelado pelo avaliador de pinning), `deviceClockSuspect` (o TLS falhou pelas datas do certificado: mostre uma mensagem de "confira o relógio", não apague a identidade nem peça login).
