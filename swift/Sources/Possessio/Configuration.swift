// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
public import Foundation

/// DPoP ligado. A chave vem do app (normalmente de `KeychainDPoPKeyStore`).
public struct DPoPConfiguration: Sendable {
    public let factory: DPoPProofFactory
    public let nonces: NonceStore
    /// Uma resposta `invalid_dpop_proof` só é repetida se o `Date` do servidor mover o
    /// relógio pelo menos isto (segundos): é o sinal de que o `iat` estava errado.
    public let skewRetryThreshold: TimeInterval

    public init(key: any DPoPSigningKey, clock: ServerClock = ServerClock(), nonces: NonceStore = NonceStore(),
                skewRetryThreshold: TimeInterval = 5) {
        self.factory = DPoPProofFactory(key: key, clock: clock)
        self.nonces = nonces
        self.skewRetryThreshold = skewRetryThreshold
    }

    public var clock: ServerClock { factory.clock }
}

/// mTLS ligado. A identidade é lida a cada handshake.
public struct MTLSConfiguration: Sendable {
    public let identityProvider: any ClientIdentityProvider
    public init(identityProvider: any ClientIdentityProvider) { self.identityProvider = identityProvider }
}

/// Configuração única: DPoP e mTLS ligáveis de forma independente.
///
/// | dpop | mtls | Resultado |
/// |------|------|-----------|
/// | nil  | nil  | `Authorization: Bearer`, sem certificado (modo legado) |
/// | on   | nil  | proof DPoP por requisição, `Authorization: DPoP` |
/// | nil  | on   | certificado no handshake, `Authorization: Bearer` (RFC 8705) |
/// | on   | on   | as duas camadas |
public struct PossessioConfiguration: Sendable {
    public var dpop: DPoPConfiguration?
    public var mtls: MTLSConfiguration?
    /// Avaliação do certificado do servidor (pinning). `nil` = avaliação padrão do sistema.
    public var serverTrust: (any ServerTrustEvaluator)?

    public init(dpop: DPoPConfiguration? = nil, mtls: MTLSConfiguration? = nil,
                serverTrust: (any ServerTrustEvaluator)? = nil) {
        self.dpop = dpop
        self.mtls = mtls
        self.serverTrust = serverTrust
    }

    /// Com DPoP, redirects não são seguidos: o proof foi assinado para a URL original.
    public var followsRedirects: Bool { dpop == nil }
}
