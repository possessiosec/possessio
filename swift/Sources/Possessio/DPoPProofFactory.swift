// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
public import Foundation

/// Monta proofs DPoP (RFC 9449 §4.2). Cada chamada gera um `jti` novo; nunca reaproveite um proof.
public struct DPoPProofFactory: Sendable {
    public let key: any DPoPSigningKey
    public let clock: ServerClock
    private let makeJTI: @Sendable () -> String

    public init(key: any DPoPSigningKey, clock: ServerClock = ServerClock(),
                jti: @escaping @Sendable () -> String = { UUID().uuidString.lowercased() }) {
        self.key = key
        self.clock = clock
        self.makeJTI = jti
    }

    struct Header: Encodable { let typ = "dpop+jwt"; let alg: String; let jwk: ECPublicJWK }
    struct Claims: Encodable {
        let jti: String
        let htm: String
        let htu: String
        let iat: Int
        let ath: String?
        let nonce: String?
    }

    /// - Parameters:
    ///   - accessToken: o token enviado em `Authorization: DPoP`. `nil` no token endpoint.
    ///   - nonce: o último `DPoP-Nonce` daquela origem, se houver.
    public func makeProof(method: String, url: URL, accessToken: String? = nil, nonce: String? = nil) throws -> String {
        // BK-P4: o ath é sobre o token em ASCII; byte fora dele não é um token OAuth válido.
        if let accessToken, !accessToken.utf8.allSatisfy({ $0 < 0x80 }) { throw PossessioError.encoding("access token fora do ASCII") }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let jwk = key.publicJWK
        let header = try encoder.encode(Header(alg: jwk.alg, jwk: jwk))
        let claims = try encoder.encode(Claims(
            jti: makeJTI(),
            htm: method.uppercased(),
            htu: DPoP.htu(for: url),
            iat: clock.epochSeconds(),
            ath: accessToken.map(DPoP.ath(for:)),
            nonce: nonce))
        let signingInput = "\(Base64URL.encode(header)).\(Base64URL.encode(claims))"
        let signature = try key.sign(Data(signingInput.utf8))
        guard signature.count == jwk.signatureSize else { throw PossessioError.invalidSignature("\(jwk.alg) precisa de \(jwk.signatureSize) bytes") }
        return "\(signingInput).\(Base64URL.encode(signature))"
    }
}
