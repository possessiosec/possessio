// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
public import CryptoKit
public import Foundation

/// Chave pública EC P-256 em JWK, só com os membros públicos (kty, crv, x, y).
/// x e y têm sempre 32 bytes; um zero à esquerda perdido muda o thumbprint.
public struct ECPublicJWK: Codable, Hashable, Sendable {
    public let kty: String
    public let crv: String
    public let x: String
    public let y: String

    public init(x: Data, y: Data) throws {
        guard x.count == 32, y.count == 32 else { throw PossessioError.invalidKey("coordenadas P-256 precisam de 32 bytes") }
        kty = "EC"
        crv = "P-256"
        self.x = Base64URL.encode(x)
        self.y = Base64URL.encode(y)
    }

    public init(publicKey: P256.Signing.PublicKey) {
        // x963 = 0x04 || X(32) || Y(32): já vem com as coordenadas em tamanho fixo.
        self.init(uncheckedX963: publicKey.x963Representation)
    }

    /// Representação X9.63 não comprimida (65 bytes), como devolve SecKeyCopyExternalRepresentation.
    public init(x963: Data) throws {
        guard x963.count == 65, x963.first == 0x04 else { throw PossessioError.invalidKey("esperava ponto X9.63 não comprimido") }
        self.init(uncheckedX963: x963)
    }

    private init(uncheckedX963 raw: Data) {
        let bytes = [UInt8](raw)
        kty = "EC"
        crv = "P-256"
        x = Base64URL.encode(Data(bytes[1..<33]))
        y = Base64URL.encode(Data(bytes[33..<65]))
    }

    /// JSON canônico da RFC 7638: membros obrigatórios em ordem alfabética, sem espaços.
    public var canonicalJSON: Data {
        Data(#"{"crv":"\#(crv)","kty":"\#(kty)","x":"\#(x)","y":"\#(y)"}"#.utf8)
    }

    /// JWK Thumbprint SHA-256 (RFC 7638), o `jkt` do DPoP.
    public var thumbprint: String {
        Base64URL.encode(Data(SHA256.hash(data: canonicalJSON)))
    }
}
