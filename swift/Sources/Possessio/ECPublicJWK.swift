// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
public import CryptoKit
public import Foundation

/// Chave pública EC em JWK, só com os membros públicos (kty, crv, x, y).
/// x e y têm sempre 32 bytes na P-256 e 48 na P-384 (S-0064); um zero à esquerda perdido muda o thumbprint.
/// A curva fixa o alg (BK-CA02): P-256 só assina ES256 e P-384 só ES384.
public struct ECPublicJWK: Codable, Hashable, Sendable {
    public let kty: String
    public let crv: String
    public let x: String
    public let y: String

    public init(x: Data, y: Data, crv: String = "P-256") throws {
        guard let size = Self.coordinateSize(crv) else { throw PossessioError.invalidKey("curva fora de P-256 e P-384") }
        guard x.count == size, y.count == size else { throw PossessioError.invalidKey("coordenadas \(crv) precisam de \(size) bytes") }
        kty = "EC"
        self.crv = crv
        self.x = Base64URL.encode(x)
        self.y = Base64URL.encode(y)
    }

    public init(publicKey: P256.Signing.PublicKey) {
        // x963 = 0x04 || X(32) || Y(32): já vem com as coordenadas em tamanho fixo.
        self.init(uncheckedX963: publicKey.x963Representation)
    }

    /// Chave P-384 (S-0064): x963 = 0x04 || X(48) || Y(48).
    public init(publicKey: P384.Signing.PublicKey) {
        self.init(uncheckedX963: publicKey.x963Representation)
    }

    /// Representação X9.63 não comprimida (65 bytes na P-256, 97 na P-384), como devolve SecKeyCopyExternalRepresentation.
    public init(x963: Data) throws {
        guard x963.count == 65 || x963.count == 97, x963.first == 0x04 else { throw PossessioError.invalidKey("esperava ponto X9.63 não comprimido") }
        self.init(uncheckedX963: x963)
    }

    private init(uncheckedX963 raw: Data) {
        let bytes = [UInt8](raw)
        let size = (bytes.count - 1) / 2
        kty = "EC"
        crv = size == 48 ? "P-384" : "P-256"
        x = Base64URL.encode(Data(bytes[1..<(1 + size)]))
        y = Base64URL.encode(Data(bytes[(1 + size)..<(1 + 2 * size)]))
    }

    static func coordinateSize(_ crv: String) -> Int? {
        switch crv {
        case "P-256": 32
        case "P-384": 48
        default: nil
        }
    }

    /// O alg que a curva fixa: ES256 ou ES384.
    public var alg: String { crv == "P-384" ? "ES384" : "ES256" }

    /// Tamanho da assinatura JOSE R || S do alg: 64 ou 96 bytes.
    public var signatureSize: Int { 2 * (Self.coordinateSize(crv) ?? 32) }

    /// JSON canônico da RFC 7638: membros obrigatórios em ordem alfabética, sem espaços.
    public var canonicalJSON: Data {
        Data(#"{"crv":"\#(crv)","kty":"\#(kty)","x":"\#(x)","y":"\#(y)"}"#.utf8)
    }

    /// JWK Thumbprint SHA-256 (RFC 7638), o `jkt` do DPoP.
    public var thumbprint: String {
        Base64URL.encode(Data(SHA256.hash(data: canonicalJSON)))
    }
}
