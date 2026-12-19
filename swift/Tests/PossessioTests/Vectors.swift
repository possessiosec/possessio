// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
import Foundation

/// Vetores compartilhados com Kotlin, o servidor e a integração JVM, gerados por tools/vectors/generate.ts.
struct Vectors: Decodable {
    struct Key: Decodable { let kty, crv, x, y, d: String }
    struct Thumbprint: Decodable {
        struct JWK: Decodable { let kty, crv, x, y: String }
        let key: String
        let jwk: JWK
        let jkt: String
    }
    struct Ath: Decodable { let accessToken, ath: String }
    struct Htu: Decodable { let url, htu: String }
    struct Der: Decodable { let label, message, der, raw: String }
    struct Certificate: Decodable { let pem, der, sha256Hex, x5tS256, sanUri, spkiDer, spkiSha256: String
        let notBefore, notAfter: Int
    }
    struct Proof: Decodable {
        let jwt, accessToken, method, url, nonce, jkt: String
        let iat: Int
    }

    /// S-0064: chave P-384 e prova ES384.
    struct P384: Decodable {
        struct P: Decodable { let jwt, accessToken, method, url, nonce: String; let iat: Int }
        let key: Key
        let jkt: String
        let proof: P
    }

    let keys: [String: Key]
    let thumbprints: [Thumbprint]
    let ath: [Ath]
    let htu: [Htu]
    let htuInvalid: [String]
    let der: [Der]
    let certificate: Certificate
    let proof: Proof
    let p384: P384

    static let shared: Vectors = {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // PossessioTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // swift
            .deletingLastPathComponent() // raiz
            .appendingPathComponent("spec/vectors/vectors.json")
        do {
            return try JSONDecoder().decode(Vectors.self, from: Data(contentsOf: url))
        } catch {
            fatalError("não consegui ler \(url.path): \(error)")
        }
    }()
}

extension Data {
    init(b64u: String) {
        var s = b64u.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while s.count % 4 != 0 { s += "=" }
        self = Data(base64Encoded: s)!
    }
}

/// Decodifica um segmento de JWT para inspeção nos testes.
func jsonSegment(_ jwt: String, _ index: Int) throws -> [String: Any] {
    let part = String(jwt.split(separator: ".", omittingEmptySubsequences: false)[index])
    return try JSONSerialization.jsonObject(with: Data(b64u: part)) as! [String: Any]
}
