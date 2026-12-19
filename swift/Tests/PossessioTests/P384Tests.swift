// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation
import Testing
@testable import Possessio

/// S-0064 (BK-CA01, BK-CA02, BK-CA07): chave P-384 assina ES384; o alg, o hash e o tamanho seguem a curva.
@Suite("P-384 e ES384")
struct P384Tests {
    let v = Vectors.shared.p384

    private func vectorKey() throws -> P384.Signing.PrivateKey {
        try P384.Signing.PrivateKey(rawRepresentation: Base64URL.decode(v.key.d))
    }

    @Test func vectorProofHasSameHeaderAndClaimsAndVerifies() throws {
        let priv = try vectorKey()
        let key = SoftwareP384SigningKey(privateKey: priv)
        #expect(key.publicJWK.crv == "P-384")
        #expect(key.publicJWK.alg == "ES384")
        #expect(key.publicJWK.thumbprint == v.jkt)
        let expected = try jsonSegment(v.proof.jwt, 1)
        let jti = try #require(expected["jti"] as? String)
        let f = DPoPProofFactory(key: key, clock: ServerClock(now: { Date(timeIntervalSince1970: TimeInterval(v.proof.iat)) }), jti: { jti })
        let jwt = try f.makeProof(method: v.proof.method, url: URL(string: v.proof.url)!, accessToken: v.proof.accessToken, nonce: v.proof.nonce)
        #expect(NSDictionary(dictionary: try jsonSegment(jwt, 0)) == NSDictionary(dictionary: try jsonSegment(v.proof.jwt, 0)))
        #expect(NSDictionary(dictionary: try jsonSegment(jwt, 1)) == NSDictionary(dictionary: expected))
        let parts = jwt.split(separator: ".").map(String.init)
        let sig = try Base64URL.decode(parts[2])
        #expect(sig.count == 96)
        let signature = try P384.Signing.ECDSASignature(rawRepresentation: sig)
        #expect(priv.publicKey.isValidSignature(signature, for: Data("\(parts[0]).\(parts[1])".utf8)))
    }

    @Test func jwkSizesFollowTheCurve() throws {
        for _ in 0..<200 {
            let jwk = ECPublicJWK(publicKey: P384.Signing.PrivateKey().publicKey)
            #expect(try Base64URL.decode(jwk.x).count == 48)
            #expect(try Base64URL.decode(jwk.y).count == 48)
        }
        #expect(throws: PossessioError.self) { try ECPublicJWK(x: Data(count: 48), y: Data(count: 48)) }
        #expect(throws: PossessioError.self) { try ECPublicJWK(x: Data(count: 32), y: Data(count: 32), crv: "P-384") }
        #expect(throws: PossessioError.self) { try ECPublicJWK(x: Data(count: 66), y: Data(count: 66), crv: "P-521") }
        let x963 = P384.Signing.PrivateKey().publicKey.x963Representation
        #expect(try ECPublicJWK(x963: x963).crv == "P-384")
        #expect(ECPublicJWK(publicKey: P256.Signing.PrivateKey().publicKey).alg == "ES256")
    }

    @Test func derAndJoseOf96Bytes() throws {
        let priv = try vectorKey()
        for i in 0..<100 {
            let s = try priv.signature(for: Data([UInt8(i)]))
            #expect(try ECDSASignature.raw(fromDER: s.derRepresentation, size: 48) == s.rawRepresentation)
            #expect(try ECDSASignature.der(fromRaw: s.rawRepresentation) == s.derRepresentation)
        }
        #expect(throws: PossessioError.self) { try ECDSASignature.der(fromRaw: Data(count: 80)) }
        #expect(throws: PossessioError.self) { try ECDSASignature.raw(fromDER: Data([0x30, 0x00]), size: 40) }
    }

    @Test func csrP384CarriesSecp384r1AndSHA384() throws {
        let priv = try vectorKey()
        let der = try CertificateSigningRequest.make(publicKey: priv.publicKey, commonName: "device") { tbs in
            try priv.signature(for: tbs).derRepresentation
        }
        #expect(der.range(of: Data([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22])) != nil)
        #expect(der.range(of: Data([0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03])) != nil)
        #expect(der.range(of: Data([0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])) == nil)
        let (info, sig) = try CertificateSigningRequest.split(der)
        #expect(priv.publicKey.isValidSignature(try P384.Signing.ECDSASignature(derRepresentation: sig), for: info))
    }
}
