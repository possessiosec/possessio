// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation
import Testing
@testable import Possessio

@Suite("base64url, JWK e thumbprint")
struct EncodingTests {
    @Test func base64URLHasNoPaddingAndUsesURLAlphabet() throws {
        let data = Data([0xfb, 0xff, 0xfe, 0x01])
        #expect(Base64URL.encode(data) == "-__-AQ")
        #expect(try Base64URL.decode("-__-AQ") == data)
    }

    @Test(arguments: ["a+b", "ab=", "a b", "a/b"])
    func base64URLRejectsForeignCharacters(_ input: String) {
        #expect(throws: PossessioError.self) { try Base64URL.decode(input) }
    }

    @Test func thumbprintsMatchSharedVectors() throws {
        for v in Vectors.shared.thumbprints {
            let jwk = try ECPublicJWK(x: Base64URL.decode(v.jwk.x), y: Base64URL.decode(v.jwk.y))
            #expect(jwk.thumbprint == v.jkt, "chave \(v.key)")
            #expect(jwk.x == v.jwk.x && jwk.y == v.jwk.y)
        }
    }

    @Test func jwkFromCryptoKitKeyKeepsLeadingZeros() throws {
        let v = try #require(Vectors.shared.keys["leadingZeroX"])
        let priv = try P256.Signing.PrivateKey(rawRepresentation: Base64URL.decode(v.d))
        let jwk = ECPublicJWK(publicKey: priv.publicKey)
        #expect(jwk.x == v.x)
        #expect(try Base64URL.decode(jwk.x).count == 32)
    }

    @Test func coordinatesAreAlways32BytesAcrossManyKeys() throws {
        for _ in 0..<10_000 {
            let jwk = ECPublicJWK(publicKey: P256.Signing.PrivateKey().publicKey)
            #expect(try Base64URL.decode(jwk.x).count == 32)
            #expect(try Base64URL.decode(jwk.y).count == 32)
        }
    }

    @Test func jwkRejectsWrongCoordinateSize() {
        #expect(throws: PossessioError.self) { try ECPublicJWK(x: Data(count: 31), y: Data(count: 32)) }
    }

    @Test func jwkSerializesOnlyPublicMembersInCanonicalOrder() throws {
        let jwk = ECPublicJWK(publicKey: P256.Signing.PrivateKey().publicKey)
        let json = try #require(String(data: jwk.canonicalJSON, encoding: .utf8))
        #expect(json == #"{"crv":"P-256","kty":"EC","x":"\#(jwk.x)","y":"\#(jwk.y)"}"#)
    }

    @Test func accessTokenHashMatchesVectors() {
        for v in Vectors.shared.ath {
            #expect(DPoP.ath(for: v.accessToken) == v.ath)
        }
    }

    @Test func nonCanonicalHtuIsRejected() throws {
        for v in Vectors.shared.htuInvalid {
            #expect(throws: PossessioError.self, "\(v)") { try DPoP.htu(for: #require(URL(string: v))) }
        }
    }

    @Test func htuMatchesVectors() throws {
        for v in Vectors.shared.htu {
            #expect(try DPoP.htu(for: #require(URL(string: v.url))) == v.htu, "\(v.url)")
        }
    }

    /// BK-P5: host com ponto final é recusado, nunca normalizado.
    @Test func htuRefusesHostEndingInADot() {
        #expect(throws: PossessioError.self) { try DPoP.htu(for: URL(string: "https://api.example.com./v1/a")!) }
    }

    @Test func derSignaturesConvertToJOSEAndBack() throws {
        for v in Vectors.shared.der {
            let der = try Base64URL.decode(v.der)
            let raw = try Base64URL.decode(v.raw)
            #expect(try ECDSASignature.raw(fromDER: der) == raw, "\(v.label)")
            #expect(try ECDSASignature.der(fromRaw: raw) == der, "\(v.label)")
        }
    }

    @Test func malformedDERIsRejected() {
        #expect(throws: PossessioError.self) { try ECDSASignature.raw(fromDER: Data([0x30, 0x02, 0x02, 0x00])) }
        #expect(throws: PossessioError.self) { try ECDSASignature.raw(fromDER: Data([0x31, 0x00])) }
    }

    /// Forma longa do comprimento com 4 bytes: aceita igual nas duas plataformas.
    @Test func derWithFourByteLengthIsAccepted() throws {
        let raw = Data((1...64).map { UInt8($0) })
        let der = try ECDSASignature.der(fromRaw: raw)
        let body = Array(der.dropFirst(2))
        let long = Data([0x30, 0x84, 0x00, 0x00, 0x00, UInt8(body.count)] + body)
        #expect(try ECDSASignature.raw(fromDER: long) == raw)
    }

    @Test func certificateThumbprintMatchesOpenSSL() throws {
        let c = Vectors.shared.certificate
        #expect(CertificateThumbprint.x5tS256(der: try Base64URL.decode(c.der)) == c.x5tS256)
    }
}
