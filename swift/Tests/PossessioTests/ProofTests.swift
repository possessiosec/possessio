// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation
import Testing
@testable import Possessio

@Suite("proof DPoP")
struct ProofTests {
    let key: SoftwareP256SigningKey
    let publicKey: P256.Signing.PublicKey

    init() throws {
        let v = try #require(Vectors.shared.keys["primary"])
        let priv = try P256.Signing.PrivateKey(rawRepresentation: Base64URL.decode(v.d))
        key = SoftwareP256SigningKey(privateKey: priv)
        publicKey = priv.publicKey
    }

    private func factory(now: Date = Date(timeIntervalSince1970: 1_800_000_000)) -> DPoPProofFactory {
        DPoPProofFactory(key: key, clock: ServerClock(now: { now }))
    }

    @Test func headerHasExactlyTypAlgAndPublicJWK() throws {
        let jwt = try factory().makeProof(method: "get", url: URL(string: "https://api.example.com/x")!)
        let header = try jsonSegment(jwt, 0)
        #expect(Set(header.keys) == ["typ", "alg", "jwk"])
        #expect(header["typ"] as? String == "dpop+jwt")
        #expect(header["alg"] as? String == "ES256")
        let jwk = try #require(header["jwk"] as? [String: String])
        #expect(Set(jwk.keys) == ["kty", "crv", "x", "y"])
        #expect(jwk["x"] == Vectors.shared.keys["primary"]?.x)
    }

    /// BK-P4: o ath é calculado sobre o token em ASCII; token com byte fora do ASCII é recusado.
    @Test func nonASCIIAccessTokenIsRefused() {
        #expect(throws: PossessioError.self) {
            try factory().makeProof(method: "GET", url: URL(string: "https://api.example.com/x")!, accessToken: "tokén")
        }
    }

    @Test func payloadCarriesRequiredClaims() throws {
        let jwt = try factory().makeProof(method: "post", url: URL(string: "https://API.example.com/v1/t?q=1")!)
        let p = try jsonSegment(jwt, 1)
        #expect(p["htm"] as? String == "POST")
        #expect(p["htu"] as? String == "https://api.example.com/v1/t")
        #expect(p["iat"] as? Int == 1_800_000_000)
        #expect((p["jti"] as? String)?.count == 36)
        #expect(p["ath"] == nil)
        #expect(p["nonce"] == nil)
    }

    @Test func athAndNonceAppearWhenGiven() throws {
        let jwt = try factory().makeProof(method: "GET", url: URL(string: "https://a.example/")!,
                                          accessToken: "Kz~8mXK1EBQgv-5BUyAmhRM6aOBy", nonce: "n-1")
        let p = try jsonSegment(jwt, 1)
        #expect(p["ath"] as? String == Vectors.shared.ath[0].ath)
        #expect(p["nonce"] as? String == "n-1")
    }

    @Test func signatureIsJOSERawAndVerifies() throws {
        let jwt = try factory().makeProof(method: "GET", url: URL(string: "https://a.example/")!)
        let parts = jwt.split(separator: ".").map(String.init)
        let sig = try Base64URL.decode(parts[2])
        #expect(sig.count == 64)
        let ecdsa = try P256.Signing.ECDSASignature(rawRepresentation: sig)
        #expect(publicKey.isValidSignature(ecdsa, for: Data("\(parts[0]).\(parts[1])".utf8)))
    }

    @Test func everyProofHasAFreshJTI() throws {
        let f = factory()
        let url = URL(string: "https://a.example/")!
        var seen = Set<String>()
        for _ in 0..<500 {
            let jti = try #require(jsonSegment(try f.makeProof(method: "GET", url: url), 1)["jti"] as? String)
            #expect(seen.insert(jti).inserted)
        }
    }

    @Test func slashesInHTUAreNotEscaped() throws {
        let jwt = try factory().makeProof(method: "GET", url: URL(string: "https://a.example/a/b")!)
        let raw = try #require(String(data: Base64URL.decode(String(jwt.split(separator: ".")[1])), encoding: .utf8))
        #expect(raw.contains(#""https://a.example/a/b""#))
    }

    @Test func iatFollowsServerClockOffset() throws {
        let clock = ServerClock(now: { Date(timeIntervalSince1970: 1_000) })
        clock.update(dateHeader: "Thu, 01 Jan 1970 01:00:00 GMT") // servidor em 3600
        let f = DPoPProofFactory(key: key, clock: clock)
        let p = try jsonSegment(try f.makeProof(method: "GET", url: URL(string: "https://a.example/")!), 1)
        #expect(p["iat"] as? Int == 3_600)
    }
}

@Suite("relógio, nonce e desafios")
struct ProtocolStateTests {
    @Test func clockIgnoresGarbageDateHeader() {
        let clock = ServerClock(now: { Date(timeIntervalSince1970: 1_000) })
        #expect(clock.update(dateHeader: "ontem à tarde") == 0)
        #expect(clock.update(dateHeader: nil) == 0)
        #expect(clock.epochSeconds() == 1_000)
    }

    @Test func clockReportsHowMuchTheOffsetMoved() {
        let clock = ServerClock(now: { Date(timeIntervalSince1970: 0) })
        #expect(clock.update(dateHeader: "Thu, 01 Jan 1970 00:02:00 GMT") == 120)
        #expect(clock.update(dateHeader: "Thu, 01 Jan 1970 00:02:00 GMT") == 0)
    }

    @Test func noncesAreKeptPerOrigin() async {
        let store = NonceStore()
        await store.store("a", for: URL(string: "https://as.example/token")!)
        await store.store("b", for: URL(string: "https://api.example/v1")!)
        await store.store("c", for: URL(string: "https://api.example:8443/v1")!)
        #expect(await store.nonce(for: URL(string: "https://AS.example/other")!) == "a")
        #expect(await store.nonce(for: URL(string: "https://api.example/v2")!) == "b")
        #expect(await store.nonce(for: URL(string: "https://api.example:8443/")!) == "c")
        #expect(await store.nonce(for: URL(string: "http://api.example/v1")!) == nil)
    }

    @Test(arguments: [
        (401, #"DPoP error="use_dpop_nonce", error_description="nonce""#, "", DPoPChallenge.useNonce),
        (401, #"Bearer realm="x", DPoP algs="ES256", error="use_dpop_nonce""#, "", .useNonce),
        (401, #"DPoP error="invalid_dpop_proof""#, "", .invalidProof),
        (401, #"DPoP error="invalid_token", algs="ES256""#, "", .invalidToken),
        (400, nil, #"{"error":"use_dpop_nonce","error_description":"x"}"#, .useNonce),
        (400, nil, #"{"error" : "invalid_dpop_proof"}"#, .invalidProof),
        (400, nil, #"{"error":"invalid_grant"}"#, .none),
        (200, #"DPoP error="use_dpop_nonce""#, "", .none),
        (401, #"Bearer error="use_dpop_nonce_not""#, "", .none),
    ] as [(Int, String?, String, DPoPChallenge)])
    func challengeClassification(status: Int, www: String?, body: String, expected: DPoPChallenge) {
        #expect(DPoPChallenge.classify(statusCode: status, wwwAuthenticate: www, body: Data(body.utf8)) == expected)
    }
}
