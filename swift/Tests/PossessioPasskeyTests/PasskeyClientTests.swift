// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
import Foundation
import Possessio
import Testing
@testable import PossessioPasskey

/// Vetores do possessio-passkey (spec/vectors/passkey.json), gerados por tools/vectors/passkey.ts.
struct PasskeyVectors: Decodable {
    struct PKCE: Decodable { let verifier, challenge: String }
    struct Authorization: Decodable { let endpoint, clientId, redirectUri, scope, state, verifier, dpopJkt, url: String }
    struct Invalid: Decodable { let reason, endpoint: String }
    struct Callback: Decodable { let redirectUri, state, url, outcome: String; let issuer: String? }
    struct Token: Decodable { let code, redirectUri, clientId, verifier, body: String }

    let pkce: [PKCE]
    let pkceInvalid: [String]
    let authorization: [Authorization]
    let authorizationInvalid: [Invalid]
    let badJkt: [String]
    let callbacks: [Callback]
    let tokenRequest: [Token]

    static let shared: PasskeyVectors = {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // PossessioPasskeyTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // swift
            .deletingLastPathComponent() // raiz
            .appendingPathComponent("spec/vectors/passkey.json")
        // swiftlint:disable:next force_try
        return try! JSONDecoder().decode(PasskeyVectors.self, from: Data(contentsOf: url))
    }()
}

@Suite("possessio-passkey: PKCE, dpop_jkt e retorno do navegador")
struct PasskeyClientTests {
    let v = PasskeyVectors.shared
    let jkt = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"

    @Test func pkceMatchesVectorsIncludingRFC7636() throws {
        for p in v.pkce { #expect(try PKCE.challenge(for: p.verifier) == p.challenge) }
    }

    @Test func pkceRejectsMalformedVerifier() {
        for bad in v.pkceInvalid { #expect(throws: PasskeyError.self) { try PKCE.challenge(for: bad) } }
    }

    @Test func freshVerifierAndStateHave43Characters() throws {
        let a = PKCE.generate()
        let b = PKCE.generate()
        #expect(a.verifier.count == 43 && a.verifier != b.verifier)
        #expect(try PKCE.challenge(for: a.verifier) == a.challenge)
        #expect(AuthorizationRequest.newState().count == 43)
        #expect(AuthorizationRequest.newState() != AuthorizationRequest.newState())
    }

    @Test func authorizationURLMatchesVectors() throws {
        for a in v.authorization {
            let req = AuthorizationRequest(endpoint: a.endpoint, clientID: a.clientId, redirectURI: a.redirectUri,
                                           scope: a.scope, state: a.state, codeVerifier: a.verifier, dpopJKT: a.dpopJkt)
            #expect(try req.url().absoluteString == a.url)
        }
    }

    private func request(endpoint: String = "https://id.example.com/auth", jkt: String? = nil) -> AuthorizationRequest {
        AuthorizationRequest(endpoint: endpoint, clientID: "app", redirectURI: "com.example.app:/cb", scope: "openid",
                             state: "st", codeVerifier: String(repeating: "a", count: 43), dpopJKT: jkt ?? self.jkt)
    }

    @Test func invalidEndpointIsRejected() {
        for e in v.authorizationInvalid {
            #expect(throws: PasskeyError.self, "\(e.reason)") { try request(endpoint: e.endpoint).url() }
        }
    }

    @Test func dpopJKTMustBeSHA256Thumbprint() {
        for bad in v.badJkt { #expect(throws: PasskeyError.self) { try request(jkt: bad).url() } }
    }

    @Test func sessionKeyThumbprintGoesInDpopJKT() throws {
        let jwk = try ECPublicJWK(x: Data(repeating: 1, count: 32), y: Data(repeating: 2, count: 32))
        let req = AuthorizationRequest.forKey(endpoint: "https://id.example.com/auth", clientID: "app",
                                              redirectURI: "com.example.app:/cb", scope: "openid", dpopKey: jwk)
        #expect(try req.url().absoluteString.hasSuffix("&dpop_jkt=" + jwk.thumbprint))
    }

    @Test func callbackMatchesVectors() {
        for c in v.callbacks {
            let result = Result { try AuthorizationResponse.parse(c.url, redirectURI: c.redirectUri, expectedState: c.state, issuer: c.issuer) }
            switch result {
            case .success(.code(let code)): #expect(c.outcome == "code:" + code, "\(c.url)")
            case .success(.error(let error)): #expect(c.outcome == "error:" + error, "\(c.url)")
            case .failure(let e): #expect(c.outcome == "refused" && e is PasskeyError, "\(c.url)")
            }
        }
    }

    @Test func errorsAndDescriptionsNeverCarryTheCode() {
        let code = "SplxlOBeZQQYbYS6WxSbIA"
        do {
            _ = try AuthorizationResponse.parse("com.example.app:/cb?code=\(code)&state=x", redirectURI: "com.example.app:/cb", expectedState: "st")
            Issue.record("deveria recusar")
        } catch {
            #expect(!String(describing: error).contains(code))
        }
        #expect(!String(describing: AuthorizationResponse.code(code)).contains(code))
        #expect(!String(describing: request()).contains(String(repeating: "a", count: 43)))
    }

    @Test func tokenRequestBodyMatchesVectors() throws {
        for t in v.tokenRequest {
            #expect(try TokenRequest.authorizationCode(code: t.code, redirectURI: t.redirectUri, clientID: t.clientId, codeVerifier: t.verifier) == t.body)
        }
    }
}
