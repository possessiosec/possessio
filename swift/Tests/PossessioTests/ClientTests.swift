// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation
import Testing
@testable import Possessio

/// Transporte falso: grava as requisições e devolve as respostas programadas, em ordem.
actor ScriptedTransport: HTTPTransport {
    struct Reply: Sendable {
        var status = 200
        var headers: [String: String] = [:]
        var body = Data()
    }
    private var replies: [Reply]
    private(set) var requests: [URLRequest] = []

    init(_ replies: [Reply]) { self.replies = replies }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        requests.append(request)
        let r = replies.isEmpty ? Reply() : replies.removeFirst()
        let http = HTTPURLResponse(url: request.url!, statusCode: r.status, httpVersion: "HTTP/1.1", headerFields: r.headers)!
        return (r.body, http)
    }
}

@Suite("cliente unificado")
struct ClientTests {
    let url = URL(string: "https://api.example.com/v1/accounts?page=2")!

    private func dpop(now: Date = Date(timeIntervalSince1970: 1_800_000_000)) -> DPoPConfiguration {
        DPoPConfiguration(key: SoftwareP256SigningKey(), clock: ServerClock(now: { now }))
    }

    @Test func dpopOnSendsProofAndDPoPAuthorization() async throws {
        let t = ScriptedTransport([.init()])
        let client = PossessioClient(configuration: .init(dpop: dpop()), transport: t)
        _ = try await client.data(for: URLRequest(url: url), accessToken: "tok")
        let req = try #require(await t.requests.first)
        #expect(req.value(forHTTPHeaderField: "Authorization") == "DPoP tok")
        let proof = try #require(req.value(forHTTPHeaderField: "DPoP"))
        let p = try jsonSegment(proof, 1)
        #expect(p["htu"] as? String == "https://api.example.com/v1/accounts")
        #expect(p["ath"] as? String == DPoP.ath(for: "tok"))
    }

    @Test func dpopOffFallsBackToBearerWithoutProof() async throws {
        let t = ScriptedTransport([.init()])
        let client = PossessioClient(configuration: .init(), transport: t)
        _ = try await client.data(for: URLRequest(url: url), accessToken: "tok")
        let req = try #require(await t.requests.first)
        #expect(req.value(forHTTPHeaderField: "Authorization") == "Bearer tok")
        #expect(req.value(forHTTPHeaderField: "DPoP") == nil)
    }

    @Test func tokenEndpointCallHasProofWithoutAth() async throws {
        let t = ScriptedTransport([.init()])
        let client = PossessioClient(configuration: .init(dpop: dpop()), transport: t)
        var req = URLRequest(url: URL(string: "https://as.example.com/token")!)
        req.httpMethod = "POST"
        _ = try await client.data(for: req)
        let sent = try #require(await t.requests.first)
        #expect(sent.value(forHTTPHeaderField: "Authorization") == nil)
        let p = try jsonSegment(try #require(sent.value(forHTTPHeaderField: "DPoP")), 1)
        #expect(p["ath"] == nil)
        #expect(p["htm"] as? String == "POST")
    }

    @Test func useDPoPNonceRetriesOnceWithFreshProofAndNonce() async throws {
        let t = ScriptedTransport([
            .init(status: 401, headers: ["WWW-Authenticate": #"DPoP error="use_dpop_nonce""#, "DPoP-Nonce": "n1"]),
            .init(status: 200),
        ])
        let client = PossessioClient(configuration: .init(dpop: dpop()), transport: t)
        let (_, resp) = try await client.data(for: URLRequest(url: url), accessToken: "tok")
        #expect(resp.statusCode == 200)
        let reqs = await t.requests
        #expect(reqs.count == 2)
        let first = try jsonSegment(try #require(reqs[0].value(forHTTPHeaderField: "DPoP")), 1)
        let second = try jsonSegment(try #require(reqs[1].value(forHTTPHeaderField: "DPoP")), 1)
        #expect(first["nonce"] == nil)
        #expect(second["nonce"] as? String == "n1")
        #expect(first["jti"] as? String != second["jti"] as? String)
    }

    @Test func authorizationServerNonceChallengeIsRetriedToo() async throws {
        let t = ScriptedTransport([
            .init(status: 400, headers: ["DPoP-Nonce": "as-n"], body: Data(#"{"error":"use_dpop_nonce"}"#.utf8)),
            .init(status: 200),
        ])
        let client = PossessioClient(configuration: .init(dpop: dpop()), transport: t)
        var req = URLRequest(url: URL(string: "https://as.example.com/token")!)
        req.httpMethod = "POST"
        _ = try await client.data(for: req)
        #expect(await t.requests.count == 2)
    }

    @Test func nonceChallengeIsNotRetriedTwice() async throws {
        let challenge = ScriptedTransport.Reply(status: 401, headers: ["WWW-Authenticate": #"DPoP error="use_dpop_nonce""#, "DPoP-Nonce": "n"])
        let t = ScriptedTransport([challenge, challenge, .init()])
        let client = PossessioClient(configuration: .init(dpop: dpop()), transport: t)
        let (_, resp) = try await client.data(for: URLRequest(url: url), accessToken: "tok")
        #expect(resp.statusCode == 401)
        #expect(await t.requests.count == 2)
    }

    @Test func nonceFromAnyResponseIsUsedNextTime() async throws {
        let t = ScriptedTransport([.init(status: 200, headers: ["DPoP-Nonce": "fresh"]), .init()])
        let client = PossessioClient(configuration: .init(dpop: dpop()), transport: t)
        _ = try await client.data(for: URLRequest(url: url), accessToken: "tok")
        _ = try await client.data(for: URLRequest(url: url), accessToken: "tok")
        let second = try jsonSegment(try #require(await t.requests[1].value(forHTTPHeaderField: "DPoP")), 1)
        #expect(second["nonce"] as? String == "fresh")
    }

    @Test func invalidProofWithClockSkewIsRetriedOnceWithCorrectedIat() async throws {
        // Aparelho com uma hora de atraso; servidor responde com Date correto.
        let t = ScriptedTransport([
            .init(status: 401, headers: ["WWW-Authenticate": #"DPoP error="invalid_dpop_proof""#,
                                         "Date": "Fri, 15 Jan 2027 08:00:00 GMT"]),
            .init(),
        ])
        let deviceNow = Date(timeIntervalSince1970: 1_800_000_000 - 3_600) // 2027-01-15 07:00:00Z
        let client = PossessioClient(configuration: .init(dpop: dpop(now: deviceNow)), transport: t)
        _ = try await client.data(for: URLRequest(url: url), accessToken: "tok")
        let reqs = await t.requests
        #expect(reqs.count == 2)
        let second = try jsonSegment(try #require(reqs[1].value(forHTTPHeaderField: "DPoP")), 1)
        #expect(second["iat"] as? Int == 1_800_000_000)
    }

    @Test func invalidProofWithoutSkewIsNotRetried() async throws {
        let t = ScriptedTransport([.init(status: 401, headers: ["WWW-Authenticate": #"DPoP error="invalid_dpop_proof""#]), .init()])
        let client = PossessioClient(configuration: .init(dpop: dpop()), transport: t)
        let (_, resp) = try await client.data(for: URLRequest(url: url), accessToken: "tok")
        #expect(resp.statusCode == 401)
        #expect(await t.requests.count == 1)
    }

    @Test func callerSuppliedAuthorizationAndDPoPHeadersAreReplaced() async throws {
        let t = ScriptedTransport([.init()])
        let client = PossessioClient(configuration: .init(dpop: dpop()), transport: t)
        var req = URLRequest(url: url)
        req.setValue("Bearer stale", forHTTPHeaderField: "Authorization")
        req.setValue("forged", forHTTPHeaderField: "DPoP")
        _ = try await client.data(for: req, accessToken: "tok")
        let sent = try #require(await t.requests.first)
        #expect(sent.value(forHTTPHeaderField: "Authorization") == "DPoP tok")
        #expect(sent.value(forHTTPHeaderField: "DPoP") != "forged")
    }
}

/// Remetente vazio para montar URLAuthenticationChallenge nos testes.
final class NullSender: NSObject, URLAuthenticationChallengeSender {
    func use(_ credential: URLCredential, for challenge: URLAuthenticationChallenge) {}
    func continueWithoutCredential(for challenge: URLAuthenticationChallenge) {}
    func cancel(_ challenge: URLAuthenticationChallenge) {}
}

@Suite("delegate de sessão: mTLS e redirects")
struct SessionPolicyTests {
    private func challenge(_ method: String) -> URLAuthenticationChallenge {
        let space = URLProtectionSpace(host: "mtls.example.com", port: 443, protocol: "https", realm: nil, authenticationMethod: method)
        return URLAuthenticationChallenge(protectionSpace: space, proposedCredential: nil, previousFailureCount: 0,
                                          failureResponse: nil, error: nil, sender: NullSender())
    }

    @Test func clientCertificateChallengeWithoutMTLSUsesDefaultHandling() {
        let policy = SessionPolicy(mtls: nil, serverTrust: nil, followRedirects: false)
        let (disposition, credential) = policy.respond(to: challenge(NSURLAuthenticationMethodClientCertificate))
        #expect(disposition == .performDefaultHandling)
        #expect(credential == nil)
    }

    @Test func clientCertificateChallengeWithoutIdentityYetUsesDefaultHandling() {
        let policy = SessionPolicy(mtls: MTLSConfiguration(identityProvider: FixedIdentityProvider(nil)),
                                   serverTrust: nil, followRedirects: false)
        let (disposition, _) = policy.respond(to: challenge(NSURLAuthenticationMethodClientCertificate))
        #expect(disposition == .performDefaultHandling)
    }

    @Test func serverTrustGoesToTheInjectedEvaluator() {
        let policy = SessionPolicy(mtls: nil, serverTrust: RejectAllTrust(), followRedirects: false)
        let (disposition, _) = policy.respond(to: challenge(NSURLAuthenticationMethodServerTrust))
        #expect(disposition == .cancelAuthenticationChallenge)
    }

    @Test func redirectsAreRefusedWhenDPoPIsOn() {
        #expect(PossessioConfiguration(dpop: DPoPConfiguration(key: SoftwareP256SigningKey())).followsRedirects == false)
        #expect(PossessioConfiguration().followsRedirects == true)
    }
}

struct RejectAllTrust: ServerTrustEvaluator {
    func evaluate(_ challenge: URLAuthenticationChallenge) -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        (.cancelAuthenticationChallenge, nil)
    }
}
