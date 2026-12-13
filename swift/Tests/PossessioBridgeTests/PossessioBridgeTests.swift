// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Núcleo Swift da ponte contra spec/vectors (BK-B2..B11). Mesmos casos do teste Kotlin.
import CryptoKit
import Foundation
import Possessio
import PossessioBridge
import Testing

private struct BridgeVectors: Decodable {
    struct Key: Decodable { let x, y, d: String }
    struct Thumb: Decodable { let jkt: String }
    struct Attest: Decodable { let challenge, jkt, spki, clientDataHash: String }
    struct Ath: Decodable { let accessToken, ath: String }
    let keys: [String: Key]
    let thumbprints: [Thumb]
    let htuInvalid: [String]
    let attestBinding: [Attest]
    let ath: [Ath]

    static let shared: BridgeVectors = {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("spec/vectors/vectors.json")
        return try! JSONDecoder().decode(BridgeVectors.self, from: Data(contentsOf: url))
    }()
}

private actor Recorder: HTTPTransport {
    private(set) var requests: [URLRequest] = []
    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        requests.append(request)
        return (Data("ok".utf8), HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1",
                                                 headerFields: ["Content-Type": "text/plain"])!)
    }
}

/// Primeiro a chave dos vetores, depois chaves novas.
private final class TestKeys: BridgeSessionKeys, @unchecked Sendable {
    private let lock = NSLock()
    private var current: (any DPoPSigningKey)?
    private var created = 0
    func create() throws -> any DPoPSigningKey {
        lock.lock(); defer { lock.unlock() }
        let k: any DPoPSigningKey
        if created == 0 {
            let d = try Base64URL.decode(BridgeVectors.shared.keys["primary"]!.d)
            k = SoftwareP256SigningKey(privateKey: try P256.Signing.PrivateKey(rawRepresentation: d))
        } else {
            k = SoftwareP256SigningKey()
        }
        created += 1
        current = k
        return k
    }
    func load() throws -> (any DPoPSigningKey)? { lock.lock(); defer { lock.unlock() }; return current }
    func delete() { lock.lock(); defer { lock.unlock() }; current = nil }
}

@Suite("ponte nativa")
struct PossessioBridgeTests {
    let origin = "https://api.example.com"
    private let v = BridgeVectors.shared

    private func bridge(_ t: Recorder) throws -> PossessioBridge {
        PossessioBridge(configuration: try PossessioBridgeConfiguration(allowedOrigins: [origin], sessionKeys: TestKeys(), transport: t))
    }

    @Test func startSessionReturnsVectorThumbprint() async throws {
        let s = try await bridge(Recorder()).startSession()
        #expect(s.jkt == v.thumbprints[0].jkt)
        #expect(s.protection == "software")
    }

    @Test func callerDPoPAndAuthorizationAreDropped() async throws {
        let t = Recorder()
        let b = try bridge(t)
        _ = try await b.startSession()
        let token = v.ath[0].accessToken
        let r = try await b.fetch(BridgeRequest(method: "get", url: "\(origin)/v1/a?x=1",
                                                headers: [BridgeHeader("DPoP", "forged"), BridgeHeader("Authorization", "Bearer x"),
                                                          BridgeHeader("X-Trace", "1")], accessToken: token))
        #expect(r.status == 200)
        #expect(r.headers.contains(BridgeHeader("content-type", "text/plain")))
        let sent = try #require(await t.requests.first)
        let proof = try #require(sent.value(forHTTPHeaderField: "DPoP"))
        #expect(proof != "forged" && proof.split(separator: ".").count == 3)
        #expect(sent.value(forHTTPHeaderField: "Authorization") == "DPoP \(token)")
        #expect(sent.value(forHTTPHeaderField: "X-Trace") == "1")
        let claims = try JSONSerialization.jsonObject(with: Base64URL.decode(String(proof.split(separator: ".")[1]))) as! [String: Any]
        #expect(claims["htu"] as? String == "\(origin)/v1/a")
        #expect(claims["htm"] as? String == "GET")
        #expect(claims["ath"] as? String == v.ath[0].ath)
    }

    @Test func originOutsideListIsRefusedBeforeSending() async throws {
        let t = Recorder()
        let b = try bridge(t)
        _ = try await b.startSession()
        await #expect(throws: BridgeError.originNotAllowed) { try await b.fetch(BridgeRequest(method: "GET", url: "https://other.example.com/a")) }
        #expect(await t.requests.isEmpty)
    }

    @Test func htuInvalidVectorsAreInvalidUrl() async throws {
        let b = try bridge(Recorder())
        _ = try await b.startSession()
        for u in v.htuInvalid {
            await #expect(throws: BridgeError.invalidUrl) { try await b.fetch(BridgeRequest(method: "GET", url: u)) }
        }
    }

    @Test func noSessionNoSend() async throws {
        let t = Recorder()
        await #expect(throws: BridgeError.noSession) { try await bridge(t).fetch(BridgeRequest(method: "GET", url: "\(origin)/a")) }
        #expect(await t.requests.isEmpty)
    }

    @Test func bodyTooLarge() async throws {
        let b = PossessioBridge(configuration: try PossessioBridgeConfiguration(allowedOrigins: [origin], sessionKeys: TestKeys(),
                                                                               maxBodyBytes: 16, transport: Recorder()))
        _ = try await b.startSession()
        await #expect(throws: BridgeError.bodyTooLarge) {
            try await b.fetch(BridgeRequest(method: "POST", url: "\(origin)/a", body: Data(count: 17)))
        }
    }

    @Test func attestationBindingVectors() throws {
        for c in v.attestBinding {
            let h = try PossessioBridge.attestationClientDataHash(challenge: c.challenge, jkt: c.jkt, spkiS256: c.spki == "-" ? nil : c.spki)
            #expect(Base64URL.encode(h) == c.clientDataHash)
        }
    }

    @Test func allowedOriginsMustBeCanonical() {
        #expect(throws: BridgeError.notConfigured) {
            _ = try PossessioBridgeConfiguration(allowedOrigins: ["https://api.example.com/path"], sessionKeys: TestKeys())
        }
    }

    @Test func messagesRoundTrip() throws {
        let r = try BridgeMessages.request(["method": "put", "url": "\(origin)/a", "headers": [["Accept", "x"]], "bodyBase64": "AAEC/f7/"])
        #expect(r.method == "PUT")
        #expect(r.body == Data([0, 1, 2, 253, 254, 255]))
        #expect(r.headers == [BridgeHeader("accept", "x")])
        #expect(throws: BridgeError.invalidUrl) { _ = try BridgeMessages.request(["method": "GET"]) }
    }
}
