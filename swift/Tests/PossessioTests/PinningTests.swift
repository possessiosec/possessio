// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
import Foundation
import Security
import Testing
@testable import Possessio

@Suite("pinning SPKI (BK-C8) e relógio (BK-C9)")
struct PinningTests {
    let cert = Vectors.shared.certificate
    let backupPin = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

    private func trust() throws -> SecTrust {
        let c = try #require(SecCertificateCreateWithData(nil, try Base64URL.decode(cert.der) as CFData))
        var t: SecTrust?
        #expect(SecTrustCreateWithCertificates(c, SecPolicyCreateBasicX509(), &t) == errSecSuccess)
        return try #require(t)
    }

    @Test func spkiIsExtractedFromTheCertificate() throws {
        let der = try Base64URL.decode(cert.der)
        #expect(try X509.subjectPublicKeyInfo(der) == Base64URL.decode(cert.spkiDer))
        #expect(try X509.spkiSHA256(der) == cert.spkiSha256)
    }

    @Test func pinSetRequiresAtLeastTwoPinsPerHost() {
        #expect(throws: PossessioError.invalidPinSet(host: "api.example.com")) {
            try PinSet(["api.example.com": [cert.spkiSha256]])
        }
        #expect(throws: PossessioError.invalidPinSet(host: "api.example.com")) {
            try PinSet(["api.example.com": [cert.spkiSha256, "não é base64"]])
        }
    }

    @Test func hostsAreCaseInsensitive() throws {
        let pins = try PinSet(["API.Example.com": [cert.spkiSha256, backupPin]])
        #expect(pins.pins(for: "api.example.COM") == [cert.spkiSha256, backupPin])
        #expect(pins.pins(for: "other.example.com") == nil)
    }

    @Test func matchingPinPasses() throws {
        let ev = SPKIPinningEvaluator(pinSet: try PinSet(["api.example.com": [cert.spkiSha256, backupPin]]), requireSystemTrust: false)
        #expect(ev.check(trust: try trust(), host: "api.example.com") == nil)
    }

    @Test func backupPinAloneIsEnoughAfterRotation() throws {
        // O servidor passou para a chave reserva: o pin atual do app é o antigo, o reserva é o do certificado.
        let ev = SPKIPinningEvaluator(pinSet: try PinSet(["api.example.com": [backupPin, cert.spkiSha256]]), requireSystemTrust: false)
        #expect(ev.check(trust: try trust(), host: "api.example.com") == nil)
    }

    @Test func unknownKeyIsRefusedWithTypedError() throws {
        let ev = SPKIPinningEvaluator(pinSet: try PinSet(["api.example.com": [backupPin, "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="]]), requireSystemTrust: false)
        #expect(ev.check(trust: try trust(), host: "api.example.com") == .noPinMatch(host: "api.example.com"))
        #expect(ev.takeFailure(for: "api.example.com") == .noPinMatch(host: "api.example.com"))
        #expect(ev.takeFailure(for: "api.example.com") == nil)
    }

    @Test func unpinnedHostFallsBackToSystemTrust() throws {
        let ev = SPKIPinningEvaluator(pinSet: try PinSet(["api.example.com": [cert.spkiSha256, backupPin]]), requireSystemTrust: false)
        #expect(ev.check(trust: try trust(), host: "cdn.example.com") == nil)
    }

    @Test func systemTrustStillRequired() throws {
        // Com a avaliação do sistema ligada, um autoassinado fora das âncoras não passa, mesmo com pin certo.
        let ev = SPKIPinningEvaluator(pinSet: try PinSet(["api.example.com": [cert.spkiSha256, backupPin]]))
        #expect(ev.check(trust: try trust(), host: "api.example.com") != nil)
    }

    @Test func clientTurnsCancelledHandshakeIntoPinningError() async throws {
        let ev = SPKIPinningEvaluator(pinSet: try PinSet(["api.example.com": [backupPin, "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="]]), requireSystemTrust: false)
        _ = ev.check(trust: try trust(), host: "api.example.com") // registra a falha como no handshake
        let client = PossessioClient(configuration: .init(serverTrust: ev), transport: FailingTransport(URLError(.cancelled)))
        await #expect(throws: PossessioError.pinning(host: "api.example.com")) {
            _ = try await client.data(for: URLRequest(url: URL(string: "https://api.example.com/x")!))
        }
    }

    @Test(arguments: [URLError.Code.serverCertificateNotYetValid, .serverCertificateHasBadDate])
    func certificateDateErrorsBecomeDeviceClockError(code: URLError.Code) async throws {
        let client = PossessioClient(configuration: .init(), transport: FailingTransport(URLError(code)))
        await #expect(throws: PossessioError.deviceClockSuspect) {
            _ = try await client.data(for: URLRequest(url: URL(string: "https://api.example.com/x")!))
        }
    }

    @Test func otherNetworkErrorsPassThrough() async throws {
        let client = PossessioClient(configuration: .init(), transport: FailingTransport(URLError(.timedOut)))
        await #expect(throws: URLError.self) {
            _ = try await client.data(for: URLRequest(url: URL(string: "https://api.example.com/x")!))
        }
    }

    @Test func clockOffsetIsExposed() async throws {
        let clock = ServerClock(now: { Date(timeIntervalSince1970: 1_800_000_000 - 3_600) })
        let t = ScriptedTransport([.init(headers: ["Date": "Fri, 15 Jan 2027 08:00:00 GMT"])])
        let client = PossessioClient(configuration: .init(dpop: DPoPConfiguration(key: SoftwareP256SigningKey(), clock: clock)), transport: t)
        #expect(client.serverClockOffset == 0)
        _ = try await client.data(for: URLRequest(url: URL(string: "https://api.example.com/x")!))
        #expect(client.serverClockOffset == 3_600)
    }
}

struct FailingTransport: HTTPTransport {
    let error: URLError
    init(_ error: URLError) { self.error = error }
    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) { throw error }
}
