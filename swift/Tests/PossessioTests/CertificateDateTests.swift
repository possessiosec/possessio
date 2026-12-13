// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
import Foundation
import Security
import Testing
@testable import Possessio

@Suite("classificador de data do certificado (BK-C9)")
struct CertificateDateTests {
    let cert = Vectors.shared.certificate
    var der: Data { try! Base64URL.decode(cert.der) }
    var notBefore: Date { Date(timeIntervalSince1970: TimeInterval(cert.notBefore)) }
    var notAfter: Date { Date(timeIntervalSince1970: TimeInterval(cert.notAfter)) }
    let backupPin = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

    private func trust() throws -> SecTrust {
        let c = try #require(SecCertificateCreateWithData(nil, der as CFData))
        var t: SecTrust?
        #expect(SecTrustCreateWithCertificates(c, SecPolicyCreateBasicX509(), &t) == errSecSuccess)
        return try #require(t)
    }

    @Test func validityMatchesOpenSSL() throws {
        let v = try X509.validity(der)
        #expect(v.notBefore == notBefore)
        #expect(v.notAfter == notAfter)
    }

    @Test func classifiesTheChainAgainstTheDeviceClock() {
        #expect(CertificateDateClassifier.classify(chain: [der], at: notBefore.addingTimeInterval(-1)) == .notYetValid)
        #expect(CertificateDateClassifier.classify(chain: [der], at: notBefore) == .valid)
        #expect(CertificateDateClassifier.classify(chain: [der], at: notAfter) == .valid)
        #expect(CertificateDateClassifier.classify(chain: [der], at: notAfter.addingTimeInterval(1)) == .expired)
    }

    @Test func classifiesFromASecTrust() throws {
        #expect(CertificateDateClassifier.classify(trust: try trust(), at: notAfter.addingTimeInterval(86_400)) == .expired)
    }

    @Test func unreadableCertificateIsNotADateProblem() {
        #expect(CertificateDateClassifier.classify(chain: [Data([0x30, 0x00])], at: Date()) == .valid)
    }

    @Test func dateWinsOverUntrustedAnchor() throws {
        // Relógio do aparelho muito adiantado: a avaliação do sistema falha, e a causa é a data,
        // não o certificado. Nunca deve virar "certificado recusado".
        let future = notAfter.addingTimeInterval(86_400)
        let ev = SPKIPinningEvaluator(pinSet: try PinSet(["api.example.com": [cert.spkiSha256, backupPin]]), now: { future })
        #expect(ev.check(trust: try trust(), host: "api.example.com") == .certificateDateInvalid(host: "api.example.com"))
    }

    @Test func untrustedWithGoodDatesIsStillRefused() throws {
        let ev = SPKIPinningEvaluator(pinSet: try PinSet(["api.example.com": [cert.spkiSha256, backupPin]]), now: { Date() })
        #expect(ev.check(trust: try trust(), host: "api.example.com") == .systemTrustFailed(host: "api.example.com"))
    }

    @Test func dateFailureSurfacesAsDeviceClockError() async throws {
        let future = notAfter.addingTimeInterval(86_400)
        let ev = SPKIPinningEvaluator(pinSet: try PinSet(["api.example.com": [cert.spkiSha256, backupPin]]), now: { future })
        _ = ev.check(trust: try trust(), host: "api.example.com")
        let client = PossessioClient(configuration: .init(serverTrust: ev), transport: FailingTransport(URLError(.cancelled)))
        await #expect(throws: PossessioError.deviceClockSuspect) {
            _ = try await client.data(for: URLRequest(url: URL(string: "https://api.example.com/x")!))
        }
    }
}
