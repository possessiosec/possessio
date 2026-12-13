// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
public import Foundation
public import Security
import CryptoKit
import os

/// Utilidades de X.509 sem dependências.
public enum X509 {
    /// SubjectPublicKeyInfo (DER) de um certificado DER.
    public static func subjectPublicKeyInfo(_ certificateDER: Data) throws -> Data {
        do {
            var outer = DERReader([UInt8](certificateDER))
            var cert = DERReader(try outer.read(tag: 0x30))
            var tbs = DERReader(try cert.read(tag: 0x30))
            if tbs.peekTag == 0xA0 { _ = try tbs.read(tag: 0xA0) } // versão
            _ = try tbs.read(tag: 0x02) // número de série
            _ = try tbs.read(tag: 0x30) // algoritmo de assinatura
            _ = try tbs.read(tag: 0x30) // emissor
            _ = try tbs.read(tag: 0x30) // validade
            _ = try tbs.read(tag: 0x30) // sujeito
            return Data(try tbs.readRaw(tag: 0x30))
        } catch {
            throw PossessioError.encoding("certificado X.509 malformado")
        }
    }

    /// Pin SPKI (RFC 7469): base64(SHA-256(SubjectPublicKeyInfo)).
    public static func spkiSHA256(_ certificateDER: Data) throws -> String {
        Data(SHA256.hash(data: try subjectPublicKeyInfo(certificateDER))).base64EncodedString()
    }
}

/// Pins SPKI por host. Cada host precisa de pelo menos 2 pins: o da chave atual e o de uma
/// chave reserva guardada offline, para a troca do certificado de borda não derrubar o app.
public struct PinSet: Sendable, Equatable {
    private let pinsByHost: [String: Set<String>]

    /// - Parameter pins: host → pins em base64 (SHA-256 do SPKI, 32 bytes).
    public init(_ pins: [String: Set<String>]) throws {
        var map: [String: Set<String>] = [:]
        for (host, set) in pins {
            let valid = set.allSatisfy { Data(base64Encoded: $0)?.count == 32 }
            guard set.count >= 2, valid else { throw PossessioError.invalidPinSet(host: host) }
            map[host.lowercased()] = set
        }
        pinsByHost = map
    }

    /// Pins do host, ou `nil` se o host não é fixado (vale só a avaliação do sistema).
    public func pins(for host: String) -> Set<String>? { pinsByHost[host.lowercased()] }
}

/// Por que um certificado de servidor foi recusado.
public enum PinningError: Error, Sendable, Equatable {
    case systemTrustFailed(host: String)
    case certificateDateInvalid(host: String)
    case noPinMatch(host: String)
}

/// Avaliador de ServerTrust com pinning SPKI. A cadeia precisa passar na avaliação do sistema
/// (com o nome do host) e algum certificado da cadeia precisa ter SPKI entre os pins do host.
public final class SPKIPinningEvaluator: ServerTrustEvaluator {
    public let pinSet: PinSet
    private let requireSystemTrust: Bool
    private let now: @Sendable () -> Date
    private let failures = OSAllocatedUnfairLock<[String: PinningError]>(initialState: [:])

    /// - Parameter requireSystemTrust: desligue só em testes.
    /// - Parameter now: relógio do aparelho (injetável em testes).
    public init(pinSet: PinSet, requireSystemTrust: Bool = true, now: @escaping @Sendable () -> Date = { Date() }) {
        self.pinSet = pinSet
        self.requireSystemTrust = requireSystemTrust
        self.now = now
    }

    public func evaluate(_ challenge: URLAuthenticationChallenge) -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        guard let trust = challenge.protectionSpace.serverTrust else { return (.cancelAuthenticationChallenge, nil) }
        if check(trust: trust, host: challenge.protectionSpace.host) != nil { return (.cancelAuthenticationChallenge, nil) }
        return (.useCredential, URLCredential(trust: trust))
    }

    /// Avalia a cadeia; `nil` quando aceita. Toda recusa fica registrada para `takeFailure`.
    public func check(trust: SecTrust, host: String) -> PinningError? {
        let failure = evaluate(trust: trust, host: host)
        if let failure { failures.withLock { $0[host.lowercased()] = failure } }
        return failure
    }

    /// Última recusa do host, removida ao ler. O cliente usa para trocar o `cancelled` do URLSession por um erro tipado.
    public func takeFailure(for host: String) -> PinningError? {
        failures.withLock { $0.removeValue(forKey: host.lowercased()) }
    }

    private func evaluate(trust: SecTrust, host: String) -> PinningError? {
        if requireSystemTrust {
            let date = now()
            SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, host as CFString))
            SecTrustSetVerifyDate(trust, date as CFDate)
            var error: CFError?
            if !SecTrustEvaluateWithError(trust, &error) {
                // Data primeiro: uma falha por data nunca vira "certificado recusado".
                if CertificateDateClassifier.classify(trust: trust, at: date) != .valid {
                    return .certificateDateInvalid(host: host)
                }
                let code = error.map { CFErrorGetCode($0) } ?? 0
                if code == Int(errSecCertificateExpired) || code == Int(errSecCertificateNotValidYet) {
                    return .certificateDateInvalid(host: host)
                }
                return .systemTrustFailed(host: host)
            }
        }
        guard let pins = pinSet.pins(for: host) else { return nil }
        let chain = (SecTrustCopyCertificateChain(trust) as? [SecCertificate]) ?? []
        for cert in chain {
            if let pin = try? X509.spkiSHA256(SecCertificateCopyData(cert) as Data), pins.contains(pin) { return nil }
        }
        return .noPinMatch(host: host)
    }
}
