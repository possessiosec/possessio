// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
public import Foundation
public import Security

extension X509 {
    /// Período de validade (notBefore, notAfter) de um certificado DER.
    public static func validity(_ certificateDER: Data) throws -> (notBefore: Date, notAfter: Date) {
        do {
            var outer = DERReader([UInt8](certificateDER))
            var cert = DERReader(try outer.read(tag: 0x30))
            var tbs = DERReader(try cert.read(tag: 0x30))
            if tbs.peekTag == 0xA0 { _ = try tbs.read(tag: 0xA0) }
            _ = try tbs.read(tag: 0x02)
            _ = try tbs.read(tag: 0x30)
            _ = try tbs.read(tag: 0x30)
            var validity = DERReader(try tbs.read(tag: 0x30))
            let a = try readTime(&validity)
            let b = try readTime(&validity)
            return (a, b)
        } catch {
            throw PossessioError.encoding("certificado X.509 malformado")
        }
    }

    private static func readTime(_ r: inout DERReader) throws -> Date {
        let tag = r.peekTag
        guard tag == 0x17 || tag == 0x18 else { throw PossessioError.encoding("tempo X.509 inválido") }
        let bytes = try r.read(tag: tag!)
        guard let text = String(bytes: bytes, encoding: .ascii), text.hasSuffix("Z") else {
            throw PossessioError.encoding("tempo X.509 inválido")
        }
        let digits = Array(text.dropLast())
        func num(_ from: Int, _ len: Int) -> Int? { Int(String(digits[from..<min(from + len, digits.count)])) }
        var year: Int
        var i: Int
        if tag == 0x17 { // UTCTime: AAMMDDhhmmss, anos 50–99 = 19xx (RFC 5280 §4.1.2.5.1)
            guard digits.count == 12, let yy = num(0, 2) else { throw PossessioError.encoding("UTCTime inválido") }
            year = yy >= 50 ? 1900 + yy : 2000 + yy
            i = 2
        } else {
            guard digits.count == 14, let yyyy = num(0, 4) else { throw PossessioError.encoding("GeneralizedTime inválido") }
            year = yyyy
            i = 4
        }
        guard let mo = num(i, 2), let d = num(i + 2, 2), let h = num(i + 4, 2), let mi = num(i + 6, 2), let s = num(i + 8, 2)
        else { throw PossessioError.encoding("tempo X.509 inválido") }
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone(identifier: "GMT")!
        let comps = DateComponents(year: year, month: mo, day: d, hour: h, minute: mi, second: s)
        guard comps.isValidDate(in: cal), let date = cal.date(from: comps) else { throw PossessioError.encoding("data X.509 inválida") }
        return date
    }
}

/// Situação de datas de uma cadeia diante do relógio do aparelho.
public enum CertificateDateStatus: Sendable, Equatable {
    case valid
    /// Algum certificado ainda não vale: o relógio do aparelho está provavelmente atrasado.
    case notYetValid
    /// Algum certificado já venceu: o relógio está adiantado, ou o servidor está mesmo vencido.
    case expired
}

/// Classifica explicitamente erro de data (BK-C9), sem depender do código de erro do SecTrust:
/// com avaliação própria (pinning), o URLSession só devolve `-999 cancelled`.
/// Erro de data nunca deve ser tratado como certificado recusado: não apague identidade.
public enum CertificateDateClassifier {
    public static func classify(chain: [Data], at now: Date) -> CertificateDateStatus {
        for der in chain {
            guard let v = try? X509.validity(der) else { continue }
            if now < v.notBefore { return .notYetValid }
            if now > v.notAfter { return .expired }
        }
        return .valid
    }

    public static func classify(trust: SecTrust, at now: Date) -> CertificateDateStatus {
        let chain = (SecTrustCopyCertificateChain(trust) as? [SecCertificate]) ?? []
        return classify(chain: chain.map { SecCertificateCopyData($0) as Data }, at: now)
    }
}
