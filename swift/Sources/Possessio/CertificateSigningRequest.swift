// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
public import CryptoKit
public import Foundation

/// CSR PKCS#10 (RFC 2986) para chave EC P-256, sem dependências. O iOS não tem gerador
/// de CSR; este codificador cobre o caso da matrícula: subject vazio (ou só CN), SPKI
/// P-256, atributos vazios e assinatura ecdsa-with-SHA256 feita por quem guarda a chave.
public enum CertificateSigningRequest {
    private static let idEcPublicKey: [UInt8] = [0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]
    private static let prime256v1: [UInt8] = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]
    private static let ecdsaWithSHA256: [UInt8] = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]
    private static let commonNameOID: [UInt8] = [0x06, 0x03, 0x55, 0x04, 0x03]

    /// - Parameter sign: recebe o CertificationRequestInfo e devolve a assinatura ECDSA em DER.
    public static func make(publicKey: P256.Signing.PublicKey, commonName: String? = nil,
                            sign: (Data) throws -> Data) throws -> Data {
        try make(publicKeyX963: publicKey.x963Representation, commonName: commonName, sign: sign)
    }

    public static func make(publicKeyX963: Data, commonName: String? = nil, sign: (Data) throws -> Data) throws -> Data {
        guard publicKeyX963.count == 65, publicKeyX963.first == 0x04 else {
            throw PossessioError.invalidKey("esperava ponto P-256 X9.63 não comprimido")
        }
        var subject: [UInt8] = []
        if let commonName {
            let atv = DER.tlv(0x30, commonNameOID + DER.tlv(0x0C, Array(commonName.utf8)))
            subject = DER.tlv(0x31, atv)
        }
        let spki = DER.tlv(0x30, DER.tlv(0x30, idEcPublicKey + prime256v1) + DER.tlv(0x03, [0x00] + Array(publicKeyX963)))
        let info = DER.tlv(0x30, DER.tlv(0x02, [0x00]) + DER.tlv(0x30, subject) + spki + [0xA0, 0x00])
        let signature = try sign(Data(info))
        _ = try ECDSASignature.raw(fromDER: signature) // garante DER válido antes de enviar
        return Data(DER.tlv(0x30, info + DER.tlv(0x30, ecdsaWithSHA256) + DER.tlv(0x03, [0x00] + Array(signature))))
    }

    /// Separa CertificationRequestInfo e assinatura (DER). Útil em testes e no servidor.
    public static func split(_ csr: Data) throws -> (info: Data, signature: Data) {
        var outer = DERReader([UInt8](csr))
        var body = DERReader(try outer.read(tag: 0x30))
        let info = try body.readRaw(tag: 0x30)
        _ = try body.read(tag: 0x30)
        let bits = try body.read(tag: 0x03)
        guard bits.first == 0x00, body.isAtEnd, outer.isAtEnd else { throw PossessioError.encoding("CSR malformado") }
        return (Data(info), Data(bits.dropFirst()))
    }
}
