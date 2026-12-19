// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
public import CryptoKit
public import Foundation

/// CSR PKCS#10 (RFC 2986) para chave EC P-256 ou P-384, sem dependências. O iOS não tem gerador
/// de CSR; este codificador cobre o caso da matrícula: subject vazio (ou só CN), SPKI
/// P-256 ou P-384, atributos vazios e assinatura feita por quem guarda a chave. O hash segue a curva
/// (BK-M4, BK-CA07): ecdsa-with-SHA256 na P-256 e ecdsa-with-SHA384 na P-384.
public enum CertificateSigningRequest {
    private static let idEcPublicKey: [UInt8] = [0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]
    private static let prime256v1: [UInt8] = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]
    private static let ecdsaWithSHA256: [UInt8] = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]
    private static let secp384r1: [UInt8] = [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22]
    private static let ecdsaWithSHA384: [UInt8] = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03]
    private static let commonNameOID: [UInt8] = [0x06, 0x03, 0x55, 0x04, 0x03]

    /// Chave P-384: `sign` assina com SHA-384.
    public static func make(publicKey: P384.Signing.PublicKey, commonName: String? = nil,
                            sign: (Data) throws -> Data) throws -> Data {
        try make(publicKeyX963: publicKey.x963Representation, commonName: commonName, sign: sign)
    }

    /// - Parameter sign: recebe o CertificationRequestInfo e devolve a assinatura ECDSA em DER.
    public static func make(publicKey: P256.Signing.PublicKey, commonName: String? = nil,
                            sign: (Data) throws -> Data) throws -> Data {
        try make(publicKeyX963: publicKey.x963Representation, commonName: commonName, sign: sign)
    }

    public static func make(publicKeyX963: Data, commonName: String? = nil, sign: (Data) throws -> Data) throws -> Data {
        guard publicKeyX963.count == 65 || publicKeyX963.count == 97, publicKeyX963.first == 0x04 else {
            throw PossessioError.invalidKey("esperava ponto P-256 ou P-384 X9.63 não comprimido")
        }
        let p384 = publicKeyX963.count == 97
        let curveOID = p384 ? secp384r1 : prime256v1
        let signatureOID = p384 ? ecdsaWithSHA384 : ecdsaWithSHA256
        var subject: [UInt8] = []
        if let commonName {
            let atv = DER.tlv(0x30, commonNameOID + DER.tlv(0x0C, Array(commonName.utf8)))
            subject = DER.tlv(0x31, atv)
        }
        let spki = DER.tlv(0x30, DER.tlv(0x30, idEcPublicKey + curveOID) + DER.tlv(0x03, [0x00] + Array(publicKeyX963)))
        let info = DER.tlv(0x30, DER.tlv(0x02, [0x00]) + DER.tlv(0x30, subject) + spki + [0xA0, 0x00])
        let signature = try sign(Data(info))
        _ = try ECDSASignature.raw(fromDER: signature, size: p384 ? 48 : 32) // garante DER válido antes de enviar
        return Data(DER.tlv(0x30, info + DER.tlv(0x30, signatureOID) + DER.tlv(0x03, [0x00] + Array(signature))))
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
