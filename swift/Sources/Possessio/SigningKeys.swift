// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
public import CryptoKit
public import Foundation
public import Security

/// Onde a chave privada vive. Registre em telemetria: é a garantia real que o aparelho dá.
public enum KeyProtection: String, Sendable, Codable {
    /// Secure Enclave: a chave nunca sai do hardware.
    case secureEnclave
    /// Chave em software, cifrada pela Keychain (ex.: Simulador). Extraível em aparelho comprometido.
    case software
}

/// Chave que assina proofs DPoP com ES256 (P-256) ou ES384 (P-384); o alg segue a curva de publicJWK.
public protocol DPoPSigningKey: Sendable {
    var publicJWK: ECPublicJWK { get }
    var protection: KeyProtection { get }
    /// Assina `message` com ECDSA e o hash da curva; devolve R || S (64 bytes na P-256, 96 na P-384, formato JWS).
    func sign(_ message: Data) throws -> Data
}

/// Chave CryptoKit em memória. Útil em testes e como fallback sem Secure Enclave.
public struct SoftwareP256SigningKey: DPoPSigningKey {
    let signer: P256.Signing.PrivateKey
    // O tipo vai qualificado pelo módulo (é o mesmo P256.Signing.PrivateKey do CryptoKit; a API pública não muda).
    public init(privateKey: CryptoKit.P256.Signing.PrivateKey = .init()) { self.signer = privateKey }
    public var publicJWK: ECPublicJWK { ECPublicJWK(publicKey: signer.publicKey) }
    public var protection: KeyProtection { .software }
    public func sign(_ message: Data) throws -> Data { try signer.signature(for: message).rawRepresentation }
}

/// Chave P-384 em software (S-0064): assina ES384.
///
/// - Warning: o Secure Enclave só faz P-256, então esta chave fica fora do hardware e é extraível em aparelho
///   comprometido. No iOS o padrão é a chave P-256 no Secure Enclave (KeychainDPoPKeyStore), que protege mais.
///   Use esta só se a política exigir P-384 e aceitar perder o vínculo com o hardware.
public struct SoftwareP384SigningKey: DPoPSigningKey {
    let signer: P384.Signing.PrivateKey
    public init(privateKey: CryptoKit.P384.Signing.PrivateKey = .init()) { self.signer = privateKey }
    public var publicJWK: ECPublicJWK { ECPublicJWK(publicKey: signer.publicKey) }
    public var protection: KeyProtection { .software }
    public func sign(_ message: Data) throws -> Data { try signer.signature(for: message).rawRepresentation }
}

#if !os(tvOS)
/// Chave no Secure Enclave via CryptoKit. `dataRepresentation` é um blob cifrado
/// que só este Secure Enclave abre; não é a chave privada.
public struct SecureEnclaveP256SigningKey: DPoPSigningKey {
    let privateKey: SecureEnclave.P256.Signing.PrivateKey
    public init(privateKey: SecureEnclave.P256.Signing.PrivateKey) { self.privateKey = privateKey }
    public var publicJWK: ECPublicJWK { ECPublicJWK(publicKey: privateKey.publicKey) }
    public var protection: KeyProtection { .secureEnclave }
    public func sign(_ message: Data) throws -> Data { try privateKey.signature(for: message).rawRepresentation }
}
#endif

/// Chave guardada como item da Keychain (SecKey), por exemplo a mesma usada no mTLS. Aceita P-256 e P-384 (o
/// nome ficou da primeira versão); o hash segue a curva.
/// SecKey é um objeto CoreFoundation imutável e seguro entre threads.
public struct SecKeyP256SigningKey: DPoPSigningKey, @unchecked Sendable {
    let key: SecKey
    public let publicJWK: ECPublicJWK
    public let protection: KeyProtection

    public init(privateKey: SecKey, protection: KeyProtection) throws {
        guard let pub = SecKeyCopyPublicKey(privateKey) else { throw PossessioError.invalidKey("SecKey sem chave pública") }
        var error: Unmanaged<CFError>?
        guard let x963 = SecKeyCopyExternalRepresentation(pub, &error) as Data? else {
            throw PossessioError.invalidKey("não consegui exportar a chave pública")
        }
        self.key = privateKey
        self.publicJWK = try ECPublicJWK(x963: x963)
        self.protection = protection
    }

    public func sign(_ message: Data) throws -> Data {
        var error: Unmanaged<CFError>?
        let p384 = publicJWK.crv == "P-384"
        let algorithm: SecKeyAlgorithm = p384 ? .ecdsaSignatureMessageX962SHA384 : .ecdsaSignatureMessageX962SHA256
        guard let der = SecKeyCreateSignature(key, algorithm, message as CFData, &error) as Data? else {
            throw PossessioError.invalidSignature("SecKeyCreateSignature falhou")
        }
        return try ECDSASignature.raw(fromDER: der, size: p384 ? 48 : 32)
    }
}
