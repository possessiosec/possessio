// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
import CryptoKit
public import Foundation
public import Security
import os

/// Identidade de cliente para mTLS: certificado do aparelho + chave na Keychain.
/// SecIdentity e SecCertificate são objetos CoreFoundation imutáveis e seguros entre threads.
public struct ClientIdentity: @unchecked Sendable {
    public let identity: SecIdentity
    /// Intermediárias enviadas no handshake (sem a raiz).
    public let intermediates: [SecCertificate]

    public init(identity: SecIdentity, intermediates: [SecCertificate] = []) {
        self.identity = identity
        self.intermediates = intermediates
    }

    /// Certificado do aparelho em DER.
    public var certificateDER: Data? {
        var cert: SecCertificate?
        guard SecIdentityCopyCertificate(identity, &cert) == errSecSuccess, let cert else { return nil }
        return SecCertificateCopyData(cert) as Data
    }

    /// `x5t#S256` do certificado do aparelho (RFC 8705 §3.1).
    public var x5tS256: String? { certificateDER.map(CertificateThumbprint.x5tS256(der:)) }

    var credential: URLCredential {
        URLCredential(identity: identity, certificates: intermediates, persistence: .forSession)
    }
}

/// Fonte da identidade atual. Lida a cada handshake, então uma renovação vale para
/// as próximas conexões (chame `PossessioClient.resetConnections()` após renovar).
public protocol ClientIdentityProvider: Sendable {
    func currentIdentity() -> ClientIdentity?
}

/// Identidade fixa (ou nenhuma).
public struct FixedIdentityProvider: ClientIdentityProvider {
    private let identity: ClientIdentity?
    public init(_ identity: ClientIdentity?) { self.identity = identity }
    public func currentIdentity() -> ClientIdentity? { identity }
}

/// Identidade trocável em tempo de execução: matrícula, renovação, revogação.
public final class MutableIdentityProvider: ClientIdentityProvider {
    private let state = OSAllocatedUnfairLock<ClientIdentity?>(initialState: nil)
    public init(_ identity: ClientIdentity? = nil) { state.withLock { $0 = identity } }
    public func set(_ identity: ClientIdentity?) { state.withLock { $0 = identity } }
    public func currentIdentity() -> ClientIdentity? { state.withLock { $0 } }
}

public enum CertificateThumbprint {
    /// base64url(SHA-256(certificado DER)), o `cnf.x5t#S256` da RFC 8705.
    public static func x5tS256(der: Data) -> String { Base64URL.encode(Data(SHA256.hash(data: der))) }

    /// Converte o `Hash` hexadecimal de um XFCC (Envoy e afins) para `x5t#S256`.
    public static func x5tS256(sha256Hex hex: String) throws -> String {
        let chars = Array(hex.lowercased())
        guard chars.count == 64 else { throw PossessioError.encoding("hash SHA-256 hex precisa de 64 caracteres") }
        var bytes = [UInt8]()
        for i in stride(from: 0, to: 64, by: 2) {
            guard let b = UInt8(String(chars[i...i + 1]), radix: 16) else { throw PossessioError.encoding("hex inválido") }
            bytes.append(b)
        }
        return Base64URL.encode(Data(bytes))
    }
}

/// Guarda da chave e do certificado do mTLS na Keychain. A chave é um item permanente
/// (Secure Enclave quando houver); ao gravar o certificado, a Keychain forma a SecIdentity.
/// No iOS não há API pública para montar SecIdentity a partir de chave + certificado.
public struct KeychainIdentityStore: Sendable {
    /// Prefixo das tags de chave e rótulos de certificado. Use algo do seu app, ex.: "com.suaempresa.app.mtls".
    public let namespace: String

    public init(namespace: String) { self.namespace = namespace }

    private func tag(_ generation: String) -> Data { Data("\(namespace).key.\(generation)".utf8) }
    private func label(_ generation: String) -> String { "\(namespace).cert.\(generation)" }

    /// Cria a chave da geração `generation` (muda a cada renovação do certificado).
    /// Devolve a chave e a proteção obtida; sem Secure Enclave (Simulador), cai para software.
    public func createKey(generation: String, requireSecureEnclave: Bool = false) throws -> (SecKey, KeyProtection) {
        var error: Unmanaged<CFError>?
        var privateAttrs: [CFString: Any] = [kSecAttrIsPermanent: true, kSecAttrApplicationTag: tag(generation)]
        var attrs: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256,
                                      kSecUseDataProtectionKeychain: true]
        let enclave = SecureEnclave.isAvailable
        if requireSecureEnclave && !enclave { throw PossessioError.secureEnclaveUnavailable }
        if enclave {
            guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                                                               .privateKeyUsage, &error)
            else { throw PossessioError.invalidKey("SecAccessControlCreateWithFlags falhou") }
            privateAttrs[kSecAttrAccessControl] = access
            attrs[kSecAttrTokenID] = kSecAttrTokenIDSecureEnclave
        } else {
            privateAttrs[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        }
        attrs[kSecPrivateKeyAttrs] = privateAttrs
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error) else {
            throw PossessioError.invalidKey("SecKeyCreateRandomKey falhou")
        }
        return (key, enclave ? .secureEnclave : .software)
    }

    /// Ponto público X9.63 da chave, para o CSR.
    public static func publicKeyX963(of key: SecKey) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let pub = SecKeyCopyPublicKey(key), let x963 = SecKeyCopyExternalRepresentation(pub, &error) as Data? else {
            throw PossessioError.invalidKey("não consegui exportar a chave pública")
        }
        return x963
    }

    /// Assina o CertificationRequestInfo do CSR (DER, como pede o PKCS#10). O hash segue a curva da chave:
    /// SHA-256 na P-256 e SHA-384 na P-384 (BK-CA07).
    public static func signCSR(_ tbs: Data, with key: SecKey) throws -> Data {
        var error: Unmanaged<CFError>?
        let bits = (SecKeyCopyAttributes(key) as? [CFString: Any])?[kSecAttrKeySizeInBits] as? Int
        let algorithm: SecKeyAlgorithm = bits == 384 ? .ecdsaSignatureMessageX962SHA384 : .ecdsaSignatureMessageX962SHA256
        guard let sig = SecKeyCreateSignature(key, algorithm, tbs as CFData, &error) as Data? else {
            throw PossessioError.invalidSignature("SecKeyCreateSignature falhou")
        }
        return sig
    }

    /// Grava o certificado emitido para a geração.
    public func storeCertificate(der: Data, generation: String) throws {
        guard let cert = SecCertificateCreateWithData(nil, der as CFData) else { throw PossessioError.invalidKey("certificado DER inválido") }
        let status = SecItemAdd([
            kSecClass: kSecClassCertificate, kSecValueRef: cert, kSecAttrLabel: label(generation),
            kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, kSecUseDataProtectionKeychain: true,
        ] as CFDictionary, nil)
        guard status == errSecSuccess || status == errSecDuplicateItem else { throw PossessioError.keychain(status: status) }
    }

    /// Identidade cujo certificado é exatamente `certificateDER`.
    public func identity(certificateDER: Data, intermediates: [SecCertificate] = []) throws -> ClientIdentity? {
        var out: CFTypeRef?
        let status = SecItemCopyMatching([
            kSecClass: kSecClassIdentity, kSecReturnRef: true, kSecMatchLimit: kSecMatchLimitAll,
            kSecUseDataProtectionKeychain: true,
        ] as CFDictionary, &out)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let all = out as? [SecIdentity] else { throw PossessioError.keychain(status: status) }
        return all.lazy.map { ClientIdentity(identity: $0, intermediates: intermediates) }
            .first { $0.certificateDER == certificateDER }
    }

    /// Apaga chave e certificado de uma geração (após renovar, revogar ou trocar de usuário).
    public func delete(generation: String) {
        SecItemDelete([kSecClass: kSecClassKey, kSecAttrApplicationTag: tag(generation),
                       kSecUseDataProtectionKeychain: true] as CFDictionary)
        SecItemDelete([kSecClass: kSecClassCertificate, kSecAttrLabel: label(generation),
                       kSecUseDataProtectionKeychain: true] as CFDictionary)
    }
}
