// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
import CryptoKit
public import Foundation
import Security

/// Guarda a chave DPoP da sessão na Keychain: Secure Enclave quando houver, software
/// como fallback. Uma chave por sessão de login: crie no login, apague no logout.
/// O item usa `AfterFirstUnlockThisDeviceOnly`: não vai para backup nem para outro aparelho.
public struct KeychainDPoPKeyStore: Sendable {
    public let service: String
    public let account: String

    /// - Parameter service: identificador do seu app, ex.: "com.suaempresa.app.dpop".
    public init(service: String, account: String = "session-key") {
        self.service = service
        self.account = account
    }

    private enum Tag: UInt8 { case software = 0, secureEnclave = 1 }

    /// Chave da sessão atual, ou `nil`. Blob ilegível (restore, reset do Secure Enclave)
    /// lança erro: trate como chave perdida (apague tokens e peça login).
    public func load() throws -> (any DPoPSigningKey)? {
        guard let blob = try read(), let first = blob.first, let tag = Tag(rawValue: first) else { return nil }
        let body = Data(blob.dropFirst())
        switch tag {
        case .software:
            return SoftwareP256SigningKey(privateKey: try P256.Signing.PrivateKey(rawRepresentation: body))
        case .secureEnclave:
            #if os(tvOS)
            return nil
            #else
            return SecureEnclaveP256SigningKey(privateKey: try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: body))
            #endif
        }
    }

    /// Apaga a chave anterior e cria outra. Chame no início de cada login.
    public func createNew(requireSecureEnclave: Bool = false) throws -> any DPoPSigningKey {
        delete()
        #if !os(tvOS)
        if SecureEnclave.isAvailable {
            var error: Unmanaged<CFError>?
            guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                                                               .privateKeyUsage, &error)
            else { throw PossessioError.invalidKey("SecAccessControlCreateWithFlags falhou") }
            let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
            try save(Data([Tag.secureEnclave.rawValue]) + key.dataRepresentation)
            return SecureEnclaveP256SigningKey(privateKey: key)
        }
        #endif
        if requireSecureEnclave { throw PossessioError.secureEnclaveUnavailable }
        let key = P256.Signing.PrivateKey()
        try save(Data([Tag.software.rawValue]) + key.rawRepresentation)
        return SoftwareP256SigningKey(privateKey: key)
    }

    public func delete() {
        SecItemDelete(baseQuery as CFDictionary)
    }

    private var baseQuery: [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: account,
         kSecUseDataProtectionKeychain: true]
    }

    private func save(_ data: Data) throws {
        var q = baseQuery
        q[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        q[kSecValueData] = data
        let status = SecItemAdd(q as CFDictionary, nil)
        guard status == errSecSuccess else { throw PossessioError.keychain(status: status) }
    }

    private func read() throws -> Data? {
        var q = baseQuery
        q[kSecReturnData] = true
        q[kSecMatchLimit] = kSecMatchLimitOne
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw PossessioError.keychain(status: status) }
        return out as? Data
    }
}

/// A Keychain do iOS sobrevive à desinstalação; o UserDefaults, não. Rode no primeiro
/// launch para apagar chaves e tokens de uma instalação anterior.
public enum ReinstallGuard {
    /// Executa `cleanup` uma única vez por instalação. Devolve `true` se executou.
    @discardableResult
    public static func runOnFirstLaunch(defaults: UserDefaults = .standard, marker: String,
                                        cleanup: () throws -> Void) rethrows -> Bool {
        guard !defaults.bool(forKey: marker) else { return false }
        try cleanup()
        defaults.set(true, forKey: marker)
        return true
    }
}
