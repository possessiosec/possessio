// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Núcleo da ponte nativa para React Native e Flutter (spec/bindings.md §2). Os módulos de cada
// framework só convertem tipos e chamam isto. A chave e o proof nunca saem do Swift (BK-B1).
public import Foundation
public import Possessio
import CryptoKit
import os
import Security

/// Códigos iguais em todas as camadas (BK-B10). Nenhum carrega token, proof, chave ou corpo.
public struct BridgeError: Error, Equatable, Sendable {
    public let code: String
    public let host: String?
    public init(_ code: String, host: String? = nil) { self.code = code; self.host = host }

    public static let notConfigured = BridgeError("notConfigured")
    public static let originNotAllowed = BridgeError("originNotAllowed")
    public static let invalidUrl = BridgeError("invalidUrl")
    public static let noSession = BridgeError("noSession")
    public static let keyLost = BridgeError("keyLost")
    public static let deviceClockSuspect = BridgeError("deviceClockSuspect")
    public static let network = BridgeError("network")
    public static let bodyTooLarge = BridgeError("bodyTooLarge")
    public static let attestationUnavailable = BridgeError("attestationUnavailable")
    public static let passkeyCancelled = BridgeError("passkeyCancelled")
    public static let passkeyFailed = BridgeError("passkeyFailed")
    public static let unsupported = BridgeError("unsupported")
    public static func pinning(host: String) -> BridgeError { BridgeError("pinning", host: host) }
}

public struct BridgeHeader: Sendable, Equatable {
    public let name: String
    public let value: String
    public init(_ name: String, _ value: String) { self.name = name; self.value = value }
}

public struct BridgeRequest: Sendable {
    public var method: String
    public var url: String
    public var headers: [BridgeHeader]
    public var body: Data?
    public var accessToken: String?
    public init(method: String, url: String, headers: [BridgeHeader] = [], body: Data? = nil, accessToken: String? = nil) {
        self.method = method; self.url = url; self.headers = headers; self.body = body; self.accessToken = accessToken
    }
}

public struct BridgeResponse: Sendable {
    public let status: Int
    public let headers: [BridgeHeader]
    public let body: Data
}

public struct BridgeSession: Sendable, Equatable {
    public let jkt: String
    public let protection: String
}

public struct BridgeAttestation: Sendable {
    public let format: String
    public let evidence: [Data]
    public let keyId: String?
    public let clientDataHash: String
    public init(format: String, evidence: [Data], keyId: String?, clientDataHash: String) {
        self.format = format; self.evidence = evidence; self.keyId = keyId; self.clientDataHash = clientDataHash
    }
}

public struct BridgeMtlsKey: Sendable {
    public let csr: Data
    public let spkiS256: String
    public let protection: String
}

/// Chave DPoP da sessão. Padrão: `KeychainSessionKeys` (Secure Enclave quando houver).
public protocol BridgeSessionKeys: Sendable {
    func create() throws -> any DPoPSigningKey
    func load() throws -> (any DPoPSigningKey)?
    func delete()
}

public struct KeychainSessionKeys: BridgeSessionKeys {
    let store: KeychainDPoPKeyStore
    let requireSecureEnclave: Bool
    public init(service: String, requireSecureEnclave: Bool = false) {
        store = KeychainDPoPKeyStore(service: service)
        self.requireSecureEnclave = requireSecureEnclave
    }
    public func create() throws -> any DPoPSigningKey { try store.createNew(requireSecureEnclave: requireSecureEnclave) }
    public func load() throws -> (any DPoPSigningKey)? {
        do { return try store.load() } catch { throw BridgeError.keyLost }
    }
    public func delete() { store.delete() }
}

/// App Attest no iOS (`AppAttestAttestor`); qualquer outra fonte em testes.
public protocol BridgeAttestor: Sendable {
    func attest(clientDataHash: Data) async throws -> (format: String, evidence: [Data], keyId: String?)
}

/// WebAuthn da plataforma: JSON do servidor entra, JSON da plataforma sai (BK-B9).
public protocol BridgePasskeys: Sendable {
    func register(optionsJSON: String) async throws -> String
    func authenticate(optionsJSON: String) async throws -> String
}

/// Configuração fixada no código nativo do app ao iniciar (BK-B3). O JS/Dart nunca muda isto.
public struct PossessioBridgeConfiguration: Sendable {
    public let allowedOrigins: Set<String>
    public var sessionKeys: any BridgeSessionKeys
    /// Prefixo das chaves e certificados do mTLS na Keychain; `nil` desliga o mTLS.
    public var mtlsNamespace: String?
    public var pins: PinSet?
    public var attestor: (any BridgeAttestor)?
    public var passkeys: (any BridgePasskeys)?
    public var maxBodyBytes: Int
    /// Transporte próprio, só para testes. Em produção, a URLSession do `PossessioClient`.
    public var transport: (any HTTPTransport)?

    public init(allowedOrigins: [String], sessionKeys: any BridgeSessionKeys, mtlsNamespace: String? = nil, pins: PinSet? = nil,
                attestor: (any BridgeAttestor)? = nil, passkeys: (any BridgePasskeys)? = nil,
                maxBodyBytes: Int = 8 * 1024 * 1024, transport: (any HTTPTransport)? = nil) throws {
        var set = Set<String>()
        for o in allowedOrigins {
            let c = try PossessioBridge.origin(of: o)
            let given = (o.hasSuffix("/") ? String(o.dropLast()) : o).lowercased()
            guard c == given else { throw BridgeError.notConfigured }
            set.insert(c)
        }
        self.allowedOrigins = set
        self.sessionKeys = sessionKeys
        self.mtlsNamespace = mtlsNamespace
        self.pins = pins
        self.attestor = attestor
        self.passkeys = passkeys
        self.maxBodyBytes = maxBodyBytes
        self.transport = transport
    }
}

public final class PossessioBridge: Sendable {
    public let configuration: PossessioBridgeConfiguration
    private struct Active: @unchecked Sendable { let key: any DPoPSigningKey; let client: PossessioClient }
    private let active = OSAllocatedUnfairLock<Active?>(initialState: nil)
    private let identity = MutableIdentityProvider()
    private let clock = ServerClock()
    private let nonces = NonceStore()

    public init(configuration: PossessioBridgeConfiguration) {
        self.configuration = configuration
        if let ns = configuration.mtlsNamespace { identity.set(Self.restoreIdentity(namespace: ns)) }
    }

    // MARK: sessão (BK-B11)

    public func startSession() async throws -> BridgeSession {
        await endSession()
        let key = try configuration.sessionKeys.create()
        let a = makeActive(key)
        active.withLock { $0 = a }
        return Self.session(key)
    }

    public func endSession() async {
        active.withLock { $0?.client.resetConnections(); $0 = nil }
        await nonces.removeAll()
        configuration.sessionKeys.delete()
    }

    public func session() throws -> BridgeSession? { try current().map { Self.session($0.key) } }

    // MARK: envio (BK-B2..B7)

    public func fetch(_ request: BridgeRequest) async throws -> BridgeResponse {
        guard let url = URL(string: request.url), (try? DPoP.htu(for: url)) != nil else { throw BridgeError.invalidUrl }
        guard configuration.allowedOrigins.contains(try Self.origin(of: request.url)) else { throw BridgeError.originNotAllowed }
        if let body = request.body, body.count > configuration.maxBodyBytes { throw BridgeError.bodyTooLarge }
        guard let a = try current() else { throw BridgeError.noSession }

        var req = URLRequest(url: url)
        req.httpMethod = request.method.uppercased()
        for h in request.headers {
            switch h.name.lowercased() {
            case "dpop", "authorization": continue // BK-B6
            default: req.addValue(h.value, forHTTPHeaderField: h.name)
            }
        }
        req.httpBody = request.body
        do {
            let (data, response) = try await a.client.data(for: req, accessToken: request.accessToken)
            if data.count > configuration.maxBodyBytes { throw BridgeError.bodyTooLarge }
            let headers = response.allHeaderFields.compactMap { k, v -> BridgeHeader? in
                guard let k = k as? String, let v = v as? String else { return nil }
                return BridgeHeader(k.lowercased(), v)
            }
            return BridgeResponse(status: response.statusCode, headers: headers, body: data)
        } catch let e as BridgeError {
            throw e
        } catch let e as PossessioError {
            switch e {
            case .pinning(let host): throw BridgeError.pinning(host: host)
            case .deviceClockSuspect: throw BridgeError.deviceClockSuspect
            case .invalidURL: throw BridgeError.invalidUrl
            default: throw BridgeError.unsupported
            }
        } catch {
            throw BridgeError.network
        }
    }

    public func resetConnections() { active.withLock { $0?.client.resetConnections() } }

    public var serverClockOffset: TimeInterval { clock.currentOffset }

    // MARK: mTLS (BK-B12)

    /// Cria a chave da geração e devolve o CSR. No iOS a chave do Secure Enclave não tem atestação
    /// própria: chame `attest` depois, e o SPKI dela entra no `clientDataHash` (BK-B8).
    public func createMtlsKey(generation: String) throws -> BridgeMtlsKey {
        guard let ns = configuration.mtlsNamespace else { throw BridgeError.unsupported }
        let store = KeychainIdentityStore(namespace: ns)
        let (key, protection) = try store.createKey(generation: generation)
        let x963 = try KeychainIdentityStore.publicKeyX963(of: key)
        let csr = try CertificateSigningRequest.make(publicKeyX963: x963) { try KeychainIdentityStore.signCSR($0, with: key) }
        return BridgeMtlsKey(csr: csr, spkiS256: Self.spkiS256(x963: x963), protection: Self.name(protection))
    }

    public func installCertificate(generation: String, chain: [Data]) throws -> (x5tS256: String, notAfter: Date) {
        guard let ns = configuration.mtlsNamespace, let leaf = chain.first else { throw BridgeError.unsupported }
        let store = KeychainIdentityStore(namespace: ns)
        try store.storeCertificate(der: leaf, generation: generation)
        let intermediates = chain.dropFirst().compactMap { SecCertificateCreateWithData(nil, $0 as CFData) }
        guard let id = try store.identity(certificateDER: leaf, intermediates: intermediates) else { throw BridgeError.keyLost }
        identity.set(id)
        UserDefaults.standard.set(["generation": generation, "leaf": leaf], forKey: "\(ns).current")
        resetConnections()
        let (_, notAfter) = try X509.validity(leaf)
        return (CertificateThumbprint.x5tS256(der: leaf), notAfter)
    }

    public func deleteMtls(generation: String) {
        guard let ns = configuration.mtlsNamespace else { return }
        KeychainIdentityStore(namespace: ns).delete(generation: generation)
        UserDefaults.standard.removeObject(forKey: "\(ns).current")
        identity.set(nil)
        resetConnections()
    }

    // MARK: atestação (BK-B8) e passkey (BK-B9)

    public func attest(challenge: String) async throws -> BridgeAttestation {
        guard let attestor = configuration.attestor else { throw BridgeError.attestationUnavailable }
        guard let jkt = try session()?.jkt else { throw BridgeError.noSession }
        let spki = identity.currentIdentity()?.certificateDER.flatMap { try? X509.subjectPublicKeyInfo($0) }
            .map { Base64URL.encode(Data(SHA256.hash(data: $0))) }
        let hash = try Self.attestationClientDataHash(challenge: challenge, jkt: jkt, spkiS256: spki)
        let r = try await attestor.attest(clientDataHash: hash)
        return BridgeAttestation(format: r.format, evidence: r.evidence, keyId: r.keyId, clientDataHash: Base64URL.encode(hash))
    }

    public func passkeyRegister(optionsJSON: String) async throws -> String {
        guard let p = configuration.passkeys else { throw BridgeError.unsupported }
        return try await p.register(optionsJSON: optionsJSON)
    }

    public func passkeyAuthenticate(optionsJSON: String) async throws -> String {
        guard let p = configuration.passkeys else { throw BridgeError.unsupported }
        return try await p.authenticate(optionsJSON: optionsJSON)
    }

    // MARK: auxiliares

    /// BK-B8: SHA-256("possessio-attest-v1.<challenge>.<jkt>.<spki ou ->").
    public static func attestationClientDataHash(challenge: String, jkt: String, spkiS256: String?) throws -> Data {
        let b64u = #/^[A-Za-z0-9_-]+$/#
        guard challenge.wholeMatch(of: b64u) != nil, jkt.wholeMatch(of: b64u) != nil,
              spkiS256.map({ $0.wholeMatch(of: b64u) != nil }) ?? true else { throw BridgeError.unsupported }
        return Data(SHA256.hash(data: Data("possessio-attest-v1.\(challenge).\(jkt).\(spkiS256 ?? "-")".utf8)))
    }

    /// Origem canônica: esquema://host[:porta], porta padrão omitida.
    public static func origin(of url: String) throws -> String {
        guard let u = URL(string: url), let htu = try? DPoP.htu(for: u), let c = URLComponents(string: htu),
              let scheme = c.scheme, let host = c.percentEncodedHost else { throw BridgeError.invalidUrl }
        let h = host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host
        return "\(scheme)://\(h)\(c.port.map { ":\($0)" } ?? "")"
    }

    static func spkiS256(x963: Data) -> String {
        // SPKI DER de P-256 = prefixo fixo + ponto X9.63 (RFC 5480).
        let prefix: [UInt8] = [0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
                               0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00]
        return Base64URL.encode(Data(SHA256.hash(data: Data(prefix) + x963)))
    }

    static func name(_ p: KeyProtection) -> String {
        switch p {
        case .secureEnclave: return "secureEnclave"
        case .software: return "software"
        }
    }

    private static func session(_ key: any DPoPSigningKey) -> BridgeSession {
        BridgeSession(jkt: key.publicJWK.thumbprint, protection: name(key.protection))
    }

    private func current() throws -> Active? {
        if let a = active.withLock({ $0 }) { return a }
        guard let key = try configuration.sessionKeys.load() else { return nil }
        let a = makeActive(key)
        active.withLock { $0 = a }
        return a
    }

    private func makeActive(_ key: any DPoPSigningKey) -> Active {
        let config = PossessioConfiguration(
            dpop: DPoPConfiguration(key: key, clock: clock, nonces: nonces),
            mtls: configuration.mtlsNamespace == nil ? nil : MTLSConfiguration(identityProvider: identity),
            serverTrust: configuration.pins.map { SPKIPinningEvaluator(pinSet: $0) })
        let client = configuration.transport.map { PossessioClient(configuration: config, transport: $0) }
            ?? PossessioClient(configuration: config)
        return Active(key: key, client: client)
    }

    private static func restoreIdentity(namespace: String) -> ClientIdentity? {
        guard let saved = UserDefaults.standard.dictionary(forKey: "\(namespace).current"),
              let leaf = saved["leaf"] as? Data else { return nil }
        return try? KeychainIdentityStore(namespace: namespace).identity(certificateDER: leaf)
    }
}
