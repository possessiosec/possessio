// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Peças da plataforma Apple para a ponte: App Attest (BK-B8) e passkey (BK-B9).
public import Foundation
import Possessio

#if canImport(DeviceCheck) && os(iOS)
import DeviceCheck

/// App Attest. Cada chamada gera uma chave de atestação nova e a atesta com o `clientDataHash`
/// de BK-B8; o servidor valida o objeto com a raiz da Apple e guarda o `keyId`.
/// Exige um time pago do Apple Developer Program e o entitlement `com.apple.developer.devicecheck.appattest-environment`.
public struct AppAttestAttestor: BridgeAttestor {
    public init() {}

    public func attest(clientDataHash: Data) async throws -> (format: String, evidence: [Data], keyId: String?) {
        let service = DCAppAttestService.shared
        guard service.isSupported else { throw BridgeError.attestationUnavailable }
        do {
            let keyId = try await service.generateKey()
            let object = try await service.attestKey(keyId, clientDataHash: clientDataHash)
            return ("apple-appattest", [object], keyId)
        } catch {
            throw BridgeError.attestationUnavailable
        }
    }
}
#endif

#if canImport(AuthenticationServices) && os(iOS)
public import AuthenticationServices
public import UIKit

/// Passkey pelo AuthenticationServices (iOS 16+). Lê o JSON de opções do WebAuthn (só os membros
/// que a API da Apple aceita) e devolve a resposta no formato `toJSON()` do WebAuthn.
/// O app precisa do domínio em `webcredentials:` no entitlement Associated Domains.
@MainActor
public final class ApplePasskeys: NSObject, BridgePasskeys, ASAuthorizationControllerDelegate,
    ASAuthorizationControllerPresentationContextProviding {
    private let anchor: @MainActor () -> ASPresentationAnchor
    private var continuation: CheckedContinuation<String, any Error>?

    public init(anchor: @escaping @MainActor () -> ASPresentationAnchor) { self.anchor = anchor }

    public nonisolated func register(optionsJSON: String) async throws -> String {
        try await MainActor.run { try self.makeRegistration(optionsJSON) }.run()
    }

    public nonisolated func authenticate(optionsJSON: String) async throws -> String {
        try await MainActor.run { try self.makeAssertion(optionsJSON) }.run()
    }

    struct Pending: @unchecked Sendable {
        let owner: ApplePasskeys
        let request: ASAuthorizationRequest
        func run() async throws -> String { try await owner.perform(request) }
    }

    private func makeRegistration(_ json: String) throws -> Pending {
        let o = try Self.object(json)
        guard let rp = (o["rp"] as? [String: Any])?["id"] as? String, let user = o["user"] as? [String: Any],
              let name = user["name"] as? String, let userId = (user["id"] as? String).flatMap(Self.b64u),
              let challenge = (o["challenge"] as? String).flatMap(Self.b64u) else { throw BridgeError.passkeyFailed }
        let request = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rp)
            .createCredentialRegistrationRequest(challenge: challenge, name: name, userID: userId)
        if let uv = (o["authenticatorSelection"] as? [String: Any])?["userVerification"] as? String {
            request.userVerificationPreference = ASAuthorizationPublicKeyCredentialUserVerificationPreference(rawValue: uv)
        }
        if #available(iOS 17.4, *), let exclude = o["excludeCredentials"] as? [[String: Any]] {
            request.excludedCredentials = exclude.compactMap { ($0["id"] as? String).flatMap(Self.b64u) }
                .map { ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: $0) }
        }
        return Pending(owner: self, request: request)
    }

    private func makeAssertion(_ json: String) throws -> Pending {
        let o = try Self.object(json)
        guard let rp = o["rpId"] as? String, let challenge = (o["challenge"] as? String).flatMap(Self.b64u) else {
            throw BridgeError.passkeyFailed
        }
        let request = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rp)
            .createCredentialAssertionRequest(challenge: challenge)
        if let allow = o["allowCredentials"] as? [[String: Any]] {
            request.allowedCredentials = allow.compactMap { ($0["id"] as? String).flatMap(Self.b64u) }
                .map { ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: $0) }
        }
        if let uv = o["userVerification"] as? String {
            request.userVerificationPreference = ASAuthorizationPublicKeyCredentialUserVerificationPreference(rawValue: uv)
        }
        return Pending(owner: self, request: request)
    }

    fileprivate func perform(_ request: ASAuthorizationRequest) async throws -> String {
        guard continuation == nil else { throw BridgeError.passkeyFailed }
        return try await withCheckedThrowingContinuation { c in
            continuation = c
            let controller = ASAuthorizationController(authorizationRequests: [request])
            controller.delegate = self
            controller.presentationContextProvider = self
            controller.performRequests()
        }
    }

    public nonisolated func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        MainActor.assumeIsolated { anchor() }
    }

    public nonisolated func authorizationController(controller: ASAuthorizationController,
                                                    didCompleteWithAuthorization authorization: ASAuthorization) {
        let json: Result<String, any Error>
        switch authorization.credential {
        case let c as ASAuthorizationPlatformPublicKeyCredentialRegistration:
            json = Self.encode([
                "id": Base64URL.encode(c.credentialID), "rawId": Base64URL.encode(c.credentialID), "type": "public-key",
                "authenticatorAttachment": "platform", "clientExtensionResults": [String: Any](),
                "response": ["clientDataJSON": Base64URL.encode(c.rawClientDataJSON),
                             "attestationObject": Base64URL.encode(c.rawAttestationObject ?? Data()),
                             "transports": ["internal", "hybrid"]],
            ])
        case let c as ASAuthorizationPlatformPublicKeyCredentialAssertion:
            json = Self.encode([
                "id": Base64URL.encode(c.credentialID), "rawId": Base64URL.encode(c.credentialID), "type": "public-key",
                "authenticatorAttachment": "platform", "clientExtensionResults": [String: Any](),
                "response": ["clientDataJSON": Base64URL.encode(c.rawClientDataJSON),
                             "authenticatorData": Base64URL.encode(c.rawAuthenticatorData),
                             "signature": Base64URL.encode(c.signature),
                             "userHandle": Base64URL.encode(c.userID)],
            ])
        default:
            json = .failure(BridgeError.passkeyFailed)
        }
        MainActor.assumeIsolated { finish(json) }
    }

    public nonisolated func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: any Error) {
        let cancelled = (error as? ASAuthorizationError)?.code == .canceled
        MainActor.assumeIsolated { finish(.failure(cancelled ? BridgeError.passkeyCancelled : BridgeError.passkeyFailed)) }
    }

    private func finish(_ r: Result<String, any Error>) {
        let c = continuation
        continuation = nil
        c?.resume(with: r)
    }

    private static func object(_ json: String) throws -> [String: Any] {
        guard let o = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any] else { throw BridgeError.passkeyFailed }
        return o
    }

    private static func b64u(_ s: String) -> Data? { try? Base64URL.decode(s) }

    private nonisolated static func encode(_ o: [String: Any]) -> Result<String, any Error> {
        guard let d = try? JSONSerialization.data(withJSONObject: o, options: [.sortedKeys]), let s = String(data: d, encoding: .utf8) else {
            return .failure(BridgeError.passkeyFailed)
        }
        return .success(s)
    }
}
#endif
