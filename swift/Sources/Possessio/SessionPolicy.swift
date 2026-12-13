// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
public import Foundation

/// Avaliação do certificado do servidor (pinning do app). Recebe só desafios ServerTrust.
public protocol ServerTrustEvaluator: Sendable {
    func evaluate(_ challenge: URLAuthenticationChallenge) -> (URLSession.AuthChallengeDisposition, URLCredential?)
}

/// Decisões de desafio TLS e redirect, separadas do URLSession para serem testáveis.
struct SessionPolicy: Sendable {
    let mtls: MTLSConfiguration?
    let serverTrust: (any ServerTrustEvaluator)?
    let followRedirects: Bool

    func respond(to challenge: URLAuthenticationChallenge) -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        switch challenge.protectionSpace.authenticationMethod {
        case NSURLAuthenticationMethodClientCertificate:
            // Sem identidade: segue sem certificado. Um host que exige mTLS recusa o handshake.
            guard let identity = mtls?.identityProvider.currentIdentity() else { return (.performDefaultHandling, nil) }
            return (.useCredential, identity.credential)
        case NSURLAuthenticationMethodServerTrust:
            return serverTrust?.evaluate(challenge) ?? (.performDefaultHandling, nil)
        default:
            return (.performDefaultHandling, nil)
        }
    }
}

final class SessionDelegate: NSObject, URLSessionTaskDelegate, Sendable {
    let policy: SessionPolicy
    init(policy: SessionPolicy) { self.policy = policy }

    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        let (disposition, credential) = policy.respond(to: challenge)
        completionHandler(disposition, credential)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(policy.followRedirects ? request : nil)
    }
}
