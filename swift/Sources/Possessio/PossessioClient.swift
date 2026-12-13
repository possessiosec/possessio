// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
public import Foundation

/// Cliente HTTP único das APIs protegidas. Aplica DPoP e/ou mTLS conforme a configuração,
/// trata `use_dpop_nonce` e desvio de relógio com no máximo uma repetição por chamada,
/// e nunca reaproveita um proof.
///
/// O que fica com o app: login, refresh single-flight em `invalid_token`, guarda de tokens.
public final class PossessioClient: Sendable {
    public let configuration: PossessioConfiguration
    private let transport: any HTTPTransport

    public convenience init(configuration: PossessioConfiguration,
                            sessionConfiguration: URLSessionConfiguration = .ephemeral) {
        let policy = SessionPolicy(mtls: configuration.mtls, serverTrust: configuration.serverTrust,
                                   followRedirects: configuration.followsRedirects)
        self.init(configuration: configuration,
                  transport: URLSessionTransport(configuration: sessionConfiguration, policy: policy))
    }

    /// Transporte próprio (outra pilha HTTP ou testes). mTLS e pinning passam a ser do transporte.
    public init(configuration: PossessioConfiguration, transport: any HTTPTransport) {
        self.configuration = configuration
        self.transport = transport
    }

    /// - Parameter accessToken: vai em `Authorization: DPoP` (com DPoP) ou `Bearer` (sem).
    ///   `nil` para o token endpoint.
    public func data(for request: URLRequest, accessToken: String? = nil) async throws -> (Data, HTTPURLResponse) {
        guard let url = request.url else { throw PossessioError.invalidURL }
        guard let dpop = configuration.dpop else {
            var req = request
            if let accessToken { req.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization") }
            return try await send(req)
        }
        // Corpo em stream não pode ser reenviado: nesse caso não há repetição.
        let replayable = request.httpBodyStream == nil
        var attempt = 0
        while true {
            var req = request
            let nonce = await dpop.nonces.nonce(for: url)
            let proof = try dpop.factory.makeProof(method: request.httpMethod ?? "GET", url: url,
                                                   accessToken: accessToken, nonce: nonce)
            req.setValue(proof, forHTTPHeaderField: "DPoP")
            if let accessToken { req.setValue("DPoP \(accessToken)", forHTTPHeaderField: "Authorization") }

            let (data, response) = try await send(req)
            let moved = dpop.clock.update(dateHeader: response.value(forHTTPHeaderField: "Date"))
            if let fresh = response.value(forHTTPHeaderField: "DPoP-Nonce") { await dpop.nonces.store(fresh, for: url) }

            guard attempt == 0, replayable else { return (data, response) }
            attempt += 1
            switch DPoPChallenge.classify(statusCode: response.statusCode,
                                          wwwAuthenticate: response.value(forHTTPHeaderField: "WWW-Authenticate"),
                                          body: data) {
            case .useNonce:
                continue
            case .invalidProof where moved >= dpop.skewRetryThreshold:
                continue
            default:
                return (data, response)
            }
        }
    }

    /// Deslocamento atual do relógio do servidor (segundos), ou `nil` sem DPoP.
    /// Útil para diagnóstico e para a mensagem de relógio errado.
    public var serverClockOffset: TimeInterval? { configuration.dpop?.clock.currentOffset }

    /// Envia e troca erros de TLS por erros tipados: pinning e relógio do aparelho.
    private func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        do {
            return try await transport.send(request)
        } catch let error as URLError {
            let host = request.url?.host ?? ""
            if let pinning = configuration.serverTrust as? SPKIPinningEvaluator, let failure = pinning.takeFailure(for: host) {
                if case .certificateDateInvalid = failure { throw PossessioError.deviceClockSuspect }
                throw PossessioError.pinning(host: host)
            }
            switch error.code {
            case .serverCertificateNotYetValid, .serverCertificateHasBadDate: throw PossessioError.deviceClockSuspect
            default: throw error
            }
        }
    }

    /// Descarta conexões abertas. Chame depois de renovar ou revogar o certificado do mTLS.
    public func resetConnections() {
        (transport as? URLSessionTransport)?.reset()
    }
}
