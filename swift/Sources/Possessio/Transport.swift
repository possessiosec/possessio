// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
public import Foundation
import os

/// Envio HTTP de baixo nível. O padrão é `URLSessionTransport`; implemente para
/// adaptar outra pilha (ou para testes).
public protocol HTTPTransport: Sendable {
    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse)
}

/// Transporte sobre URLSession, com o delegate que aplica mTLS, pinning e a regra de redirect.
public final class URLSessionTransport: HTTPTransport {
    private struct State {
        var session: URLSession
        let configuration: URLSessionConfiguration
        let delegate: SessionDelegate
    }
    private let state: OSAllocatedUnfairLock<State>

    init(configuration: URLSessionConfiguration, policy: SessionPolicy) {
        let delegate = SessionDelegate(policy: policy)
        let config = configuration.copy() as! URLSessionConfiguration
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        state = OSAllocatedUnfairLock(uncheckedState: State(session: session, configuration: config, delegate: delegate))
    }

    public func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let session = state.withLockUnchecked { $0.session }
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw URLError(.badServerResponse) }
        return (data, http)
    }

    /// Nova URLSession: conexões e sessões TLS retomadas da antiga levariam o certificado anterior.
    func reset() {
        state.withLockUnchecked { s in
            let old = s.session
            s.session = URLSession(configuration: s.configuration, delegate: s.delegate, delegateQueue: nil)
            old.finishTasksAndInvalidate()
        }
    }

    deinit { state.withLockUnchecked { $0.session.finishTasksAndInvalidate() } }
}
