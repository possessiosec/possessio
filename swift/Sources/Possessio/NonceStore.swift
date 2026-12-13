// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
public import Foundation

/// Último `DPoP-Nonce` recebido de cada origem (esquema + host + porta).
/// O nonce do servidor de autorização e o do servidor de recurso ficam separados.
public actor NonceStore {
    private var values: [String: String] = [:]
    public init() {}

    public func nonce(for url: URL) -> String? { Self.origin(url).flatMap { values[$0] } }

    public func store(_ nonce: String, for url: URL) {
        guard let o = Self.origin(url) else { return }
        values[o] = nonce
    }

    public func removeAll() { values.removeAll() }

    static func origin(_ url: URL) -> String? {
        guard let c = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let scheme = c.scheme?.lowercased(), let host = c.host?.lowercased() else { return nil }
        let port = c.port ?? (scheme == "https" ? 443 : scheme == "http" ? 80 : -1)
        return "\(scheme)://\(host):\(port)"
    }
}
