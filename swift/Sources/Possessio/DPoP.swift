// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
import CryptoKit
public import Foundation

/// Regras de formato do DPoP (RFC 9449) que cliente e servidor precisam aplicar igual.
public enum DPoP {
    /// `htu`: esquema e host em minúsculas, porta padrão omitida, caminho exatamente
    /// como enviado (sem decodificar), caminho vazio vira "/", sem query e fragmento.
    public static func htu(for url: URL) throws -> String {
        guard let c = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let scheme = c.scheme?.lowercased(), scheme == "https" || scheme == "http",
              var host = c.percentEncodedHost?.lowercased(), !host.isEmpty
        else { throw PossessioError.invalidURL }
        if host.hasSuffix(".") { throw PossessioError.invalidURL } // BK-P5: recusado, nunca normalizado
        if host.contains(":") && !host.hasPrefix("[") { host = "[\(host)]" }
        let defaultPort = scheme == "https" ? 443 : 80
        // Forma canônica apenas (BK-P5): porta com zero à esquerda ou fora de 1...65535 é recusada.
        if let range = c.rangeOfPort, let text = c.string {
            let raw = text[range]
            guard !raw.isEmpty, !(raw.count > 1 && raw.first == "0"), let p = Int(raw), (1...65_535).contains(p)
            else { throw PossessioError.invalidURL }
        }
        let port = c.port.map { $0 == defaultPort ? "" : ":\($0)" } ?? ""
        let path = c.percentEncodedPath.isEmpty ? "/" : c.percentEncodedPath
        return "\(scheme)://\(host)\(port)\(path)"
    }

    /// `ath`: base64url(SHA-256(access token)).
    public static func ath(for accessToken: String) -> String {
        Base64URL.encode(Data(SHA256.hash(data: Data(accessToken.utf8))))
    }
}
