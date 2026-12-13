// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
public import Foundation

/// O que o servidor pediu numa resposta de erro DPoP.
public enum DPoPChallenge: Sendable, Equatable {
    /// `use_dpop_nonce`: repita uma vez com o nonce novo.
    case useNonce
    /// `invalid_dpop_proof`: só vale repetir se o relógio estava errado.
    case invalidProof
    /// `invalid_token`: caminho de refresh do app, não da biblioteca.
    case invalidToken
    case none

    /// 401 com `WWW-Authenticate: DPoP error="..."` (servidor de recurso) ou
    /// 400 com corpo JSON `{"error": "..."}` (token endpoint).
    public static func classify(statusCode: Int, wwwAuthenticate: String?, body: Data) -> DPoPChallenge {
        let code: String?
        switch statusCode {
        case 401: code = wwwAuthenticate.flatMap(dpopError(in:))
        case 400: code = (try? JSONSerialization.jsonObject(with: body) as? [String: Any])?["error"] as? String
        default: code = nil
        }
        switch code {
        case "use_dpop_nonce": return .useNonce
        case "invalid_dpop_proof": return .invalidProof
        case "invalid_token": return .invalidToken
        default: return .none
        }
    }

    /// Extrai o parâmetro `error` do desafio do esquema DPoP (pode haver outros esquemas).
    static func dpopError(in header: String) -> String? {
        var inDPoP = false
        var i = header.startIndex
        while i < header.endIndex {
            // Lê um token (nome de esquema ou de parâmetro)
            while i < header.endIndex, header[i] == " " || header[i] == "," { i = header.index(after: i) }
            let tokenStart = i
            while i < header.endIndex, header[i] != " ", header[i] != "=", header[i] != "," { i = header.index(after: i) }
            let token = header[tokenStart..<i]
            if token.isEmpty { break }
            if i < header.endIndex, header[i] == "=" {
                i = header.index(after: i)
                var value = ""
                if i < header.endIndex, header[i] == "\"" {
                    i = header.index(after: i)
                    while i < header.endIndex, header[i] != "\"" {
                        if header[i] == "\\" { i = header.index(after: i); if i == header.endIndex { break } }
                        value.append(header[i]); i = header.index(after: i)
                    }
                    if i < header.endIndex { i = header.index(after: i) }
                } else {
                    while i < header.endIndex, header[i] != "," { value.append(header[i]); i = header.index(after: i) }
                }
                if inDPoP, token.lowercased() == "error" { return value.trimmingCharacters(in: .whitespaces) }
            } else {
                inDPoP = token.lowercased() == "dpop" // começo de um novo desafio
            }
        }
        return nil
    }
}
