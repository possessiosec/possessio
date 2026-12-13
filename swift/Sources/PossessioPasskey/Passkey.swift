// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Lado cliente do possessio-passkey: login pelo navegador do sistema (ASWebAuthenticationSession)
// com PKCE e dpop_jkt preso à chave DPoP da sessão (spec/passkey-and-dbsc.md §2.1).
import CryptoKit
public import Foundation
public import Possessio
import Security

/// Recusa do módulo. A descrição é só o motivo: nunca leva código, state nem URL (BK-W8).
public enum PasskeyError: Error, Equatable, Sendable, CustomStringConvertible {
    case invalidVerifier
    case invalidEndpoint
    case invalidDpopJKT
    case malformedCallback
    case redirectMismatch
    case duplicateParameter
    case stateMismatch
    case issuerMismatch
    case missingCode

    public var description: String {
        switch self {
        case .invalidVerifier: "invalidVerifier"
        case .invalidEndpoint: "invalidEndpoint"
        case .invalidDpopJKT: "invalidDpopJKT"
        case .malformedCallback: "malformedCallback"
        case .redirectMismatch: "redirectMismatch"
        case .duplicateParameter: "duplicateParameter"
        case .stateMismatch: "stateMismatch"
        case .issuerMismatch: "issuerMismatch"
        case .missingCode: "missingCode"
        }
    }
}

private func isUnreserved(_ b: UInt8) -> Bool {
    (b >= 0x41 && b <= 0x5A) || (b >= 0x61 && b <= 0x7A) || (b >= 0x30 && b <= 0x39)
        || b == 0x2D || b == 0x2E || b == 0x5F || b == 0x7E
}

/// Percent-encoding da RFC 3986 do §2.1: só os não reservados ficam; espaço vira `%20`.
func percentEncode(_ s: String) -> String {
    var out = ""
    for b in s.utf8 {
        if isUnreserved(b) { out.unicodeScalars.append(Unicode.Scalar(b)) } else { out += String(format: "%%%02X", b) }
    }
    return out
}

private func form(_ pairs: [(String, String)]) -> String {
    pairs.map { "\(percentEncode($0.0))=\(percentEncode($0.1))" }.joined(separator: "&")
}

private func randomBase64URL(_ count: Int) -> String {
    var bytes = [UInt8](repeating: 0, count: count)
    let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
    precondition(status == errSecSuccess, "SecRandomCopyBytes falhou")
    return Base64URL.encode(Data(bytes))
}

func isThumbprint(_ s: String) -> Bool {
    let bytes = Array(s.utf8)
    guard bytes.count == 43 else { return false }
    let alphabet = bytes.allSatisfy { b in
        (b >= 0x41 && b <= 0x5A) || (b >= 0x61 && b <= 0x7A) || (b >= 0x30 && b <= 0x39) || b == 0x2D || b == 0x5F
    }
    return alphabet && Array("AEIMQUYcgkosw048".utf8).contains(bytes[42])
}

private func constantTimeEquals(_ a: String?, _ b: String) -> Bool {
    guard let a else { return false }
    let x = Array(a.utf8), y = Array(b.utf8)
    guard x.count == y.count else { return false }
    var diff: UInt8 = 0
    for i in 0..<x.count { diff |= x[i] ^ y[i] }
    return diff == 0
}

/// PKCE S256 (RFC 7636); `plain` não existe aqui.
public struct PKCE: Sendable, CustomStringConvertible {
    public let verifier: String
    public let challenge: String

    /// Verifier novo: base64url de 32 bytes aleatórios (43 caracteres).
    public static func generate() -> PKCE {
        let v = randomBase64URL(32)
        // swiftlint:disable:next force_try
        return PKCE(verifier: v, challenge: try! challenge(for: v))
    }

    /// base64url(SHA-256(ASCII(verifier))); recusa verifier fora de 43..128 não reservados.
    public static func challenge(for verifier: String) throws(PasskeyError) -> String {
        let bytes = Array(verifier.utf8)
        guard (43...128).contains(bytes.count), bytes.allSatisfy(isUnreserved) else { throw .invalidVerifier }
        return Base64URL.encode(Data(SHA256.hash(data: Data(bytes))))
    }

    public var description: String { "PKCE(S256)" }
}

/// Pedido de autorização para o navegador do sistema com PKCE e `dpop_jkt` = thumbprint da chave
/// DPoP da sessão (BK-W1). Guarde `state` e `codeVerifier` até o retorno; a descrição não mostra o verifier.
public struct AuthorizationRequest: Sendable, CustomStringConvertible {
    public let endpoint: String
    public let clientID: String
    public let redirectURI: String
    public let scope: String
    public let state: String
    public let codeVerifier: String
    public let dpopJKT: String

    private static let reserved: Set<String> = [
        "response_type", "client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method", "dpop_jkt",
    ]

    public init(endpoint: String, clientID: String, redirectURI: String, scope: String, state: String,
                codeVerifier: String, dpopJKT: String) {
        self.endpoint = endpoint
        self.clientID = clientID
        self.redirectURI = redirectURI
        self.scope = scope
        self.state = state
        self.codeVerifier = codeVerifier
        self.dpopJKT = dpopJKT
    }

    /// Pedido com verifier e state novos, preso à chave DPoP da sessão.
    public static func forKey(endpoint: String, clientID: String, redirectURI: String, scope: String,
                              dpopKey: ECPublicJWK) -> AuthorizationRequest {
        AuthorizationRequest(endpoint: endpoint, clientID: clientID, redirectURI: redirectURI, scope: scope,
                             state: newState(), codeVerifier: PKCE.generate().verifier, dpopJKT: dpopKey.thumbprint)
    }

    /// `state` novo: base64url de 32 bytes aleatórios.
    public static func newState() -> String { randomBase64URL(32) }

    /// URL a abrir no navegador, no formato do §2.1.
    public func url() throws(PasskeyError) -> URL {
        guard !endpoint.contains("#"), let c = URLComponents(string: endpoint),
              c.scheme?.lowercased() == "https", let host = c.host, !host.isEmpty else { throw .invalidEndpoint }
        let query = c.percentEncodedQuery
        if let query {
            for p in query.split(separator: "&", omittingEmptySubsequences: false) {
                let name = String(p.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).first ?? "")
                if Self.reserved.contains(name) { throw .invalidEndpoint }
            }
        }
        guard isThumbprint(dpopJKT) else { throw .invalidDpopJKT }
        var params: [(String, String)] = [("response_type", "code"), ("client_id", clientID), ("redirect_uri", redirectURI)]
        if !scope.isEmpty { params.append(("scope", scope)) }
        params += [("state", state), ("code_challenge", try PKCE.challenge(for: codeVerifier)),
                   ("code_challenge_method", "S256"), ("dpop_jkt", dpopJKT)]
        guard let url = URL(string: endpoint + (query != nil ? "&" : "?") + form(params)) else { throw .invalidEndpoint }
        return url
    }

    public var description: String { "AuthorizationRequest(endpoint: \(endpoint), clientID: \(clientID))" }
}

/// Resultado do retorno do navegador.
public enum AuthorizationResponse: Equatable, Sendable, CustomStringConvertible {
    /// Código de autorização, a resgatar com proof DPoP da mesma chave (BK-W2).
    case code(String)
    /// O servidor recusou; só o código de erro OAuth.
    case error(String)

    public var description: String {
        switch self {
        case .code: "code(***)"
        case .error(let e): "error(\(e))"
        }
    }

    /// Lê o retorno: mesmo esquema, host, porta e caminho do `redirectURI`, cada parâmetro uma vez,
    /// `state` igual e, com `issuer`, `iss` presente e igual (RFC 9207).
    public static func parse(_ callback: String, redirectURI: String, expectedState: String,
                             issuer: String? = nil) throws(PasskeyError) -> AuthorizationResponse {
        guard let got = URLComponents(string: callback), let want = URLComponents(string: redirectURI) else {
            throw .malformedCallback
        }
        func base(_ u: URLComponents) -> [String?] {
            [u.scheme?.lowercased(), u.percentEncodedHost?.lowercased(), u.port.map(String.init), u.percentEncodedPath]
        }
        guard base(got) == base(want) else { throw .redirectMismatch }
        var params: [String: String] = [:]
        for p in (got.percentEncodedQuery ?? "").split(separator: "&") {
            let kv = p.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard let k = String(kv[0]).removingPercentEncoding,
                  let v = (kv.count > 1 ? String(kv[1]) : "").removingPercentEncoding else { throw .malformedCallback }
            guard params.updateValue(v, forKey: k) == nil else { throw .duplicateParameter }
        }
        guard constantTimeEquals(params["state"], expectedState) else { throw .stateMismatch }
        if let issuer, !constantTimeEquals(params["iss"], issuer) { throw .issuerMismatch }
        if let error = params["error"] { return .error(error) }
        guard let code = params["code"], !code.isEmpty else { throw .missingCode }
        return .code(code)
    }
}

/// Corpo do pedido de token (BK-W2). Envie com proof DPoP da chave cujo thumbprint foi no `dpop_jkt`.
public enum TokenRequest {
    public static func authorizationCode(code: String, redirectURI: String, clientID: String,
                                         codeVerifier: String) throws(PasskeyError) -> String {
        _ = try PKCE.challenge(for: codeVerifier)
        return form([("grant_type", "authorization_code"), ("code", code), ("redirect_uri", redirectURI),
                     ("client_id", clientID), ("code_verifier", codeVerifier)])
    }
}
