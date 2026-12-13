// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
/// Erros da Possessio. Nenhum caso carrega material de chave, token ou proof.
public enum PossessioError: Error, Equatable, Sendable {
    case invalidBase64URL
    case invalidKey(String)
    case invalidSignature(String)
    case invalidURL
    case keychain(status: Int32)
    case secureEnclaveUnavailable
    case encoding(String)
    /// Conjunto de pins inválido para o host: menos de 2 pins ou pin que não é SHA-256 em base64.
    case invalidPinSet(host: String)
    /// O certificado do servidor não bate com nenhum pin do host (ou falhou na avaliação do sistema).
    case pinning(host: String)
    /// A validação TLS falhou por data: o relógio do aparelho provavelmente está errado.
    /// Mostre mensagem de relógio; não apague identidade nem peça login.
    case deviceClockSuspect
}
