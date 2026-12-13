// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
public import Foundation

/// Janela de renovação do certificado mTLS.
public struct RenewalWindow: Sendable, Equatable {
    public let renewAfter: Date
    public let notAfter: Date
    public init(renewAfter: Date, notAfter: Date) {
        self.renewAfter = renewAfter
        self.notAfter = notAfter
    }
}

/// O que o app sabe das tentativas anteriores. Persista entre aberturas do app.
public struct RenewalState: Sendable, Equatable {
    public var failures: Int
    public var lastAttempt: Date?
    /// Instante dado pelo `Retry-After` de uma resposta 429 ou 503.
    public var retryAfter: Date?
    public init(failures: Int = 0, lastAttempt: Date? = nil, retryAfter: Date? = nil) {
        self.failures = failures
        self.lastAttempt = lastAttempt
        self.retryAfter = retryAfter
    }
}

public enum RenewalDecision: Sendable, Equatable {
    /// Ainda não é hora; renove a partir de `until`.
    case notYet(until: Date)
    /// Espere até `until` (backoff ou `Retry-After`); nunca passa do vencimento.
    case wait(until: Date)
    case renewNow
    /// O certificado venceu: refaça a matrícula depois do login.
    case expired
}

/// Renovação com backoff exponencial, jitter e respeito ao `Retry-After` (BK-M5).
/// Faça no máximo uma tentativa por abertura do app e registre o resultado em `RenewalState`.
public struct RenewalPolicy: Sendable {
    public let baseDelay: TimeInterval
    public let maxDelay: TimeInterval
    /// Fração de variação aleatória (0,2 = ±20%), para os aparelhos não renovarem todos juntos.
    public let jitter: Double
    private let random: @Sendable () -> Double

    public init(baseDelay: TimeInterval = 60, maxDelay: TimeInterval = 6 * 3_600, jitter: Double = 0.2,
                random: @escaping @Sendable () -> Double = { Double.random(in: 0..<1) }) {
        self.baseDelay = baseDelay
        self.maxDelay = maxDelay
        self.jitter = min(max(jitter, 0), 1)
        self.random = random
    }

    /// Espera depois de `failures` falhas seguidas: base · 2^(falhas−1), com teto, ± jitter.
    public func backoff(failures: Int) -> TimeInterval {
        guard failures > 0 else { return 0 }
        let exp = min(failures - 1, 30)
        let raw = min(maxDelay, baseDelay * pow(2, Double(exp)))
        return raw * (1 + jitter * (2 * random() - 1))
    }

    public func decide(now: Date, window: RenewalWindow, state: RenewalState) -> RenewalDecision {
        if now >= window.notAfter { return .expired }
        if now < window.renewAfter { return .notYet(until: window.renewAfter) }
        var next = now
        if state.failures > 0, let last = state.lastAttempt {
            next = max(next, last.addingTimeInterval(backoff(failures: state.failures)))
        }
        if let retryAfter = state.retryAfter { next = max(next, retryAfter) }
        if next <= now { return .renewNow }
        return .wait(until: min(next, window.notAfter))
    }
}

/// Cabeçalho `Retry-After` (RFC 9110 §10.2.3): segundos ou data HTTP.
public enum RetryAfter {
    public static func parse(_ value: String?, now: Date) -> Date? {
        guard let v = value?.trimmingCharacters(in: .whitespaces), !v.isEmpty else { return nil }
        if v.allSatisfy(\.isNumber), let seconds = Int(v) { return now.addingTimeInterval(TimeInterval(seconds)) }
        return ServerClock.parseIMFFixdate(v)
    }

    /// Só 429 e 503 carregam um `Retry-After` que o app respeita.
    public static func applies(toStatus status: Int) -> Bool { status == 429 || status == 503 }
}
