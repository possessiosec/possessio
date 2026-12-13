// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
public import Foundation
import os

/// Relógio corrigido pelo cabeçalho `Date` do servidor. O relógio do aparelho não é
/// confiável; o `iat` do proof sai com `agora + deslocamento`.
public final class ServerClock: Sendable {
    private let now: @Sendable () -> Date
    private let offset = OSAllocatedUnfairLock<TimeInterval>(initialState: 0)

    public init(now: @escaping @Sendable () -> Date = { Date() }) { self.now = now }

    public var currentOffset: TimeInterval { offset.withLock { $0 } }

    public func epochSeconds() -> Int { Int((now().timeIntervalSince1970 + currentOffset).rounded(.down)) }

    /// Atualiza o deslocamento a partir de um `Date` (IMF-fixdate, RFC 9110 §5.6.7).
    /// Devolve quanto o deslocamento mudou, em segundos; 0 se o cabeçalho for inválido.
    @discardableResult
    public func update(dateHeader: String?) -> TimeInterval {
        guard let dateHeader, let server = Self.parseIMFFixdate(dateHeader) else { return 0 }
        let newOffset = server.timeIntervalSince(now())
        return offset.withLock { current in
            let moved = abs(newOffset - current)
            current = newOffset
            return moved
        }
    }

    private static let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

    /// "Sun, 06 Nov 1994 08:49:37 GMT"
    static func parseIMFFixdate(_ s: String) -> Date? {
        let parts = s.split(separator: " ")
        guard parts.count == 6, parts[0].hasSuffix(","), parts[5] == "GMT",
              let day = Int(parts[1]), let month = months.firstIndex(of: String(parts[2])), let year = Int(parts[3])
        else { return nil }
        let hms = parts[4].split(separator: ":").compactMap { Int($0) }
        guard hms.count == 3 else { return nil }
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone(identifier: "GMT")!
        let comps = DateComponents(year: year, month: month + 1, day: day, hour: hms[0], minute: hms[1], second: hms[2])
        guard comps.isValidDate(in: cal) else { return nil }
        return cal.date(from: comps)
    }
}
