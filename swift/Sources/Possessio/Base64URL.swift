// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
public import Foundation

/// base64url sem padding (RFC 4648 §5), como exige JOSE.
public enum Base64URL {
    public static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Aceita só o alfabeto base64url, sem padding.
    public static func decode(_ string: String) throws -> Data {
        guard string.utf8.allSatisfy({ c in
            (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A) || (c >= 0x30 && c <= 0x39) || c == 0x2D || c == 0x5F
        }) else { throw PossessioError.invalidBase64URL }
        var s = string.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        if s.count % 4 == 1 { throw PossessioError.invalidBase64URL }
        while s.count % 4 != 0 { s += "=" }
        guard let data = Data(base64Encoded: s) else { throw PossessioError.invalidBase64URL }
        return data
    }
}
