// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
public import Foundation

/// Conversão entre a assinatura ECDSA em DER (X9.62, como devolvem SecKey e o
/// Android Keystore) e o formato JOSE R || S: 64 bytes no ES256 e 96 no ES384.
public enum ECDSASignature {
    /// - Parameter size: bytes de cada inteiro: 32 (ES256, o padrão) ou 48 (ES384).
    public static func raw(fromDER der: Data, size: Int = 32) throws -> Data {
        guard size == 32 || size == 48 else { throw PossessioError.invalidSignature("tamanho de inteiro fora de 32 e 48") }
        var r = DERReader([UInt8](der))
        let seq = try r.read(tag: 0x30)
        guard r.isAtEnd else { throw PossessioError.invalidSignature("bytes após a SEQUENCE") }
        var inner = DERReader(seq)
        let rInt = try inner.read(tag: 0x02)
        let sInt = try inner.read(tag: 0x02)
        guard inner.isAtEnd else { throw PossessioError.invalidSignature("SEQUENCE com membros extras") }
        return try Data(fixed(rInt, size) + fixed(sInt, size))
    }

    public static func der(fromRaw raw: Data) throws -> Data {
        guard raw.count == 64 || raw.count == 96 else { throw PossessioError.invalidSignature("ES256 tem 64 bytes e ES384 tem 96") }
        let bytes = [UInt8](raw)
        let h = bytes.count / 2
        let body = DER.integer(unsigned: Array(bytes[0..<h])) + DER.integer(unsigned: Array(bytes[h..<bytes.count]))
        return Data(DER.tlv(0x30, body))
    }

    private static func fixed(_ value: [UInt8], _ size: Int) throws -> [UInt8] {
        guard !value.isEmpty, value[0] & 0x80 == 0 else { throw PossessioError.invalidSignature("INTEGER vazio ou negativo") }
        let trimmed = Array(value.drop(while: { $0 == 0 }))
        guard trimmed.count <= size else { throw PossessioError.invalidSignature("INTEGER maior que \(size) bytes") }
        return [UInt8](repeating: 0, count: size - trimmed.count) + trimmed
    }
}

/// Codificador DER mínimo, suficiente para assinatura ECDSA e CSR PKCS#10.
enum DER {
    static func length(_ n: Int) -> [UInt8] {
        if n < 0x80 { return [UInt8(n)] }
        var bytes: [UInt8] = []
        var v = n
        while v > 0 { bytes.insert(UInt8(v & 0xff), at: 0); v >>= 8 }
        return [0x80 | UInt8(bytes.count)] + bytes
    }

    static func tlv(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] { [tag] + length(content.count) + content }

    static func integer(unsigned value: [UInt8]) -> [UInt8] {
        var v = Array(value.drop(while: { $0 == 0 }))
        if v.isEmpty { v = [0] }
        if v[0] & 0x80 != 0 { v.insert(0, at: 0) }
        return tlv(0x02, v)
    }
}

/// Leitor DER estrito (comprimento definido, forma curta ou longa até 4 bytes).
struct DERReader {
    private let bytes: [UInt8]
    private var index = 0
    init(_ bytes: [UInt8]) { self.bytes = bytes }
    var isAtEnd: Bool { index == bytes.count }
    var peekTag: UInt8? { index < bytes.count ? bytes[index] : nil }

    /// Lê um TLV com a tag esperada e devolve o conteúdo.
    mutating func read(tag: UInt8) throws -> [UInt8] {
        let (start, end) = try readRange(tag: tag)
        return Array(bytes[start..<end])
    }

    /// Lê um TLV com a tag esperada e devolve os bytes inteiros (tag + comprimento + conteúdo).
    mutating func readRaw(tag: UInt8) throws -> [UInt8] {
        let begin = index
        let (_, end) = try readRange(tag: tag)
        return Array(bytes[begin..<end])
    }

    private mutating func readRange(tag: UInt8) throws -> (Int, Int) {
        guard index < bytes.count, bytes[index] == tag else { throw PossessioError.invalidSignature("tag DER inesperada") }
        index += 1
        guard index < bytes.count else { throw PossessioError.invalidSignature("DER truncado") }
        var len = Int(bytes[index]); index += 1
        if len & 0x80 != 0 {
            let n = len & 0x7f
            guard n >= 1, n <= 4, index + n <= bytes.count else { throw PossessioError.invalidSignature("comprimento DER inválido") }
            len = 0
            for _ in 0..<n { len = (len << 8) | Int(bytes[index]); index += 1 }
        }
        guard len <= bytes.count - index else { throw PossessioError.invalidSignature("DER truncado") }
        let start = index
        index += len
        return (start, index)
    }
}
