// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio

import java.math.BigInteger
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey

/** base64url sem padding (RFC 4648 §5). Implementação própria: `java.util.Base64` só existe a partir da API 26. */
public object Base64Url {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    private val reverse = IntArray(128) { -1 }.also { r -> ALPHABET.forEachIndexed { i, c -> r[c.code] = i } }

    public fun encode(data: ByteArray): String {
        val sb = StringBuilder((data.size * 4 + 2) / 3)
        var i = 0
        while (i + 3 <= data.size) {
            val n = (data[i].toInt() and 0xff shl 16) or (data[i + 1].toInt() and 0xff shl 8) or (data[i + 2].toInt() and 0xff)
            sb.append(ALPHABET[n ushr 18]).append(ALPHABET[n ushr 12 and 63]).append(ALPHABET[n ushr 6 and 63]).append(ALPHABET[n and 63])
            i += 3
        }
        when (data.size - i) {
            1 -> {
                val n = data[i].toInt() and 0xff
                sb.append(ALPHABET[n ushr 2]).append(ALPHABET[n shl 4 and 63])
            }
            2 -> {
                val n = (data[i].toInt() and 0xff shl 8) or (data[i + 1].toInt() and 0xff)
                sb.append(ALPHABET[n ushr 10]).append(ALPHABET[n ushr 4 and 63]).append(ALPHABET[n shl 2 and 63])
            }
        }
        return sb.toString()
    }

    /** @throws IllegalArgumentException fora do alfabeto base64url ou com padding. */
    public fun decode(s: String): ByteArray {
        require(s.length % 4 != 1) { "base64url com tamanho inválido" }
        val out = java.io.ByteArrayOutputStream(s.length * 3 / 4)
        var buf = 0
        var bits = 0
        for (c in s) {
            val v = if (c.code < 128) reverse[c.code] else -1
            require(v >= 0) { "caractere fora do base64url" }
            buf = (buf shl 6) or v
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out.write(buf ushr bits and 0xff)
            }
        }
        return out.toByteArray()
    }
}

internal fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

/** Inteiro sem sinal em exatamente 32 bytes. `BigInteger.toByteArray()` devolve 31 ou 33 com frequência. */
internal fun BigInteger.to32(): ByteArray {
    require(signum() >= 0) { "valor negativo" }
    val b = toByteArray()
    return when {
        b.size == 32 -> b
        b.size == 33 && b[0] == 0.toByte() -> b.copyOfRange(1, 33)
        b.size < 32 -> ByteArray(32 - b.size) + b
        else -> throw IllegalArgumentException("valor maior que 32 bytes")
    }
}

/** Chave pública EC P-256 em JWK, só com kty, crv, x e y (32 bytes cada). */
public class EcPublicJwk(x: ByteArray, y: ByteArray) {
    init {
        require(x.size == 32 && y.size == 32) { "coordenadas P-256 precisam de 32 bytes" }
    }

    public val x: String = Base64Url.encode(x)
    public val y: String = Base64Url.encode(y)

    /** JSON canônico da RFC 7638; também é o `jwk` enviado no header do proof. */
    public fun canonicalJson(): String = """{"crv":"P-256","kty":"EC","x":"$x","y":"$y"}"""

    /** JWK Thumbprint SHA-256 (RFC 7638), o `jkt`. */
    public fun thumbprint(): String = Base64Url.encode(sha256(canonicalJson().toByteArray(Charsets.US_ASCII)))

    override fun equals(other: Any?): Boolean = other is EcPublicJwk && other.x == x && other.y == y
    override fun hashCode(): Int = 31 * x.hashCode() + y.hashCode()
    override fun toString(): String = "EcPublicJwk(jkt=${thumbprint()})"

    public companion object {
        public fun from(key: ECPublicKey): EcPublicJwk {
            require(key.params.curve.field.fieldSize == 256) { "a chave não é P-256" }
            return EcPublicJwk(key.w.affineX.to32(), key.w.affineY.to32())
        }
    }
}

/** Conversão entre ECDSA DER (JCA, Android Keystore) e JOSE R || S (64 bytes). */
public object EcdsaSignatures {
    public fun derToJose(der: ByteArray): ByteArray {
        val outer = DerReader(der)
        val seq = DerReader(outer.read(0x30))
        require(outer.atEnd) { "bytes após a SEQUENCE" }
        val r = fixed32(seq.read(0x02))
        val s = fixed32(seq.read(0x02))
        require(seq.atEnd) { "SEQUENCE com membros extras" }
        return r + s
    }

    public fun joseToDer(raw: ByteArray): ByteArray {
        require(raw.size == 64) { "ES256 tem 64 bytes" }
        return Der.tlv(0x30, Der.unsignedInteger(raw.copyOfRange(0, 32)) + Der.unsignedInteger(raw.copyOfRange(32, 64)))
    }

    private fun fixed32(v: ByteArray): ByteArray {
        require(v.isNotEmpty() && v[0].toInt() and 0x80 == 0) { "INTEGER vazio ou negativo" }
        return BigInteger(1, v).to32()
    }
}

internal object Der {
    fun length(n: Int): ByteArray = when {
        n < 0x80 -> byteArrayOf(n.toByte())
        n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
        n < 0x10000 -> byteArrayOf(0x82.toByte(), (n ushr 8).toByte(), n.toByte())
        else -> byteArrayOf(0x83.toByte(), (n ushr 16).toByte(), (n ushr 8).toByte(), n.toByte())
    }

    fun tlv(tag: Int, content: ByteArray): ByteArray = byteArrayOf(tag.toByte()) + length(content.size) + content

    fun unsignedInteger(v: ByteArray): ByteArray {
        var b = v.dropWhile { it == 0.toByte() }.toByteArray()
        if (b.isEmpty()) b = byteArrayOf(0)
        if (b[0].toInt() and 0x80 != 0) b = byteArrayOf(0) + b
        return tlv(0x02, b)
    }
}

internal class DerReader(private val bytes: ByteArray) {
    private var i = 0
    val atEnd: Boolean get() = i == bytes.size

    fun read(tag: Int): ByteArray {
        val (start, end) = range(tag)
        return bytes.copyOfRange(start, end)
    }

    fun readRaw(tag: Int): ByteArray {
        val begin = i
        val (_, end) = range(tag)
        return bytes.copyOfRange(begin, end)
    }

    private fun range(tag: Int): Pair<Int, Int> {
        require(i < bytes.size && bytes[i].toInt() and 0xff == tag) { "tag DER inesperada" }
        i++
        require(i < bytes.size) { "DER truncado" }
        var len = bytes[i++].toInt() and 0xff
        if (len and 0x80 != 0) {
            val n = len and 0x7f
            require(n in 1..4 && i + n <= bytes.size) { "comprimento DER inválido" }
            len = 0
            repeat(n) { len = (len shl 8) or (bytes[i++].toInt() and 0xff) }
        }
        require(len <= bytes.size - i) { "DER truncado" }
        val start = i
        i += len
        return start to i
    }
}
