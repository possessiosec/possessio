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
internal fun BigInteger.to32(): ByteArray = toFixed(32)

/** Inteiro sem sinal em exatamente size bytes (32 na P-256, 48 na P-384). */
internal fun BigInteger.toFixed(size: Int): ByteArray {
    require(signum() >= 0) { "valor negativo" }
    val b = toByteArray()
    return when {
        b.size == size -> b
        b.size == size + 1 && b[0] == 0.toByte() -> b.copyOfRange(1, size + 1)
        b.size < size -> ByteArray(size - b.size) + b
        else -> throw IllegalArgumentException("valor maior que $size bytes")
    }
}

/**
 * Curva da chave (S-0064). A curva fixa o alg, o hash e o tamanho das coordenadas (BK-CA02): P-256 só assina
 * ES256 e P-384 só ES384. StrongBox e Secure Enclave só fazem P-256.
 */
public enum class EcCurve(public val crv: String, public val alg: String, public val size: Int, public val jcaSignature: String, public val jcaName: String) {
    P256("P-256", "ES256", 32, "SHA256withECDSA", "secp256r1"),
    P384("P-384", "ES384", 48, "SHA384withECDSA", "secp384r1");

    public companion object {
        /** Aviso para quem escolhe P-256 de propósito (S-0064): o padrão é P-384. */
        public const val P256_WARNING: String =
            "possessio: chave DPoP em P-256 (ES256) por escolha. O padrão é P-384 (ES384); use P-256 só com gate que ainda não aceita ES384 ou para ficar no StrongBox."

        public fun of(key: ECPublicKey): EcCurve = when (key.params.curve.field.fieldSize) {
            256 -> P256
            384 -> P384
            else -> throw IllegalArgumentException("a chave não é P-256 nem P-384")
        }
    }
}

/** Chave pública EC em JWK, só com kty, crv, x e y: 32 bytes cada na P-256, 48 na P-384. */
public class EcPublicJwk(x: ByteArray, y: ByteArray, public val curve: EcCurve = EcCurve.P256) {
    init {
        require(x.size == curve.size && y.size == curve.size) { "coordenadas ${curve.crv} precisam de ${curve.size} bytes" }
    }

    /** O alg que a curva fixa: ES256 ou ES384. */
    public val alg: String get() = curve.alg

    public val x: String = Base64Url.encode(x)
    public val y: String = Base64Url.encode(y)

    /** JSON canônico da RFC 7638; também é o `jwk` enviado no header do proof. */
    public fun canonicalJson(): String = """{"crv":"${curve.crv}","kty":"EC","x":"$x","y":"$y"}"""

    /** JWK Thumbprint SHA-256 (RFC 7638), o `jkt`. */
    public fun thumbprint(): String = Base64Url.encode(sha256(canonicalJson().toByteArray(Charsets.US_ASCII)))

    override fun equals(other: Any?): Boolean = other is EcPublicJwk && other.curve == curve && other.x == x && other.y == y
    override fun hashCode(): Int = 31 * x.hashCode() + y.hashCode()
    override fun toString(): String = "EcPublicJwk(jkt=${thumbprint()})"

    public companion object {
        public fun from(key: ECPublicKey): EcPublicJwk {
            val c = EcCurve.of(key)
            return EcPublicJwk(key.w.affineX.toFixed(c.size), key.w.affineY.toFixed(c.size), c)
        }
    }
}

/** Conversão entre ECDSA DER (JCA, Android Keystore) e JOSE R || S (64 bytes no ES256, 96 no ES384). */
public object EcdsaSignatures {
    /** @param size bytes de cada inteiro: 32 (ES256, o padrão) ou 48 (ES384). */
    @JvmOverloads
    public fun derToJose(der: ByteArray, size: Int = 32): ByteArray {
        require(size == 32 || size == 48) { "tamanho de inteiro fora de 32 e 48" }
        val outer = DerReader(der)
        val seq = DerReader(outer.read(0x30))
        require(outer.atEnd) { "bytes após a SEQUENCE" }
        val r = fixed(seq.read(0x02), size)
        val s = fixed(seq.read(0x02), size)
        require(seq.atEnd) { "SEQUENCE com membros extras" }
        return r + s
    }

    public fun joseToDer(raw: ByteArray): ByteArray {
        require(raw.size == 64 || raw.size == 96) { "ES256 tem 64 bytes e ES384 tem 96" }
        val h = raw.size / 2
        return Der.tlv(0x30, Der.unsignedInteger(raw.copyOfRange(0, h)) + Der.unsignedInteger(raw.copyOfRange(h, raw.size)))
    }

    private fun fixed(v: ByteArray, size: Int): ByteArray {
        require(v.isNotEmpty() && v[0].toInt() and 0x80 == 0) { "INTEGER vazio ou negativo" }
        return BigInteger(1, v).toFixed(size)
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
