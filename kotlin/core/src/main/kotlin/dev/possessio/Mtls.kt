// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio

import java.net.Socket
import java.security.Principal
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509ExtendedKeyManager

/** Certificado do aparelho e a chave correspondente (normalmente no Android Keystore). */
public class ClientIdentity(public val privateKey: PrivateKey, public val chain: List<X509Certificate>) {
    init {
        require(chain.isNotEmpty()) { "cadeia vazia" }
    }

    /** `x5t#S256` do certificado do aparelho. */
    public val x5tS256: String = CertificateThumbprint.x5tS256(chain.first().encoded)

    /** Alias estável por certificado: troca a cada renovação, e o KeyManager nunca mistura gerações. */
    public val alias: String = "possessio-$x5tS256"
}

/** Fonte da identidade atual, lida a cada handshake. */
public fun interface ClientIdentitySource {
    public fun current(): ClientIdentity?
}

/** Identidade trocável em tempo de execução (matrícula, renovação, revogação). */
public class MutableIdentitySource(initial: ClientIdentity? = null) : ClientIdentitySource {
    private val ref = AtomicReference(initial)
    public fun set(identity: ClientIdentity?): Unit = ref.set(identity)
    override fun current(): ClientIdentity? = ref.get()
}

/** KeyManager que entrega ao TLS a identidade atual. Nunca atua como servidor. */
public class IdentityKeyManager(private val source: ClientIdentitySource) : X509ExtendedKeyManager() {
    private fun aliasFor(keyTypes: Array<out String>?): String? {
        val id = source.current() ?: return null
        val type = id.privateKey.algorithm // "EC" (ou "RSA" num certificado legado)
        return id.alias.takeIf { keyTypes == null || keyTypes.any { it.startsWith(type) || (type == "EC" && it.startsWith("EC")) } }
    }

    private fun matching(alias: String?): ClientIdentity? = source.current()?.takeIf { it.alias == alias }

    override fun chooseClientAlias(keyType: Array<out String>?, issuers: Array<out Principal>?, socket: Socket?): String? = aliasFor(keyType)
    override fun chooseEngineClientAlias(keyType: Array<out String>?, issuers: Array<out Principal>?, engine: SSLEngine?): String? = aliasFor(keyType)
    override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? = source.current()?.let { arrayOf(it.alias) }
    override fun getCertificateChain(alias: String?): Array<X509Certificate>? = matching(alias)?.chain?.toTypedArray()
    override fun getPrivateKey(alias: String?): PrivateKey? = matching(alias)?.privateKey
    override fun chooseServerAlias(keyType: String?, issuers: Array<out Principal>?, socket: Socket?): String? = null
    override fun chooseEngineServerAlias(keyType: String?, issuers: Array<out Principal>?, engine: SSLEngine?): String? = null
    override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? = null
}

public object CertificateThumbprint {
    /** base64url(SHA-256(certificado DER)), o `cnf.x5t#S256` da RFC 8705. */
    public fun x5tS256(der: ByteArray): String = Base64Url.encode(sha256(der))

    /** Converte o `Hash` hexadecimal do XFCC para `x5t#S256`. */
    public fun x5tS256FromHex(hex: String): String {
        require(Regex("^[0-9a-fA-F]{64}$").matches(hex)) { "hash SHA-256 hex precisa de 64 caracteres" }
        return Base64Url.encode(ByteArray(32) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() })
    }
}

/**
 * CSR PKCS#10 (RFC 2986) para chave P-256 ou P-384, sem BouncyCastle. Subject vazio ou só CN. O hash segue a
 * curva (perfil BK-M4 e BK-CA07): P-256 com ecdsa-with-SHA256, P-384 com ecdsa-with-SHA384.
 */
public object Pkcs10 {
    private val ID_EC_PUBLIC_KEY = byteArrayOf(0x06, 0x07, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x02, 0x01)
    private val PRIME256V1 = byteArrayOf(0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x03, 0x01, 0x07)
    private val ECDSA_SHA256 = byteArrayOf(0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x04, 0x03, 0x02)
    private val SECP384R1 = byteArrayOf(0x06, 0x05, 0x2B, 0x81.toByte(), 0x04, 0x00, 0x22)
    private val ECDSA_SHA384 = byteArrayOf(0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x04, 0x03, 0x03)
    private val CN = byteArrayOf(0x06, 0x03, 0x55, 0x04, 0x03)

    /**
     * @param sign recebe o CertificationRequestInfo e devolve a assinatura ECDSA em DER: `SHA256withECDSA` na
     *   P-256 e `SHA384withECDSA` na P-384 ([EcCurve.jcaSignature]).
     */
    public fun build(publicKey: java.security.interfaces.ECPublicKey, commonName: String? = null, sign: (ByteArray) -> ByteArray): ByteArray {
        val curve = EcCurve.of(publicKey)
        val (curveOid, sigOid) = if (curve == EcCurve.P384) SECP384R1 to ECDSA_SHA384 else PRIME256V1 to ECDSA_SHA256
        val point = byteArrayOf(0x04) + publicKey.w.affineX.toFixed(curve.size) + publicKey.w.affineY.toFixed(curve.size)
        val subject = commonName?.let { Der.tlv(0x31, Der.tlv(0x30, CN + Der.tlv(0x0C, it.toByteArray(Charsets.UTF_8)))) } ?: byteArrayOf()
        val spki = Der.tlv(0x30, Der.tlv(0x30, ID_EC_PUBLIC_KEY + curveOid) + Der.tlv(0x03, byteArrayOf(0) + point))
        val info = Der.tlv(0x30, Der.tlv(0x02, byteArrayOf(0)) + Der.tlv(0x30, subject) + spki + byteArrayOf(0xA0.toByte(), 0))
        val signature = sign(info)
        EcdsaSignatures.derToJose(signature, curve.size) // garante DER válido
        return Der.tlv(0x30, info + Der.tlv(0x30, sigOid) + Der.tlv(0x03, byteArrayOf(0) + signature))
    }

    /** Separa CertificationRequestInfo e assinatura DER. */
    public fun split(csr: ByteArray): Pair<ByteArray, ByteArray> {
        val outer = DerReader(csr)
        val body = DerReader(outer.read(0x30))
        val info = body.readRaw(0x30)
        body.read(0x30)
        val bits = body.read(0x03)
        require(bits.isNotEmpty() && bits[0] == 0.toByte() && body.atEnd && outer.atEnd) { "CSR malformado" }
        return info to bits.copyOfRange(1, bits.size)
    }
}
