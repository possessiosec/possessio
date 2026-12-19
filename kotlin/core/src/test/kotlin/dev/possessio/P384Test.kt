// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio

import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.File
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPrivateKeySpec
import java.security.spec.ECPublicKeySpec

/** S-0064 (BK-CA01, BK-CA02, BK-CA07): chave P-384 assina ES384; o alg, o hash e o tamanho seguem a curva. */
class P384Test {
    private val v = Vectors.root["p384"]!!.jsonObject

    private fun vectorKey(): KeyPair {
        val k = v["key"]!!.jsonObject
        val params = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp384r1")) }
            .getParameterSpec(ECParameterSpec::class.java)
        val kf = KeyFactory.getInstance("EC")
        val x = BigInteger(1, Base64Url.decode(Vectors.s(k, "x")))
        val y = BigInteger(1, Base64Url.decode(Vectors.s(k, "y")))
        val d = BigInteger(1, Base64Url.decode(Vectors.s(k, "d")))
        return KeyPair(kf.generatePublic(ECPublicKeySpec(ECPoint(x, y), params)), kf.generatePrivate(ECPrivateKeySpec(d, params)))
    }

    @Test fun `vetor p384 - mesmo header, mesmas claims e assinatura ES384 de 96 bytes`() {
        val kp = vectorKey()
        val signer = JcaDPoPSigner(kp, KeyProtection.SOFTWARE)
        assertEquals(EcCurve.P384, signer.publicJwk.curve)
        assertEquals(Vectors.s(v, "jkt"), signer.publicJwk.thumbprint())
        val p = v["proof"]!!.jsonObject
        val expected = segment(Vectors.s(p, "jwt"), 1)
        val iat = expected["iat"]!!.jsonPrimitive.int.toLong()
        val f = DPoPProofFactory(signer, ServerClock { iat * 1000 }) { Vectors.s(expected, "jti") }
        val jwt = f.create(Vectors.s(p, "method"), Vectors.s(p, "url"), Vectors.s(p, "accessToken"), Vectors.s(p, "nonce"))
        assertEquals(segment(Vectors.s(p, "jwt"), 0), segment(jwt, 0))
        assertEquals("ES384", Vectors.s(segment(jwt, 0), "alg"))
        assertEquals(expected, segment(jwt, 1))
        val parts = jwt.split(".")
        val sig = Base64Url.decode(parts[2])
        assertEquals(96, sig.size)
        val ok = Signature.getInstance("SHA384withECDSAinP1363Format").run {
            initVerify(kp.public); update("${parts[0]}.${parts[1]}".toByteArray()); verify(sig)
        }
        assertTrue(ok)
    }

    @Test fun `JWK P-384 com coordenadas de 48 bytes em muitas chaves`() {
        val gen = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp384r1")) }
        repeat(2_000) {
            val jwk = EcPublicJwk.from(gen.generateKeyPair().public as ECPublicKey)
            assertEquals(48, Base64Url.decode(jwk.x).size)
            assertEquals(48, Base64Url.decode(jwk.y).size)
            assertEquals("ES384", jwk.alg)
        }
    }

    @Test fun `curva e tamanho presos - P-256 com 48 bytes e P-384 com 32 são recusados`() {
        assertThrows<IllegalArgumentException> { EcPublicJwk(ByteArray(48), ByteArray(48), EcCurve.P256) }
        assertThrows<IllegalArgumentException> { EcPublicJwk(ByteArray(32), ByteArray(32), EcCurve.P384) }
        val p256 = EcPublicJwk.from(Vectors.keyPair("primary").public as ECPublicKey)
        assertEquals("ES256", p256.alg)
        assertTrue(p256.canonicalJson().startsWith("""{"crv":"P-256""""))
        val gen = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp521r1")) }
        assertThrows<IllegalArgumentException> { EcPublicJwk.from(gen.generateKeyPair().public as ECPublicKey) }
    }

    @Test fun `DER e JOSE de 96 bytes nos dois sentidos`() {
        val kp = vectorKey()
        repeat(200) {
            val der = Signature.getInstance("SHA384withECDSA").run { initSign(kp.private); update(byteArrayOf(it.toByte())); sign() }
            val raw = EcdsaSignatures.derToJose(der, 48)
            assertEquals(96, raw.size)
            assertArrayEquals(der, EcdsaSignatures.joseToDer(raw))
        }
        assertThrows<IllegalArgumentException> { EcdsaSignatures.joseToDer(ByteArray(80)) }
        assertThrows<IllegalArgumentException> { EcdsaSignatures.derToJose(byteArrayOf(0x30, 0x00), 40) }
    }

    private fun csr(kp: KeyPair) = Pkcs10.build(kp.public as ECPublicKey, "device") { tbs ->
        Signature.getInstance(EcCurve.of(kp.public as ECPublicKey).jcaSignature).run { initSign(kp.private); update(tbs); sign() }
    }

    @Test fun `CSR P-384 traz secp384r1 e ecdsa-with-SHA384`() {
        val kp = vectorKey()
        val der = csr(kp)
        val (info, sig) = Pkcs10.split(der)
        assertTrue(Signature.getInstance("SHA384withECDSA").run { initVerify(kp.public); update(info); verify(sig) })
        val text = String(der, Charsets.ISO_8859_1)
        val secp384 = String(byteArrayOf(0x06, 0x05, 0x2B, 0x81.toByte(), 0x04, 0x00, 0x22), Charsets.ISO_8859_1)
        val sha384 = String(byteArrayOf(0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x04, 0x03, 0x03), Charsets.ISO_8859_1)
        assertNotEquals(-1, text.indexOf(secp384))
        assertNotEquals(-1, text.indexOf(sha384))
        val openssl = listOf("/usr/bin/openssl", "/opt/homebrew/bin/openssl", "/usr/local/bin/openssl").firstOrNull { File(it).canExecute() } ?: return
        val f = File.createTempFile("csr384", ".der").apply { writeBytes(der); deleteOnExit() }
        val p = ProcessBuilder(openssl, "req", "-inform", "DER", "-in", f.path, "-verify", "-noout").redirectErrorStream(true).start()
        val out = p.inputStream.readBytes().decodeToString()
        assertEquals(0, p.waitFor(), out)
    }
}
