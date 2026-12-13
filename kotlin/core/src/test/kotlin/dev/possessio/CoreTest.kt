// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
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
import java.util.Base64

internal object Vectors {
    val root: JsonObject by lazy {
        Json.parseToJsonElement(File(System.getProperty("possessio.vectors")).readText()).jsonObject
    }

    fun s(o: JsonObject, k: String) = o[k]!!.jsonPrimitive.content

    /** Par de chaves JCA a partir do JWK privado dos vetores. */
    fun keyPair(name: String): KeyPair {
        val k = root["keys"]!!.jsonObject[name]!!.jsonObject
        val params = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
            .getParameterSpec(ECParameterSpec::class.java)
        val kf = KeyFactory.getInstance("EC")
        val x = BigInteger(1, Base64Url.decode(s(k, "x")))
        val y = BigInteger(1, Base64Url.decode(s(k, "y")))
        val d = BigInteger(1, Base64Url.decode(s(k, "d")))
        return KeyPair(kf.generatePublic(ECPublicKeySpec(ECPoint(x, y), params)), kf.generatePrivate(ECPrivateKeySpec(d, params)))
    }
}

internal fun segment(jwt: String, i: Int): JsonObject =
    Json.parseToJsonElement(String(Base64Url.decode(jwt.split(".")[i]))).jsonObject

class EncodingTest {
    @Test fun `base64url sem padding e com alfabeto de URL`() {
        val data = byteArrayOf(0xfb.toByte(), 0xff.toByte(), 0xfe.toByte(), 0x01)
        assertEquals("-__-AQ", Base64Url.encode(data))
        assertArrayEquals(data, Base64Url.decode("-__-AQ"))
        assertEquals(Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(33) { it.toByte() }),
            Base64Url.encode(ByteArray(33) { it.toByte() }))
    }

    @ParameterizedTest @CsvSource("a+b", "ab=", "'a b'", "a/b", "a")
    fun `base64url recusa caracteres de fora`(input: String) {
        assertThrows<IllegalArgumentException> { Base64Url.decode(input) }
    }

    @Test fun `thumbprints iguais aos vetores`() {
        for (v in Vectors.root["thumbprints"]!!.jsonArray) {
            val o = v.jsonObject
            val jwk = o["jwk"]!!.jsonObject
            val ec = EcPublicJwk(Base64Url.decode(Vectors.s(jwk, "x")), Base64Url.decode(Vectors.s(jwk, "y")))
            assertEquals(Vectors.s(o, "jkt"), ec.thumbprint(), Vectors.s(o, "key"))
        }
    }

    @Test fun `JWK de chave JCA mantém zero à esquerda`() {
        val kp = Vectors.keyPair("leadingZeroX")
        val jwk = EcPublicJwk.from(kp.public as ECPublicKey)
        assertEquals(Vectors.s(Vectors.root["keys"]!!.jsonObject["leadingZeroX"]!!.jsonObject, "x"), jwk.x)
        assertEquals(32, Base64Url.decode(jwk.x).size)
    }

    @Test fun `coordenadas sempre com 32 bytes em muitas chaves`() {
        val gen = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        repeat(10_000) {
            val jwk = EcPublicJwk.from(gen.generateKeyPair().public as ECPublicKey)
            assertEquals(32, Base64Url.decode(jwk.x).size)
            assertEquals(32, Base64Url.decode(jwk.y).size)
        }
    }

    @Test fun `JSON canônico só com membros públicos`() {
        val jwk = EcPublicJwk.from(Vectors.keyPair("primary").public as ECPublicKey)
        assertEquals("""{"crv":"P-256","kty":"EC","x":"${jwk.x}","y":"${jwk.y}"}""", jwk.canonicalJson())
    }

    @Test fun `ath igual aos vetores`() {
        for (v in Vectors.root["ath"]!!.jsonArray) {
            assertEquals(Vectors.s(v.jsonObject, "ath"), DPoP.ath(Vectors.s(v.jsonObject, "accessToken")))
        }
    }

    @Test fun `htu nao canonico e recusado`() {
        for (v in Vectors.root["htuInvalid"]!!.jsonArray) {
            val url = v.jsonPrimitive.content
            assertThrows<IllegalArgumentException>(url) { DPoP.htu(url) }
        }
    }

    @Test fun `htu igual aos vetores`() {
        for (v in Vectors.root["htu"]!!.jsonArray) {
            assertEquals(Vectors.s(v.jsonObject, "htu"), DPoP.htu(Vectors.s(v.jsonObject, "url")), Vectors.s(v.jsonObject, "url"))
        }
    }

    @Test fun `htu recusa host com ponto final`() {
        assertThrows<IllegalArgumentException> { DPoP.htu("https://api.example.com./v1/a") }
    }

    @Test fun `DER e JOSE nos dois sentidos`() {
        for (v in Vectors.root["der"]!!.jsonArray) {
            val der = Base64Url.decode(Vectors.s(v.jsonObject, "der"))
            val raw = Base64Url.decode(Vectors.s(v.jsonObject, "raw"))
            assertArrayEquals(raw, EcdsaSignatures.derToJose(der), Vectors.s(v.jsonObject, "label"))
            assertArrayEquals(der, EcdsaSignatures.joseToDer(raw), Vectors.s(v.jsonObject, "label"))
        }
    }

    @Test fun `DER malformado é recusado`() {
        assertThrows<IllegalArgumentException> { EcdsaSignatures.derToJose(byteArrayOf(0x30, 0x02, 0x02, 0x00)) }
        assertThrows<IllegalArgumentException> { EcdsaSignatures.derToJose(byteArrayOf(0x31, 0x00)) }
        assertThrows<IllegalArgumentException> { EcdsaSignatures.derToJose(byteArrayOf()) }
    }

    @Test fun `DER com comprimento em 4 bytes é aceito como no Swift`() {
        val raw = ByteArray(64) { (it + 1).toByte() }
        val der = EcdsaSignatures.joseToDer(raw)
        val body = der.copyOfRange(2, der.size)
        val long = byteArrayOf(0x30, 0x84.toByte(), 0, 0, 0, body.size.toByte()) + body
        assertArrayEquals(raw, EcdsaSignatures.derToJose(long))
    }

    @Test fun `token não ASCII é recusado no ath`() {
        assertThrows<IllegalArgumentException> { DPoP.ath("tokén") }
    }

    @Test fun `x5t#S256 igual ao OpenSSL`() {
        val c = Vectors.root["certificate"]!!.jsonObject
        assertEquals(Vectors.s(c, "x5tS256"), CertificateThumbprint.x5tS256(Base64Url.decode(Vectors.s(c, "der"))))
        assertEquals(Vectors.s(c, "x5tS256"), CertificateThumbprint.x5tS256FromHex(Vectors.s(c, "sha256Hex")))
    }
}

class ProofTest {
    private val kp = Vectors.keyPair("primary")
    private val signer = JcaDPoPSigner(kp, KeyProtection.SOFTWARE)
    private fun factory(nowMs: Long = 1_800_000_000_000) = DPoPProofFactory(signer, ServerClock { nowMs })

    @Test fun `header só com typ, alg e jwk público`() {
        val h = segment(factory().create("get", "https://api.example.com/x"), 0)
        assertEquals(setOf("typ", "alg", "jwk"), h.keys)
        assertEquals("dpop+jwt", Vectors.s(h, "typ"))
        assertEquals("ES256", Vectors.s(h, "alg"))
        assertEquals(setOf("kty", "crv", "x", "y"), h["jwk"]!!.jsonObject.keys)
    }

    @Test fun `payload com claims obrigatórios`() {
        val p = segment(factory().create("post", "https://API.example.com/v1/t?q=1"), 1)
        assertEquals("POST", Vectors.s(p, "htm"))
        assertEquals("https://api.example.com/v1/t", Vectors.s(p, "htu"))
        assertEquals(1_800_000_000, p["iat"]!!.jsonPrimitive.int)
        assertEquals(36, Vectors.s(p, "jti").length)
        assertNull(p["ath"]); assertNull(p["nonce"])
    }

    @Test fun `ath e nonce quando informados`() {
        val p = segment(factory().create("GET", "https://a.example/", accessToken = "Kz~8mXK1EBQgv-5BUyAmhRM6aOBy", nonce = "n\"1"), 1)
        assertEquals(Vectors.s(Vectors.root["ath"]!!.jsonArray[0].jsonObject, "ath"), Vectors.s(p, "ath"))
        assertEquals("n\"1", Vectors.s(p, "nonce"))
    }

    @Test fun `assinatura JOSE de 64 bytes que confere`() {
        val jwt = factory().create("GET", "https://a.example/")
        val parts = jwt.split(".")
        val sig = Base64Url.decode(parts[2])
        assertEquals(64, sig.size)
        val ok = Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initVerify(kp.public); update("${parts[0]}.${parts[1]}".toByteArray()); verify(sig)
        }
        assertTrue(ok)
    }

    @Test fun `jti novo a cada proof`() {
        val f = factory()
        val jtis = (1..500).map { Vectors.s(segment(f.create("GET", "https://a.example/"), 1), "jti") }.toSet()
        assertEquals(500, jtis.size)
    }

    @Test fun `barras do htu não são escapadas`() {
        val raw = String(Base64Url.decode(factory().create("GET", "https://a.example/a/b").split(".")[1]))
        assertTrue(raw.contains("\"https://a.example/a/b\""))
    }

    @Test fun `iat segue o deslocamento do relógio do servidor`() {
        val clock = ServerClock { 1_000_000 }
        clock.update("Thu, 01 Jan 1970 01:00:00 GMT")
        val p = segment(DPoPProofFactory(signer, clock).create("GET", "https://a.example/"), 1)
        assertEquals(3_600, p["iat"]!!.jsonPrimitive.int)
    }
}

class ProtocolStateTest {
    @Test fun `relógio ignora Date inválido`() {
        val clock = ServerClock { 1_000_000 }
        assertEquals(0, clock.update("ontem à tarde"))
        assertEquals(0, clock.update(null))
        assertEquals(1_000, clock.epochSeconds())
    }

    @Test fun `relógio informa quanto o deslocamento mudou`() {
        val clock = ServerClock { 0 }
        assertEquals(120, clock.update("Thu, 01 Jan 1970 00:02:00 GMT"))
        assertEquals(0, clock.update("Thu, 01 Jan 1970 00:02:00 GMT"))
        assertEquals(1_800_000_000, ServerClock { 0 }.apply { update("Fri, 15 Jan 2027 08:00:00 GMT") }.epochSeconds())
    }

    @Test fun `nonce por origem`() {
        val store = NonceStore()
        store["https://as.example/token"] = "a"
        store["https://api.example/v1"] = "b"
        store["https://api.example:8443/v1"] = "c"
        assertEquals("a", store["https://AS.example/other"])
        assertEquals("b", store["https://api.example:443/v2"])
        assertEquals("c", store["https://api.example:8443/"])
        assertNull(store["http://api.example/v1"])
    }

    @ParameterizedTest
    @CsvSource(
        delimiter = '|',
        value = [
            "401|DPoP error=\"use_dpop_nonce\", error_description=\"nonce\"||USE_NONCE",
            "401|Bearer realm=\"x\", DPoP algs=\"ES256\", error=\"use_dpop_nonce\"||USE_NONCE",
            "401|DPoP error=\"invalid_dpop_proof\"||INVALID_PROOF",
            "401|DPoP error=\"invalid_token\", algs=\"ES256\"||INVALID_TOKEN",
            "400||{\"error\":\"use_dpop_nonce\",\"error_description\":\"x\"}|USE_NONCE",
            "400||{\"error\" : \"invalid_dpop_proof\"}|INVALID_PROOF",
            "400||{\"error\":\"invalid_grant\"}|NONE",
            "200|DPoP error=\"use_dpop_nonce\"||NONE",
            "401|Bearer error=\"use_dpop_nonce_not\"||NONE",
        ],
    )
    fun `classificação dos desafios`(status: Int, www: String?, body: String?, expected: DPoPChallenge) {
        assertEquals(expected, DPoPChallenge.classify(status, www, body))
    }
}

class CsrTest {
    private val kp = Vectors.keyPair("primary")

    private fun csr(cn: String? = null) = Pkcs10.build(kp.public as ECPublicKey, cn) { tbs ->
        Signature.getInstance("SHA256withECDSA").run { initSign(kp.private); update(tbs); sign() }
    }

    @Test fun `assinatura cobre o CertificationRequestInfo`() {
        val (info, sig) = Pkcs10.split(csr("device"))
        val ok = Signature.getInstance("SHA256withECDSA").run { initVerify(kp.public); update(info); verify(sig) }
        assertTrue(ok)
    }

    @Test fun `CertificationRequestInfo é determinístico e traz a curva P-256`() {
        // Só a assinatura (aleatória) muda entre duas chamadas.
        val a = Pkcs10.split(csr()).first
        val b = Pkcs10.split(csr()).first
        assertArrayEquals(a, b)
        assertNotEquals(-1, String(a, Charsets.ISO_8859_1).indexOf(String(byteArrayOf(0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x03, 0x01, 0x07), Charsets.ISO_8859_1)))
    }

    @Test fun `OpenSSL aceita o CSR`() {
        val openssl = listOf("/usr/bin/openssl", "/opt/homebrew/bin/openssl", "/usr/local/bin/openssl").firstOrNull { File(it).canExecute() } ?: return
        for (cn in listOf(null, "possessio-device")) {
            val f = File.createTempFile("csr", ".der").apply { writeBytes(csr(cn)); deleteOnExit() }
            val p = ProcessBuilder(openssl, "req", "-inform", "DER", "-in", f.path, "-verify", "-noout").redirectErrorStream(true).start()
            val out = p.inputStream.readBytes().decodeToString()
            assertEquals(0, p.waitFor(), out)
        }
    }
}

class SpkiAndClockTest {
    @Test fun `pin SPKI do vetor confere com o OpenSSL`() {
        val c = Vectors.root["certificate"]!!.jsonObject
        val cert = java.security.cert.CertificateFactory.getInstance("X.509")
            .generateCertificate(Base64Url.decode(Vectors.s(c, "der")).inputStream()) as java.security.cert.X509Certificate
        assertEquals(Vectors.s(c, "spkiSha256"), Spki.sha256Pin(cert))
        assertTrue(Spki.isValidPin(Vectors.s(c, "spkiSha256")))
        assertTrue(!Spki.isValidPin("abc"))
    }

    @Test fun `offset do relogio exposto em segundos`() {
        val clock = ServerClock { (1_800_000_000L - 3_600) * 1000 }
        assertEquals(0, clock.offsetSeconds)
        clock.update("Fri, 15 Jan 2027 08:00:00 GMT")
        assertEquals(3_600, clock.offsetSeconds)
    }
}

class CertificateDateTest {
    private val c = Vectors.root["certificate"]!!.jsonObject
    private val cert = java.security.cert.CertificateFactory.getInstance("X.509")
        .generateCertificate(Base64Url.decode(Vectors.s(c, "der")).inputStream()) as java.security.cert.X509Certificate
    private val notBefore = c["notBefore"]!!.jsonPrimitive.content.toLong() * 1000
    private val notAfter = c["notAfter"]!!.jsonPrimitive.content.toLong() * 1000

    /** Simula o Android: o PKIX só diz "trust anchor", sem falar de data. */
    private val androidLike = object : javax.net.ssl.X509TrustManager {
        override fun checkClientTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?) = Unit
        override fun checkServerTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?) =
            throw java.security.cert.CertificateException("Trust anchor for certification path not found.")
        override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = arrayOf()
    }

    @Test fun `classifica a cadeia pelo relogio do aparelho`() {
        assertEquals(CertificateDateStatus.NOT_YET_VALID, CertificateDateClassifier.classify(listOf(cert), notBefore - 1000))
        assertEquals(CertificateDateStatus.VALID, CertificateDateClassifier.classify(listOf(cert), notBefore))
        assertEquals(CertificateDateStatus.EXPIRED, CertificateDateClassifier.classify(listOf(cert), notAfter + 1000))
    }

    @Test fun `trust anchor com data errada vira erro de data`() {
        val tm = DateAwareTrustManager(androidLike) { notAfter + 86_400_000 }
        val e = assertThrows<CertificateDateException> { tm.checkServerTrusted(arrayOf(cert), "ECDHE_ECDSA") }
        assertEquals(CertificateDateStatus.EXPIRED, e.status)
        assertTrue(TlsErrors.isCertificateDateError(javax.net.ssl.SSLHandshakeException("x").apply { initCause(e) }))
    }

    @Test fun `trust anchor com data boa continua recusa de certificado`() {
        val tm = DateAwareTrustManager(androidLike) { notBefore + 1000 }
        val e = assertThrows<java.security.cert.CertificateException> { tm.checkServerTrusted(arrayOf(cert), "ECDHE_ECDSA") }
        assertTrue(e !is CertificateDateException)
    }

    @Test fun `sem falha do delegado nada muda`() {
        val ok = object : javax.net.ssl.X509TrustManager by androidLike {
            override fun checkServerTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?) = Unit
        }
        DateAwareTrustManager(ok) { notAfter + 86_400_000 }.checkServerTrusted(arrayOf(cert), "ECDHE_ECDSA")
    }
}

/** Consumidores com Kotlin/AGP mais antigos precisam ler os metadados da biblioteca. */
class MetadataCompatibilityTest {
    @Test fun `metadados Kotlin na versao 2_2 para compatibilidade`() {
        val mv = Base64Url::class.java.getAnnotation(Metadata::class.java).metadataVersion
        assertEquals(listOf(2, 2), mv.take(2).toList(), "metadataVersion ${mv.toList()}")
    }
}
