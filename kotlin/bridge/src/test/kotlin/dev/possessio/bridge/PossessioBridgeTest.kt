// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio.bridge

import dev.possessio.Base64Url
import dev.possessio.DPoPSigner
import dev.possessio.JcaDPoPSigner
import dev.possessio.KeyProtection
import dev.possessio.server.DPoPProofValidator
import dev.possessio.server.DPoPRequest
import dev.possessio.server.InMemoryReplayCache
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import okio.Buffer
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.File
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPrivateKeySpec
import java.security.spec.ECPublicKeySpec
import java.util.Base64

private val vectors: JsonObject by lazy {
    Json.parseToJsonElement(File(System.getProperty("possessio.vectors")).readText()).jsonObject
}

private fun str(o: JsonObject, k: String) = o[k]!!.jsonPrimitive.content

/** Chave dos vetores como par JCA (só teste). */
private fun vectorKeyPair(name: String): KeyPair {
    val j = vectors["keys"]!!.jsonObject[name]!!.jsonObject
    val params = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
        .getParameterSpec(ECParameterSpec::class.java)
    val n = { k: String -> BigInteger(1, Base64Url.decode(str(j, k))) }
    val kf = KeyFactory.getInstance("EC")
    return KeyPair(kf.generatePublic(ECPublicKeySpec(ECPoint(n("x"), n("y")), params)), kf.generatePrivate(ECPrivateKeySpec(n("d"), params)))
}

/** Chaves de sessão em memória: primeiro a dos vetores, depois chaves novas. */
private class TestSessionKeys(private val first: KeyPair? = null) : SessionKeys {
    var current: DPoPSigner? = null
    var created = 0
    override fun create(): DPoPSigner {
        val kp = if (created == 0 && first != null) first else
            java.security.KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        created++
        return JcaDPoPSigner(kp, KeyProtection.SOFTWARE).also { current = it }
    }
    override fun load(): DPoPSigner? = current
    override fun delete() { current = null }
}

private fun claims(jwt: String): JsonObject = Json.parseToJsonElement(String(Base64Url.decode(jwt.split(".")[1]))).jsonObject

class PossessioBridgeTest {
    private lateinit var server: MockWebServer
    private lateinit var origin: String

    @BeforeEach fun start() {
        server = MockWebServer().apply { start() }
        origin = server.url("/").toString().removeSuffix("/")
    }

    @AfterEach fun stop() { server.close() }

    private fun bridge(keys: SessionKeys = TestSessionKeys(vectorKeyPair("primary")), maxBody: Int = 8 * 1024 * 1024) =
        PossessioBridge(PossessioBridgeConfig(allowedOrigins = listOf(origin), sessionKeys = keys, maxBodyBytes = maxBody))

    private fun get(path: String, token: String? = null, headers: List<Pair<String, String>> = emptyList()) =
        BridgeRequest("GET", origin + path, headers, null, token)

    @Test fun `BK-B11 startSession devolve o jkt dos vetores e a proteção`() {
        val info = bridge().startSession()
        assertEquals(str(vectors["thumbprints"]!!.jsonArray[0].jsonObject, "jkt"), info.jkt)
        assertEquals("software", info.protection)
    }

    @Test fun `BK-B2 proof feito na ponte passa no validador Java`() {
        server.enqueue(MockResponse.Builder().code(200).body("ok").build())
        val b = bridge()
        val jkt = b.startSession().jkt
        val token = str(vectors["ath"]!!.jsonArray[1].jsonObject, "accessToken")
        val r = b.fetch(get("/v1/accounts?x=1", token))
        assertEquals(200, r.status)
        assertEquals("ok", String(r.body))
        val rec = server.takeRequest()
        val proof = rec.headers["DPoP"]!!
        assertEquals("DPoP $token", rec.headers["Authorization"])
        val validated = DPoPProofValidator.builder().replayCache(InMemoryReplayCache()).build()
            .validate(DPoPRequest(listOf(proof), "GET", rec.url.toString(), token, jkt))
        assertEquals(jkt, validated.jkt())
        assertEquals(str(vectors["ath"]!!.jsonArray[1].jsonObject, "ath"), claims(proof)["ath"]!!.jsonPrimitive.content)
    }

    @Test fun `BK-B6 DPoP e Authorization do chamador são descartados`() {
        server.enqueue(MockResponse.Builder().code(200).build())
        val b = bridge().also { it.startSession() }
        b.fetch(get("/x", null, listOf("DPoP" to "forged", "authorization" to "Bearer stolen", "X-Trace" to "1")))
        val rec = server.takeRequest()
        assertTrue(rec.headers["DPoP"]!!.count { it == '.' } == 2)
        assertTrue(rec.headers["DPoP"] != "forged")
        assertNull(rec.headers["Authorization"])
        assertEquals("1", rec.headers["X-Trace"])
    }

    @Test fun `BK-B3 origem fora da lista é recusada antes de assinar`() {
        val keys = TestSessionKeys(vectorKeyPair("primary"))
        val b = bridge(keys).also { it.startSession() }
        val e = assertThrows<BridgeException> { b.fetch(BridgeRequest("GET", "https://other.example.com/x", emptyList(), null, null)) }
        assertEquals(BridgeErrors.ORIGIN_NOT_ALLOWED, e.code)
        assertEquals(0, server.requestCount)
    }

    @Test fun `BK-P5 URLs dos vetores htuInvalid são recusadas como invalidUrl`() {
        val b = bridge().also { it.startSession() }
        for (u in vectors["htuInvalid"]!!.jsonArray) {
            val e = assertThrows<BridgeException> { b.fetch(BridgeRequest("GET", u.jsonPrimitive.content, emptyList(), null, null)) }
            assertEquals(BridgeErrors.INVALID_URL, e.code, u.toString())
        }
    }

    @Test fun `sem sessão não há envio`() {
        val e = assertThrows<BridgeException> { bridge().fetch(get("/x")) }
        assertEquals(BridgeErrors.NO_SESSION, e.code)
        assertEquals(0, server.requestCount)
    }

    @Test fun `BK-C3 use_dpop_nonce é tratado no nativo com uma repetição`() {
        server.enqueue(MockResponse.Builder().code(401).addHeader("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"").addHeader("DPoP-Nonce", "n1").build())
        server.enqueue(MockResponse.Builder().code(200).build())
        val b = bridge().also { it.startSession() }
        assertEquals(200, b.fetch(BridgeRequest("POST", "$origin/v1/a", emptyList(), "{}".toByteArray(), null)).status)
        server.takeRequest()
        val second = server.takeRequest()
        assertEquals("n1", claims(second.headers["DPoP"]!!)["nonce"]!!.jsonPrimitive.content)
        assertEquals("{}", second.body?.utf8())
    }

    @Test fun `BK-B11 nova sessão troca a chave e endSession apaga`() {
        server.enqueue(MockResponse.Builder().code(200).build())
        val keys = TestSessionKeys(vectorKeyPair("primary"))
        val b = bridge(keys)
        val a = b.startSession().jkt
        val c = b.startSession().jkt
        assertFalse(a == c)
        b.fetch(get("/x"))
        val jwk = Json.parseToJsonElement(String(Base64Url.decode(server.takeRequest().headers["DPoP"]!!.split(".")[0]))).jsonObject["jwk"]!!.jsonObject
        assertEquals(c, dev.possessio.EcPublicJwk(Base64Url.decode(str(jwk, "x")), Base64Url.decode(str(jwk, "y"))).thumbprint())
        b.endSession()
        assertNull(keys.current)
        assertEquals(BridgeErrors.NO_SESSION, assertThrows<BridgeException> { b.fetch(get("/x")) }.code)
    }

    @Test fun `BK-B7 corpo grande demais nos dois sentidos`() {
        val b = bridge(maxBody = 16).also { it.startSession() }
        assertEquals(BridgeErrors.BODY_TOO_LARGE,
            assertThrows<BridgeException> { b.fetch(BridgeRequest("POST", "$origin/a", emptyList(), ByteArray(17), null)) }.code)
        server.enqueue(MockResponse.Builder().code(200).body(Buffer().write(ByteArray(17))).build())
        assertEquals(BridgeErrors.BODY_TOO_LARGE, assertThrows<BridgeException> { b.fetch(get("/a")) }.code)
    }

    @Test fun `BK-B5 resposta não devolve cabeçalhos da requisição e nomes vêm em minúsculas`() {
        server.enqueue(MockResponse.Builder().code(200).addHeader("Content-Type", "text/plain").addHeader("DPoP-Nonce", "n").build())
        val b = bridge().also { it.startSession() }
        val r = b.fetch(get("/a", "tok"))
        val names = r.headers.map { it.first }
        assertTrue("content-type" in names && "dpop-nonce" in names)
        assertFalse(names.any { it == "dpop" || it == "authorization" })
    }

    @Test fun `rede fora vira network sem segredo na mensagem`() {
        val b = bridge().also { it.startSession() }
        server.close()
        val e = assertThrows<BridgeException> { b.fetch(get("/a", "secret-token")) }
        assertEquals(BridgeErrors.NETWORK, e.code)
        assertFalse((e.message ?: "").contains("secret-token"))
    }

    @Test fun `BK-B8 clientDataHash dos vetores attestBinding`() {
        for (c in vectors["attestBinding"]!!.jsonArray.map { it.jsonObject }) {
            val spki = str(c, "spki").takeIf { it != "-" }
            assertEquals(str(c, "clientDataHash"), Base64Url.encode(PossessioBridge.attestationClientDataHash(str(c, "challenge"), str(c, "jkt"), spki)))
        }
    }

    @Test fun `BK-B13 mensagem da ponte ida e volta em base64`() {
        val msg = mapOf(
            "method" to "put", "url" to "$origin/a",
            "headers" to listOf(listOf("Accept", "x")), "bodyBase64" to "AAEC/f7/", "accessToken" to null,
        )
        val req = BridgeMessages.request(msg)
        assertEquals("PUT", req.method)
        assertArrayEquals(byteArrayOf(0, 1, 2, -3, -2, -1), req.body)
        assertEquals(listOf("accept" to "x"), req.headers)
        val out = BridgeMessages.response(BridgeResponse(201, listOf("content-type" to "a"), "olá".toByteArray()))
        assertEquals(201, out["status"])
        assertEquals(Base64.getEncoder().encodeToString("olá".toByteArray()), out["bodyBase64"])
        assertEquals(BridgeErrors.INVALID_URL, assertThrows<BridgeException> { BridgeMessages.request(mapOf("method" to "GET")) }.code)
    }
}
