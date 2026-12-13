// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio.okhttp

import dev.possessio.Base64Url
import dev.possessio.CertificateThumbprint
import dev.possessio.ClientIdentity
import dev.possessio.JcaDPoPSigner
import dev.possessio.KeyProtection
import dev.possessio.MutableIdentitySource
import dev.possessio.ServerClock
import dev.possessio.server.DPoPProofValidator
import dev.possessio.server.DPoPRequest
import dev.possessio.server.InMemoryReplayCache
import dev.possessio.server.TokenBinding
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.RecordedRequest
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.IOException
import java.security.KeyPairGenerator
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.TimeUnit

private fun json(jwt: String, i: Int): String = String(Base64Url.decode(jwt.split(".")[i]))
private fun claim(jwt: String, name: String): String? =
    Regex("\"$name\":(\"([^\"]*)\"|(\\d+))").find(json(jwt, 1))?.let { it.groupValues[2].ifEmpty { it.groupValues[3] } }

private fun nonceChallenge(nonce: String) = MockResponse.Builder().code(401)
    .addHeader("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"").addHeader("DPoP-Nonce", nonce).build()

class DPoPInterceptorTest {
    private lateinit var server: MockWebServer
    private val keyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val signer = JcaDPoPSigner(keyPair, KeyProtection.SOFTWARE)

    @BeforeEach fun start() { server = MockWebServer().apply { start() } }
    @AfterEach fun stop() { server.close() }

    private fun client(possessio: Possessio) = possessio.install(OkHttpClient.Builder()).build()
    private fun dpopOnly(clock: ServerClock = ServerClock()) = Possessio.Builder().dpop(signer, clock).build()

    private fun get(c: OkHttpClient, token: String? = "tok", path: String = "/v1/accounts?page=2") =
        c.newCall(Request.Builder().url(server.url(path)).apply { token?.let { header("Authorization", "DPoP $it") } }.build())
            .execute().use { it.code }

    @Test fun `proof aceito pelo validador Java de referência`() {
        server.enqueue(MockResponse.Builder().code(200).build())
        assertEquals(200, get(client(dpopOnly())))
        val r = server.takeRequest()
        val proof = r.headers["DPoP"]!!
        val validated = DPoPProofValidator.builder().replayCache(InMemoryReplayCache()).build()
            .validate(DPoPRequest(listOf(proof), "GET", r.url.toString(), "tok", signer.publicJwk.thumbprint()))
        assertEquals(signer.publicJwk.thumbprint(), validated.jkt())
        assertNull(claim(proof, "nonce"))
        assertEquals(server.url("/v1/accounts").toString(), claim(proof, "htu"))
    }

    @Test fun `use_dpop_nonce repete uma vez com proof e nonce novos`() {
        server.enqueue(nonceChallenge("n1"))
        server.enqueue(MockResponse.Builder().code(200).build())
        assertEquals(200, get(client(dpopOnly())))
        val first = server.takeRequest().headers["DPoP"]!!
        val second = server.takeRequest().headers["DPoP"]!!
        assertNull(claim(first, "nonce"))
        assertEquals("n1", claim(second, "nonce"))
        assertNotEquals(claim(first, "jti"), claim(second, "jti"))
    }

    @Test fun `nonce do token endpoint em 400 também é repetido`() {
        server.enqueue(MockResponse.Builder().code(400).addHeader("DPoP-Nonce", "as-n").body("""{"error":"use_dpop_nonce"}""").build())
        server.enqueue(MockResponse.Builder().code(200).build())
        val c = client(dpopOnly())
        val code = c.newCall(Request.Builder().url(server.url("/token")).post("grant_type=x".toRequestBody()).build()).execute().use { it.code }
        assertEquals(200, code)
        assertEquals(2, server.requestCount)
        server.takeRequest()
        val second = server.takeRequest()
        assertEquals("as-n", claim(second.headers["DPoP"]!!, "nonce"))
        assertNull(claim(second.headers["DPoP"]!!, "ath"))
        assertEquals("grant_type=x", second.body?.utf8())
    }

    @Test fun `não repete duas vezes`() {
        repeat(3) { server.enqueue(nonceChallenge("n")) }
        assertEquals(401, get(client(dpopOnly())))
        assertEquals(2, server.requestCount)
    }

    @Test fun `nonce de qualquer resposta vale para a próxima chamada`() {
        server.enqueue(MockResponse.Builder().code(200).addHeader("DPoP-Nonce", "fresh").build())
        server.enqueue(MockResponse.Builder().code(200).build())
        val c = client(dpopOnly())
        get(c); get(c)
        server.takeRequest()
        assertEquals("fresh", claim(server.takeRequest().headers["DPoP"]!!, "nonce"))
    }

    @Test fun `invalid_dpop_proof com relógio errado repete com iat corrigido`() {
        server.enqueue(MockResponse.Builder().code(401).addHeader("WWW-Authenticate", "DPoP error=\"invalid_dpop_proof\"")
            .addHeader("Date", "Fri, 15 Jan 2027 08:00:00 GMT").build())
        server.enqueue(MockResponse.Builder().code(200).build())
        val deviceNow = (1_800_000_000L - 3_600) * 1000
        assertEquals(200, get(client(dpopOnly(ServerClock { deviceNow }))))
        server.takeRequest()
        assertEquals("1800000000", claim(server.takeRequest().headers["DPoP"]!!, "iat"))
    }

    @Test fun `invalid_dpop_proof sem desvio não repete`() {
        server.enqueue(MockResponse.Builder().code(401).addHeader("WWW-Authenticate", "DPoP error=\"invalid_dpop_proof\"").build())
        assertEquals(401, get(client(dpopOnly())))
        assertEquals(1, server.requestCount)
    }

    @Test fun `ath só com esquema DPoP e Bearer não é tocado`() {
        server.enqueue(MockResponse.Builder().code(200).build())
        val c = client(dpopOnly())
        c.newCall(Request.Builder().url(server.url("/x")).header("Authorization", "Bearer legacy").build()).execute().close()
        val r = server.takeRequest()
        assertEquals("Bearer legacy", r.headers["Authorization"])
        assertNull(claim(r.headers["DPoP"]!!, "ath"))
    }

    @Test fun `redirect não é seguido com DPoP`() {
        server.enqueue(MockResponse.Builder().code(302).addHeader("Location", server.url("/elsewhere")).build())
        assertEquals(302, get(client(dpopOnly())))
        assertEquals(1, server.requestCount)
    }

    @Test fun `DPoP desligado não envia proof`() {
        server.enqueue(MockResponse.Builder().code(200).build())
        get(client(Possessio.Builder().build()), token = null)
        assertNull(server.takeRequest().headers["DPoP"])
    }

    @Test fun `DPoP enviado pelo chamador é substituído`() {
        server.enqueue(MockResponse.Builder().code(200).build())
        client(dpopOnly()).newCall(Request.Builder().url(server.url("/x")).header("DPoP", "forged").build()).execute().close()
        assertNotEquals("forged", server.takeRequest().headers["DPoP"])
    }
}

class MtlsTest {
    private val root = HeldCertificate.Builder().certificateAuthority(0).commonName("test root").ecdsa256().build()
    private val serverCert = HeldCertificate.Builder().signedBy(root).commonName("localhost")
        .addSubjectAlternativeName("localhost").ecdsa256().build()
    private val deviceCa = HeldCertificate.Builder().certificateAuthority(0).commonName("device ca").ecdsa256().build()
    private fun device(name: String) = HeldCertificate.Builder().signedBy(deviceCa).commonName(name)
        .addSubjectAlternativeName("localhost").ecdsa256().build()

    private lateinit var server: MockWebServer
    private val clientTrust = HandshakeCertificates.Builder().addTrustedCertificate(root.certificate).build()

    @BeforeEach fun start() {
        val serverTls = HandshakeCertificates.Builder().heldCertificate(serverCert, root.certificate)
            .addTrustedCertificate(deviceCa.certificate).build()
        server = MockWebServer().apply {
            useHttps(serverTls.sslSocketFactory())
            requireClientAuth()
            start()
        }
    }
    @AfterEach fun stop() { server.close() }

    private fun identity(h: HeldCertificate) = ClientIdentity(h.keyPair.private, listOf(h.certificate, deviceCa.certificate))

    private fun call(c: OkHttpClient) = c.newCall(Request.Builder().url(server.url("/v1/a")).build()).execute().use { it.code }

    private fun peer(r: RecordedRequest): X509Certificate = r.handshake!!.peerCertificates.first() as X509Certificate

    @Test fun `handshake com certificado do aparelho`() {
        val d = device("device-1")
        server.enqueue(MockResponse.Builder().code(200).build())
        val bk = Possessio.Builder().mtls(MutableIdentitySource(identity(d)), clientTrust.trustManager).build()
        assertEquals(200, call(bk.install(OkHttpClient.Builder()).build()))
        val presented = peer(server.takeRequest())
        assertEquals(CertificateThumbprint.x5tS256(d.certificate.encoded), CertificateThumbprint.x5tS256(presented.encoded))
    }

    @Test fun `sem identidade o host com mTLS obrigatório recusa`() {
        val bk = Possessio.Builder().mtls(MutableIdentitySource(null), clientTrust.trustManager).build()
        val c = bk.install(OkHttpClient.Builder().callTimeout(5, TimeUnit.SECONDS)).build()
        assertThrows<IOException> { call(c) }
    }

    @Test fun `renovação vale depois de resetConnections`() {
        val first = device("gen-1")
        val second = device("gen-2")
        val source = MutableIdentitySource(identity(first))
        val bk = Possessio.Builder().mtls(source, clientTrust.trustManager).build()
        val c = bk.install(OkHttpClient.Builder()).build()
        repeat(2) { server.enqueue(MockResponse.Builder().code(200).build()) }
        call(c)
        source.set(identity(second))
        bk.resetConnections(c)
        call(c)
        assertEquals("CN=gen-1", peer(server.takeRequest()).subjectX500Principal.name)
        assertEquals("CN=gen-2", peer(server.takeRequest()).subjectX500Principal.name)
    }

    @Test fun `DPoP e mTLS juntos, token vinculado aos dois`() {
        val d = device("both")
        val kp = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val signer = JcaDPoPSigner(kp, KeyProtection.SOFTWARE)
        val bk = Possessio.Builder().dpop(signer).mtls(MutableIdentitySource(identity(d)), clientTrust.trustManager).build()
        server.enqueue(MockResponse.Builder().code(200).build())
        val c = bk.install(OkHttpClient.Builder()).build()
        c.newCall(Request.Builder().url(server.url("/v1/a")).header("Authorization", "DPoP tok").build()).execute().close()
        val r = server.takeRequest()
        val proof = DPoPProofValidator.builder().replayCache(InMemoryReplayCache()).build()
            .validate(DPoPRequest(listOf(r.headers["DPoP"]!!), "GET", r.url.toString(), "tok", null))
        val x5t = CertificateThumbprint.x5tS256(peer(r).encoded)
        val cnf = mapOf("jkt" to signer.publicJwk.thumbprint(), "x5t#S256" to CertificateThumbprint.x5tS256(d.certificate.encoded))
        assertEquals(TokenBinding.Result.DPOP_AND_MTLS, TokenBinding.check(cnf, "DPoP", proof.jkt(), x5t))
        assertNotNull(r.headers["DPoP"])
        assertTrue(r.headers["Authorization"]!!.startsWith("DPoP "))
    }
}
