// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio.okhttp

import dev.possessio.DeviceClockException
import dev.possessio.PinningFailureException
import dev.possessio.ServerClock
import dev.possessio.Spki
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.util.concurrent.TimeUnit

class PinningTest {
    private val root = HeldCertificate.Builder().certificateAuthority(0).commonName("test root").ecdsa256().build()
    private val backup = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    private lateinit var server: MockWebServer

    private fun start(serverCert: HeldCertificate) {
        val tls = HandshakeCertificates.Builder().heldCertificate(serverCert, root.certificate).build()
        server = MockWebServer().apply { useHttps(tls.sslSocketFactory()); start() }
    }

    @AfterEach fun stop() { if (::server.isInitialized) server.close() }

    private fun leaf(notBefore: Long? = null, notAfter: Long? = null) = HeldCertificate.Builder().signedBy(root)
        .commonName("localhost").addSubjectAlternativeName("localhost").ecdsa256()
        .apply { if (notBefore != null && notAfter != null) validityInterval(notBefore, notAfter) }.build()

    private val trust = HandshakeCertificates.Builder().addTrustedCertificate(root.certificate).build()

    private fun client(pins: PinSet, clock: ServerClock = ServerClock()) =
        Possessio.Builder().pins(pins).clock(clock).build()
            .install(OkHttpClient.Builder().sslSocketFactory(trust.sslSocketFactory(), trust.trustManager).callTimeout(10, TimeUnit.SECONDS))
            .build()

    private fun call(c: OkHttpClient) = c.newCall(Request.Builder().url(server.url("/x")).build()).execute().use { it.code }

    @Test fun `pinSet exige pelo menos dois pins validos por host`() {
        assertThrows<IllegalArgumentException> { PinSet.of(mapOf("localhost" to setOf(backup))) }
        assertThrows<IllegalArgumentException> { PinSet.of(mapOf("localhost" to setOf(backup, "nao-e-base64"))) }
    }

    @Test fun `pin do certificado atual passa`() {
        val cert = leaf(); start(cert)
        server.enqueue(MockResponse.Builder().code(200).build())
        assertEquals(200, call(client(PinSet.of(mapOf("localhost" to setOf(Spki.sha256Pin(cert.certificate), backup))))))
    }

    @Test fun `pin da intermediaria ou raiz tambem vale`() {
        val cert = leaf(); start(cert)
        server.enqueue(MockResponse.Builder().code(200).build())
        assertEquals(200, call(client(PinSet.of(mapOf("localhost" to setOf(backup, Spki.sha256Pin(root.certificate)))))))
    }

    @Test fun `chave fora do conjunto gera erro tipado com o host`() {
        start(leaf())
        val e = assertThrows<PinningFailureException> {
            call(client(PinSet.of(mapOf("localhost" to setOf(backup, "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=")))))
        }
        assertEquals("localhost", e.host)
    }

    @Test fun `certificado fora da validade vira erro de relogio com o offset`() {
        val day = 86_400_000L
        val now = System.currentTimeMillis()
        start(leaf(now + day, now + 2 * day)) // ainda não vale: o "relógio" do aparelho está atrasado
        val clock = ServerClock()
        val e = assertThrows<DeviceClockException> { call(client(PinSet.of(mapOf("other.example" to setOf(backup, backup.replace('A', 'C')))), clock)) }
        assertEquals(clock.offsetSeconds, e.serverOffsetSeconds)
    }


    @Test fun `serverTrust classifica data no estilo Android sem mTLS`() {
        val day = 86_400_000L
        val now = System.currentTimeMillis()
        start(leaf(now + day, now + 2 * day))
        val androidLike = object : javax.net.ssl.X509TrustManager by trust.trustManager {
            override fun checkServerTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?) =
                throw java.security.cert.CertificateException("Trust anchor for certification path not found.")
        }
        val c = Possessio.Builder().serverTrust(androidLike).build().install(OkHttpClient.Builder().callTimeout(10, TimeUnit.SECONDS)).build()
        val e = assertThrows<DeviceClockException> { call(c) }
        assertEquals(dev.possessio.CertificateDateStatus.NOT_YET_VALID, e.status)
    }
}

class OkHttpMetadataCompatibilityTest {
    @org.junit.jupiter.api.Test fun `metadados Kotlin na versao 2_2`() {
        val mv = Possessio::class.java.getAnnotation(Metadata::class.java).metadataVersion
        org.junit.jupiter.api.Assertions.assertEquals(listOf(2, 2), mv.take(2).toList())
    }
}
