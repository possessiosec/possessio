// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio.okhttp

import java.lang.reflect.Proxy
import java.util.Collections
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSessionContext
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Assertions.assertEquals

/**
 * BK-M1: trocar o certificado invalida as sessões TLS em cache. No Android, o Conscrypt devolve
 * sessões do cache que recusam `invalidate()` com UnsupportedOperationException (visto no
 * emulador API 35); a limpeza não pode falhar por isso.
 */
class SessionFlushTest {
    private class FakeContext(private val sessions: Map<String, SSLSession>) {
        val timeouts = mutableListOf<Int>()
        var timeout = 86400
        val ctx: SSLSessionContext = Proxy.newProxyInstance(javaClass.classLoader, arrayOf(SSLSessionContext::class.java)) { _, m, args ->
            when (m.name) {
                "getIds" -> Collections.enumeration(sessions.keys.map { it.toByteArray() })
                "getSession" -> sessions[String(args[0] as ByteArray)]
                "getSessionTimeout" -> timeout
                "setSessionTimeout" -> { timeout = args[0] as Int; timeouts += timeout; null }
                else -> throw UnsupportedOperationException(m.name)
            }
        } as SSLSessionContext
    }

    private fun session(onInvalidate: () -> Unit): SSLSession =
        Proxy.newProxyInstance(javaClass.classLoader, arrayOf(SSLSession::class.java)) { _, m, _ ->
            if (m.name == "invalidate") onInvalidate() else throw UnsupportedOperationException(m.name)
            null
        } as SSLSession

    @Test fun `sessões que aceitam invalidate são invalidadas, sem mexer no timeout`() {
        var invalidated = 0
        val f = FakeContext(mapOf("a" to session { invalidated++ }, "b" to session { invalidated++ }))
        flushTlsSessions(f.ctx)
        assertEquals(2, invalidated)
        assertEquals(emptyList<Int>(), f.timeouts)
    }

    @Test fun `sessão do Conscrypt que recusa invalidate não derruba a limpeza e o cache expira`() {
        var invalidated = 0
        val f = FakeContext(mapOf("a" to session { throw UnsupportedOperationException() }, "b" to session { invalidated++ }))
        flushTlsSessions(f.ctx)
        assertEquals(1, invalidated)
        // Timeout mínimo expira o cache; depois volta ao valor de antes.
        assertEquals(listOf(1, 86400), f.timeouts)
    }
}
