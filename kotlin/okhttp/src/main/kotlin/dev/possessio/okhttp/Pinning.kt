// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio.okhttp

import dev.possessio.DeviceClockException
import dev.possessio.PinningFailureException
import dev.possessio.ServerClock
import dev.possessio.Spki
import dev.possessio.TlsErrors
import okhttp3.CertificatePinner
import okhttp3.Interceptor
import okhttp3.Response
import java.io.IOException

/**
 * Pins SPKI por host. Cada host precisa de pelo menos 2 pins: a chave atual e uma reserva
 * guardada offline, para a troca do certificado de borda não derrubar o app.
 */
public class PinSet private constructor(public val pins: Map<String, Set<String>>) {
    internal fun certificatePinner(): CertificatePinner = CertificatePinner.Builder().apply {
        this@PinSet.pins.forEach { (host, set) -> set.forEach { add(host, "sha256/$it") } }
    }.build()

    public companion object {
        /** @param pins host → pins em base64 padrão (SHA-256 do SPKI). */
        public fun of(pins: Map<String, Set<String>>): PinSet {
            pins.forEach { (host, set) ->
                require(set.size >= 2 && set.all(Spki::isValidPin)) { "host $host precisa de pelo menos 2 pins SPKI válidos" }
            }
            return PinSet(pins.mapKeys { it.key.lowercase() })
        }
    }
}

/** Interceptor externo: troca falhas de TLS por erros tipados de pinning e de relógio. */
internal class TlsErrorInterceptor(private val clock: ServerClock) : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        try {
            return chain.proceed(chain.request())
        } catch (e: PinningFailureException) {
            throw e
        } catch (e: DeviceClockException) {
            throw e
        } catch (e: IOException) {
            if (TlsErrors.isPinningFailure(e)) throw PinningFailureException(chain.request().url.host, e)
            if (TlsErrors.isCertificateDateError(e)) throw DeviceClockException(clock.offsetSeconds, e, TlsErrors.certificateDateStatus(e))
            throw e
        }
    }
}
