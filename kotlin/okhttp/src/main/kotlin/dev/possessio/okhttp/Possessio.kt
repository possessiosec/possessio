// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio.okhttp

import dev.possessio.ClientIdentitySource
import dev.possessio.DateAwareTrustManager
import dev.possessio.DPoPChallenge
import dev.possessio.DPoPProofFactory
import dev.possessio.DPoPSigner
import dev.possessio.IdentityKeyManager
import dev.possessio.NonceStore
import dev.possessio.ServerClock
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.Response
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

/**
 * Ponto único de configuração para OkHttp: DPoP e mTLS ligáveis de forma independente.
 *
 * ```
 * val possessio = Possessio.Builder()
 *     .dpop(signer)                       // opcional
 *     .mtls(identitySource, trustManager) // opcional
 *     .build()
 * val client = possessio.install(OkHttpClient.Builder()).build()
 * ```
 *
 * O app continua dono do token: escreva `Authorization: DPoP <token>` para tokens DPoP
 * (o `ath` é calculado a partir dele) ou `Bearer` para os demais.
 */
public class Possessio private constructor(
    public val dpop: DPoPOptions?,
    public val mtls: MtlsOptions?,
    public val pins: PinSet?,
    /** Relógio do servidor; `clock.offsetSeconds` é o deslocamento atual. */
    public val clock: ServerClock,
    private val serverTrust: X509TrustManager? = null,
) {
    public class DPoPOptions internal constructor(
        public val factory: DPoPProofFactory,
        public val nonces: NonceStore,
        public val skewRetryThresholdSeconds: Long,
    )

    public class MtlsOptions internal constructor(
        public val identity: ClientIdentitySource,
        public val trustManager: X509TrustManager,
        internal val sslContext: SSLContext,
    )

    public class Builder {
        private var dpop: DPoPOptions? = null
        private var mtls: MtlsOptions? = null
        private var pins: PinSet? = null
        private var serverTrust: X509TrustManager? = null
        private var clock: ServerClock? = null

        /** Pinning SPKI (pelo menos 2 pins por host). Falha vira [dev.possessio.PinningFailureException]. */
        public fun pins(pinSet: PinSet): Builder = apply { pins = pinSet }

        /** Relógio compartilhado (offset do servidor). Com DPoP ligado, é o mesmo do proof. */
        public fun clock(clock: ServerClock): Builder = apply { this.clock = clock }

        /** Liga o DPoP. `skewRetryThresholdSeconds`: quanto o `Date` precisa mover o relógio para repetir um `invalid_dpop_proof`. */
        public fun dpop(
            signer: DPoPSigner,
            clock: ServerClock? = null,
            nonces: NonceStore = NonceStore(),
            skewRetryThresholdSeconds: Long = 5,
        ): Builder = apply {
            val c = clock ?: this.clock ?: ServerClock()
            this.clock = c
            dpop = DPoPOptions(DPoPProofFactory(signer, c), nonces, skewRetryThresholdSeconds)
        }

        /**
         * Liga o mTLS. A identidade é lida a cada handshake. `trustManager` é o que o app já usa
         * para o servidor (pinning continua no `CertificatePinner`).
         */
        public fun mtls(identity: ClientIdentitySource, trustManager: X509TrustManager): Builder = apply {
            val tm = DateAwareTrustManager(trustManager)
            val ctx = SSLContext.getInstance("TLS").apply { init(arrayOf(IdentityKeyManager(identity)), arrayOf(tm), null) }
            mtls = MtlsOptions(identity, tm, ctx)
        }

        /**
         * Sem mTLS: valida o servidor com [trustManager] (o do app), embrulhado para separar erro de
         * data de certificado recusado. Com mTLS, o embrulho já é feito em [mtls].
         */
        public fun serverTrust(trustManager: X509TrustManager): Builder = apply { serverTrust = DateAwareTrustManager(trustManager) }

        public fun build(): Possessio = Possessio(dpop, mtls, pins, dpop?.factory?.clock ?: clock ?: ServerClock(), serverTrust)
    }

    /** Aplica a configuração a um builder do OkHttp. Use um cliente só para as APIs protegidas. */
    public fun install(builder: OkHttpClient.Builder): OkHttpClient.Builder = builder.apply {
        interceptors().add(0, TlsErrorInterceptor(clock))
        pins?.let { certificatePinner(it.certificatePinner()) }
        dpop?.let {
            // O proof foi assinado para a URL original; redirect quebraria o htu.
            followRedirects(false)
            followSslRedirects(false)
            addInterceptor(DPoPRetryInterceptor(it))
            addNetworkInterceptor(DPoPProofInterceptor(it))
        }
        mtls?.let { sslSocketFactory(it.sslContext.socketFactory, it.trustManager) }
        if (mtls == null) serverTrust?.let { tm ->
            val ctx = SSLContext.getInstance("TLS").apply { init(null, arrayOf(tm), null) }
            sslSocketFactory(ctx.socketFactory, tm)
        }
    }

    /**
     * Depois de renovar ou revogar o certificado: fecha conexões ociosas e invalida as sessões
     * TLS em cache, para que o próximo handshake use a identidade nova.
     */
    public fun resetConnections(client: OkHttpClient) {
        mtls?.sslContext?.clientSessionContext?.let(::flushTlsSessions)
        client.connectionPool.evictAll()
    }
}

/**
 * Invalida as sessões TLS em cache. O Conscrypt (Android) recusa `invalidate()` em sessões do
 * cache com UnsupportedOperationException; nesse caso o timeout vai a 1 s, o que expira o cache,
 * e volta ao valor anterior.
 */
internal fun flushTlsSessions(ctx: javax.net.ssl.SSLSessionContext) {
    var refused = false
    ctx.ids.toList().forEach { id ->
        try {
            ctx.getSession(id)?.invalidate()
        } catch (e: UnsupportedOperationException) {
            refused = true
        }
    }
    if (refused) {
        val previous = ctx.sessionTimeout
        ctx.sessionTimeout = 1
        ctx.sessionTimeout = previous
    }
}

/** Estado de uma chamada lógica, compartilhado entre o interceptor de aplicação e o de rede. */
internal class AttemptState {
    @Volatile var clockMovedSeconds: Long = 0
}

/**
 * Interceptor de rede: roda a cada tentativa real (inclusive repetições internas do OkHttp),
 * então todo envio leva um proof novo.
 */
internal class DPoPProofInterceptor(private val options: Possessio.DPoPOptions) : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()
        val url = request.url.toString()
        val auth = request.header("Authorization")
        val token = auth?.takeIf { it.length > 5 && it.regionMatches(0, "DPoP ", 0, 5, ignoreCase = true) }?.substring(5)?.trim()
        val proof = options.factory.create(request.method, url, token, options.nonces[url])
        val response = chain.proceed(request.newBuilder().header("DPoP", proof).build())
        val moved = options.factory.clock.update(response.header("Date"))
        response.header("DPoP-Nonce")?.let { options.nonces[url] = it }
        request.tag(AttemptState::class.java)?.clockMovedSeconds = moved
        return response
    }
}

/** Interceptor de aplicação: no máximo uma repetição por `use_dpop_nonce` ou relógio errado. */
internal class DPoPRetryInterceptor(private val options: Possessio.DPoPOptions) : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val state = AttemptState()
        val first = chain.request().newBuilder().tag(AttemptState::class.java, state).build()
        val response = chain.proceed(first)
        if (first.body?.isOneShot() == true || (response.code != 400 && response.code != 401)) return response
        val body = if (response.code == 400) response.peekBody(4096).string() else null
        val retry = when (DPoPChallenge.classify(response.code, response.header("WWW-Authenticate"), body)) {
            DPoPChallenge.USE_NONCE -> true
            DPoPChallenge.INVALID_PROOF -> state.clockMovedSeconds >= options.skewRetryThresholdSeconds
            else -> false
        }
        if (!retry) return response
        response.close()
        return chain.proceed(chain.request().newBuilder().tag(AttemptState::class.java, AttemptState()).build())
    }
}
