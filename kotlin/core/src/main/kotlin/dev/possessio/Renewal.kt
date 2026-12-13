// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio

import kotlin.math.pow

/** Janela de renovação do certificado mTLS, em segundos desde a época. */
public data class RenewalWindow(val renewAfter: Long, val notAfter: Long)

/** O que o app sabe das tentativas anteriores. Persista entre aberturas do app. */
public data class RenewalState(val failures: Int = 0, val lastAttempt: Long? = null, val retryAfter: Long? = null)

public sealed interface RenewalDecision {
    /** Ainda não é hora; renove a partir de [until]. */
    public data class NotYet(val until: Long) : RenewalDecision

    /** Espere até [until] (backoff ou Retry-After); nunca passa do vencimento. */
    public data class Wait(val until: Long) : RenewalDecision
    public data object RenewNow : RenewalDecision

    /** O certificado venceu: refaça a matrícula depois do login. */
    public data object Expired : RenewalDecision
}

/**
 * Renovação com backoff exponencial, jitter e respeito ao Retry-After (BK-M5).
 * Faça no máximo uma tentativa por abertura do app e registre o resultado em [RenewalState].
 */
public class RenewalPolicy(
    public val baseDelaySeconds: Long = 60,
    public val maxDelaySeconds: Long = 6 * 3_600,
    jitter: Double = 0.2,
    private val random: () -> Double = { Math.random() },
) {
    /** Fração de variação aleatória (0,2 = ±20%). */
    public val jitter: Double = jitter.coerceIn(0.0, 1.0)

    /** Espera depois de [failures] falhas seguidas: base · 2^(falhas−1), com teto, ± jitter. */
    public fun backoffSeconds(failures: Int): Long {
        if (failures <= 0) return 0
        val raw = minOf(maxDelaySeconds.toDouble(), baseDelaySeconds * 2.0.pow(minOf(failures - 1, 30)))
        return (raw * (1 + jitter * (2 * random() - 1))).toLong()
    }

    public fun decide(now: Long, window: RenewalWindow, state: RenewalState): RenewalDecision {
        if (now >= window.notAfter) return RenewalDecision.Expired
        if (now < window.renewAfter) return RenewalDecision.NotYet(window.renewAfter)
        var next = now
        if (state.failures > 0 && state.lastAttempt != null) next = maxOf(next, state.lastAttempt + backoffSeconds(state.failures))
        state.retryAfter?.let { next = maxOf(next, it) }
        if (next <= now) return RenewalDecision.RenewNow
        return RenewalDecision.Wait(minOf(next, window.notAfter))
    }
}

/** Cabeçalho Retry-After (RFC 9110 §10.2.3): segundos ou data HTTP. */
public object RetryAfter {
    public fun parse(value: String?, now: Long): Long? {
        val v = value?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        if (v.all { it.isDigit() }) return v.toLongOrNull()?.let { now + it }
        return ServerClock.parseImfFixdate(v)
    }

    /** Só 429 e 503 carregam um Retry-After que o app respeita. */
    public fun appliesTo(status: Int): Boolean = status == 429 || status == 503
}
