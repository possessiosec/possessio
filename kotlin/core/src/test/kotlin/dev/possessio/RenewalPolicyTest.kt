// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class RenewalPolicyTest {
    private val t0 = 1_800_000_000L
    private val window = RenewalWindow(renewAfter = t0, notAfter = t0 + 10 * 86_400)
    private val policy = RenewalPolicy(baseDelaySeconds = 60, maxDelaySeconds = 3_600, jitter = 0.2, random = { 0.5 })

    @Test fun `espera a janela abrir`() = assertEquals(RenewalDecision.NotYet(t0), policy.decide(t0 - 1, window, RenewalState()))
    @Test fun `renova quando a janela abre`() = assertEquals(RenewalDecision.RenewNow, policy.decide(t0, window, RenewalState()))
    @Test fun `vencido pede nova matricula`() = assertEquals(RenewalDecision.Expired, policy.decide(window.notAfter, window, RenewalState()))

    @Test fun `backoff dobra e tem teto`() {
        assertEquals(60, policy.backoffSeconds(1))
        assertEquals(120, policy.backoffSeconds(2))
        assertEquals(240, policy.backoffSeconds(3))
        assertEquals(3_600, policy.backoffSeconds(30))
    }

    @Test fun `jitter dentro da faixa`() {
        assertEquals(80, RenewalPolicy(100, 10_000, 0.2) { 0.0 }.backoffSeconds(1))
        assertEquals(119, RenewalPolicy(100, 10_000, 0.2) { 0.999_999 }.backoffSeconds(1))
    }

    @Test fun `depois de falha espera o backoff`() {
        val s = RenewalState(failures = 2, lastAttempt = t0)
        assertEquals(RenewalDecision.Wait(t0 + 120), policy.decide(t0 + 60, window, s))
        assertEquals(RenewalDecision.RenewNow, policy.decide(t0 + 120, window, s))
    }

    @Test fun `Retry-After do servidor manda`() {
        val s = RenewalState(failures = 1, lastAttempt = t0, retryAfter = t0 + 900)
        assertEquals(RenewalDecision.Wait(t0 + 900), policy.decide(t0 + 61, window, s))
    }

    @Test fun `espera nunca passa do vencimento`() {
        val short = RenewalWindow(t0, t0 + 100)
        assertEquals(RenewalDecision.Wait(t0 + 100), policy.decide(t0 + 10, short, RenewalState(failures = 5, lastAttempt = t0)))
    }

    @Test fun `parse do Retry-After`() {
        assertEquals(t0 + 120, RetryAfter.parse("120", t0))
        assertEquals(t0 + 3_600, RetryAfter.parse("Fri, 15 Jan 2027 09:00:00 GMT", t0))
        assertNull(RetryAfter.parse("-5", t0))
        assertNull(RetryAfter.parse("amanhã", t0))
        assertNull(RetryAfter.parse(null, t0))
        assertTrue(RetryAfter.appliesTo(429)); assertTrue(RetryAfter.appliesTo(503)); assertFalse(RetryAfter.appliesTo(500))
    }
}
