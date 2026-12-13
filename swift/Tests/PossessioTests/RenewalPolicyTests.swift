// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
import Foundation
import Testing
@testable import Possessio

@Suite("política de renovação (BK-M5)")
struct RenewalPolicyTests {
    let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    var window: RenewalWindow { RenewalWindow(renewAfter: t0, notAfter: t0.addingTimeInterval(10 * 86_400)) }
    let policy = RenewalPolicy(baseDelay: 60, maxDelay: 3_600, jitter: 0.2, random: { 0.5 })

    @Test func waitsUntilTheRenewalWindowOpens() {
        #expect(policy.decide(now: t0.addingTimeInterval(-1), window: window, state: .init()) == .notYet(until: t0))
    }

    @Test func renewsWhenTheWindowOpens() {
        #expect(policy.decide(now: t0, window: window, state: .init()) == .renewNow)
    }

    @Test func expiredCertificateNeedsEnrollment() {
        #expect(policy.decide(now: window.notAfter, window: window, state: .init()) == .expired)
    }

    @Test func backoffDoublesAndIsCapped() {
        #expect(policy.backoff(failures: 1) == 60)
        #expect(policy.backoff(failures: 2) == 120)
        #expect(policy.backoff(failures: 3) == 240)
        #expect(policy.backoff(failures: 30) == 3_600)
    }

    @Test func jitterStaysInsideTheConfiguredBand() {
        let low = RenewalPolicy(baseDelay: 100, maxDelay: 10_000, jitter: 0.2, random: { 0 })
        let high = RenewalPolicy(baseDelay: 100, maxDelay: 10_000, jitter: 0.2, random: { 0.999_999 })
        #expect(low.backoff(failures: 1) == 80)
        #expect(abs(high.backoff(failures: 1) - 120) < 0.01)
    }

    @Test func afterAFailureWaitsTheBackoff() {
        let s = RenewalState(failures: 2, lastAttempt: t0)
        #expect(policy.decide(now: t0.addingTimeInterval(60), window: window, state: s) == .wait(until: t0.addingTimeInterval(120)))
        #expect(policy.decide(now: t0.addingTimeInterval(120), window: window, state: s) == .renewNow)
    }

    @Test func retryAfterFromTheServerWins() {
        let s = RenewalState(failures: 1, lastAttempt: t0, retryAfter: t0.addingTimeInterval(900))
        #expect(policy.decide(now: t0.addingTimeInterval(61), window: window, state: s) == .wait(until: t0.addingTimeInterval(900)))
    }

    @Test func waitNeverGoesPastExpiry() {
        let short = RenewalWindow(renewAfter: t0, notAfter: t0.addingTimeInterval(100))
        let s = RenewalState(failures: 5, lastAttempt: t0)
        #expect(policy.decide(now: t0.addingTimeInterval(10), window: short, state: s) == .wait(until: t0.addingTimeInterval(100)))
    }

    @Test func retryAfterHeaderParsing() {
        #expect(RetryAfter.parse("120", now: t0) == t0.addingTimeInterval(120))
        #expect(RetryAfter.parse("Fri, 15 Jan 2027 09:00:00 GMT", now: t0) == t0.addingTimeInterval(3_600))
        #expect(RetryAfter.parse("-5", now: t0) == nil)
        #expect(RetryAfter.parse("amanhã", now: t0) == nil)
        #expect(RetryAfter.parse(nil, now: t0) == nil)
    }

    @Test func onlyRateLimitAndUnavailableCarryRetryAfter() {
        #expect(RetryAfter.applies(toStatus: 429))
        #expect(RetryAfter.applies(toStatus: 503))
        #expect(!RetryAfter.applies(toStatus: 500))
    }
}
