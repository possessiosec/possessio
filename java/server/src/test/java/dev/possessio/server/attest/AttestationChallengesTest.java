// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.attest;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/** BK-B14 (desafio de uso único, curto, por sessão) e a fachada que o consome antes de ler a evidência. */
class AttestationChallengesTest {
  static final String JKT = "G9ol8e9mtK3hkxTRXx85tzx5jag3GduPbyBk7I8g62c";

  static final class MutableClock extends Clock {
    final AtomicReference<Instant> now;
    MutableClock(Instant start) { now = new AtomicReference<>(start); }
    @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
    @Override public Clock withZone(java.time.ZoneId z) { return this; }
    @Override public Instant instant() { return now.get(); }
    void advance(Duration d) { now.updateAndGet(i -> i.plus(d)); }
  }

  @Test
  void challengeIs32RandomBytesInBase64url() {
    AttestationChallenges c = new AttestationChallenges(Clock.systemUTC(), Duration.ofMinutes(2));
    String a = c.issue(JKT), b = c.issue(JKT);
    assertEquals(32, Base64.getUrlDecoder().decode(a).length);
    assertTrue(a.matches("[A-Za-z0-9_-]{43}"));
    assertNotEquals(a, b);
  }

  @Test
  void challengeIsSingleUseEvenWhenTheFirstUseFails() {
    AttestationChallenges c = new AttestationChallenges(Clock.systemUTC(), Duration.ofMinutes(2));
    String ch = c.issue(JKT);
    assertDoesNotThrow(() -> c.consume(ch, JKT));
    assertEquals("challenge", assertThrows(AttestationException.class, () -> c.consume(ch, JKT)).reason().code());
    String other = c.issue(JKT);
    assertThrows(AttestationException.class, () -> c.consume(other, "b3RoZXItamt0"));
    assertThrows(AttestationException.class, () -> c.consume(other, JKT), "a tentativa com a sessão errada já consumiu");
  }

  @Test
  void challengeExpiresAndUnknownIsRefused() {
    MutableClock clock = new MutableClock(Instant.parse("2030-01-01T00:00:00Z"));
    AttestationChallenges c = new AttestationChallenges(clock, Duration.ofMinutes(2));
    String ch = c.issue(JKT);
    clock.advance(Duration.ofMinutes(2).plusSeconds(1));
    assertThrows(AttestationException.class, () -> c.consume(ch, JKT));
    assertThrows(AttestationException.class, () -> c.consume("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", JKT));
    assertThrows(AttestationException.class, () -> c.consume(null, JKT));
  }

  @Test
  void ttlAboveFiveMinutesOrZeroIsRefused() {
    assertThrows(IllegalArgumentException.class, () -> new AttestationChallenges(Clock.systemUTC(), Duration.ofMinutes(5).plusSeconds(1)));
    assertThrows(IllegalArgumentException.class, () -> new AttestationChallenges(Clock.systemUTC(), Duration.ZERO));
    assertDoesNotThrow(() -> new AttestationChallenges(Clock.systemUTC(), Duration.ofMinutes(5)));
  }

  @Test
  void outstandingChallengesAreBounded() {
    MutableClock clock = new MutableClock(Instant.parse("2030-01-01T00:00:00Z"));
    AttestationChallenges c = new AttestationChallenges(clock, Duration.ofMinutes(2), 3);
    List<String> issued = new ArrayList<>();
    for (int i = 0; i < 3; i++) issued.add(c.issue(JKT));
    assertThrows(IllegalStateException.class, () -> c.issue(JKT));
    clock.advance(Duration.ofMinutes(3));
    assertDoesNotThrow(() -> c.issue(JKT), "vencidos saem da conta");
  }

  /** A fachada consome o desafio antes de ler a evidência (BK-B14) e calcula o hash ela mesma (BK-B15). */
  @Test
  void facadeConsumesChallengeBeforeParsingAndRecomputesHash() throws Exception {
    Map<String, Object> v = AttestationVectorsTest.V;
    Map<String, Object> k = AttestationVectorsTest.obj(v, "keyAttestation");
    Map<String, Object> binding = AttestationVectorsTest.obj(v, "binding");
    X509Certificate root = AttestationVectorsTest.cert(k.get("root"));
    Instant at = AttestationVectorsTest.at();
    MutableClock clock = new MutableClock(at);
    // Desafio fixo do vetor: emitido por um gerador determinístico só para este teste.
    String fixed = (String) binding.get("challenge");
    AttestationChallenges challenges = new AttestationChallenges(clock, Duration.ofMinutes(2), 16, () -> fixed);
    AttestationVerifier verifier = new AttestationVerifier(challenges, null,
        new AndroidKeyAttestationVerifier(new AndroidKeyAttestationVerifier.Config(List.of(root), false)));
    List<byte[]> chain = new ArrayList<>();
    for (Object e : AttestationVectorsTest.arr(AttestationVectorsTest.asObj(AttestationVectorsTest.arr(k, "cases").get(0)), "chain")) chain.add(AttestationVectorsTest.b64u(e));
    String jkt = (String) binding.get("jkt"), spki = (String) binding.get("spki");

    // Sem emitir: desafio desconhecido, recusado antes de olhar a evidência (lixo aqui).
    assertEquals("challenge", assertThrows(AttestationException.class,
        () -> verifier.verify(new AttestationVerifier.Evidence("android-key", List.of(new byte[] {0}), null), fixed, jkt, spki, at)).reason().code());

    assertEquals(fixed, challenges.issue(jkt));
    AttestationVerifier.Verified ok = verifier.verify(new AttestationVerifier.Evidence("android-key", chain, null), fixed, jkt, spki, at);
    assertEquals("android-key", ok.format());
    assertEquals(AndroidKeyAttestationResult.SecurityLevel.TRUSTED_ENVIRONMENT, ok.androidKey().securityLevel());
    // Reapresentar a mesma evidência: desafio já usado.
    assertEquals("challenge", assertThrows(AttestationException.class,
        () -> verifier.verify(new AttestationVerifier.Evidence("android-key", chain, null), fixed, jkt, spki, at)).reason().code());
    // Mesmo desafio, SPKI diferente: o hash recalculado não bate.
    challenges.issue(jkt);
    assertEquals("nonce", assertThrows(AttestationException.class,
        () -> verifier.verify(new AttestationVerifier.Evidence("android-key", chain, null), fixed, jkt, null, at)).reason().code());
    // Formato sem verificador configurado.
    challenges.issue(jkt);
    assertEquals("format", assertThrows(AttestationException.class,
        () -> verifier.verify(new AttestationVerifier.Evidence("apple-appattest", chain, "x"), fixed, jkt, spki, at)).reason().code());
    challenges.issue(jkt);
    assertEquals("format", assertThrows(AttestationException.class,
        () -> verifier.verify(new AttestationVerifier.Evidence("lab-none", List.of(), null), fixed, jkt, spki, at)).reason().code());
  }
}
