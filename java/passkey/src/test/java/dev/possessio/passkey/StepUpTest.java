// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.passkey;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.possessio.passkey.StepUpChallenges.Outcome;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/** BK-W4, BK-W9 e o modelo formal (formal/PossessioFormal/Suite/Passkey.lean, {@code deliver}). */
class StepUpTest {
  static final String A = BindingTest.A;
  static final String B = BindingTest.B;
  final MutableClock clock = new MutableClock(Instant.parse("2026-11-28T12:00:00Z"));
  final InMemoryChallengeStore store = new InMemoryChallengeStore();
  final StepUpChallenges challenges = new StepUpChallenges(store, clock);
  final String op = OperationHash.of("POST", "/v1/transfers", List.of(Map.entry("amount", "100.00"), Map.entry("to", "BR1234")));
  final String otherOp = OperationHash.of("POST", "/v1/transfers", List.of(Map.entry("amount", "9999.00"), Map.entry("to", "BR1234")));

  /** Verificador WebAuthn falso que só aceita o desafio que o serviço emitiu. */
  static StepUpChallenges.WebAuthnVerifier accepting(StepUpChallenges.Issued issued, boolean uv) {
    return challenge -> new StepUpChallenges.WebAuthnResult(
        Base64.getUrlEncoder().withoutPadding().encodeToString(challenge).equals(issued.challenge()), uv);
  }

  @Test
  void desafioTem32BytesAleatoriosEValidadePadraoDe2Minutos() {
    var a = challenges.issue(Purpose.STEP_UP, A, op);
    var b = challenges.issue(Purpose.STEP_UP, A, op);
    assertEquals(32, Base64.getUrlDecoder().decode(a.challenge()).length);
    assertNotEquals(a.challenge(), b.challenge());
    assertEquals(clock.instant().plus(Duration.ofMinutes(2)), a.expiresAt());
  }

  @Test
  void validadeAcimaDe5MinutosERecusada() {
    assertThrows(IllegalArgumentException.class, () -> new StepUpChallenges(store, clock, Duration.ofMinutes(6)));
    assertThrows(IllegalArgumentException.class, () -> new StepUpChallenges(store, clock, Duration.ZERO));
  }

  @Test
  void stepUpExigeHashDaOperacaoEOutrosPropositosNao() {
    assertThrows(IllegalArgumentException.class, () -> challenges.issue(Purpose.STEP_UP, A, null));
    assertThrows(IllegalArgumentException.class, () -> challenges.issue(Purpose.LOGIN, A, op));
    assertThrows(IllegalArgumentException.class, () -> challenges.issue(Purpose.STEP_UP, null, op));
  }

  @Test
  void asseracaoComMesmaChaveMesmaOperacaoEUvPassaUmaVez() { // critério de aceite 3
    var c = challenges.issue(Purpose.STEP_UP, A, op);
    assertEquals(Outcome.OK, challenges.deliver(c.challenge(), A, op, accepting(c, true)));
    assertEquals(Outcome.REPLAYED, challenges.deliver(c.challenge(), A, op, accepting(c, true)));
  }

  @Test
  void outraChaveRecusadaEConsomeODesafio() {
    var c = challenges.issue(Purpose.STEP_UP, A, op);
    assertEquals(Outcome.JKT_MISMATCH, challenges.deliver(c.challenge(), B, op, accepting(c, true)));
    assertEquals(Outcome.REPLAYED, challenges.deliver(c.challenge(), A, op, accepting(c, true)));
  }

  @Test
  void semProofRecusado() {
    var c = challenges.issue(Purpose.STEP_UP, A, op);
    assertEquals(Outcome.JKT_MISMATCH, challenges.deliver(c.challenge(), null, op, accepting(c, true)));
  }

  @Test
  void outraOperacaoRecusadaEConsomeODesafio() {
    var c = challenges.issue(Purpose.STEP_UP, A, op);
    assertEquals(Outcome.OPERATION_MISMATCH, challenges.deliver(c.challenge(), A, otherOp, accepting(c, true)));
    assertEquals(Outcome.REPLAYED, challenges.deliver(c.challenge(), A, op, accepting(c, true)));
  }

  @Test
  void stepUpSemVerificacaoDoUsuarioRecusado() {
    var c = challenges.issue(Purpose.STEP_UP, A, op);
    assertEquals(Outcome.NO_USER_VERIFICATION, challenges.deliver(c.challenge(), A, op, accepting(c, false)));
  }

  @Test
  void loginNaoExigeUvComoNoModelo() {
    var c = challenges.issue(Purpose.LOGIN, A, null);
    assertEquals(Outcome.OK, challenges.deliver(c.challenge(), A, null, accepting(c, false)));
  }

  @Test
  void assercaoInvalidaNaoQueimaODesafio() { // bad_assertion_does_not_consume
    var c = challenges.issue(Purpose.STEP_UP, A, op);
    assertEquals(Outcome.BAD_ASSERTION, challenges.deliver(c.challenge(), A, op, ch -> new StepUpChallenges.WebAuthnResult(false, true)));
    assertEquals(Outcome.BAD_ASSERTION, challenges.deliver(c.challenge(), A, op, ch -> { throw new IllegalStateException("x"); }));
    assertEquals(Outcome.OK, challenges.deliver(c.challenge(), A, op, accepting(c, true)));
  }

  @Test
  void verificadorRecebeODesafioGuardadoNaoUmDoCliente() {
    var c = challenges.issue(Purpose.STEP_UP, A, op);
    AtomicReference<byte[]> seen = new AtomicReference<>();
    challenges.deliver(c.challenge(), A, op, ch -> { seen.set(ch); return new StepUpChallenges.WebAuthnResult(true, true); });
    assertArrayEquals(Base64.getUrlDecoder().decode(c.challenge()), seen.get());
  }

  @Test
  void desafioDesconhecidoOuVencidoRecusado() {
    var c = challenges.issue(Purpose.STEP_UP, A, op);
    assertEquals(Outcome.UNKNOWN, challenges.deliver("AAAA", A, op, accepting(c, true)));
    assertEquals(Outcome.UNKNOWN, challenges.deliver(null, A, op, accepting(c, true)));
    clock.advance(Duration.ofMinutes(2).plusSeconds(1));
    assertEquals(Outcome.EXPIRED, challenges.deliver(c.challenge(), A, op, accepting(c, true)));
    assertEquals(Outcome.UNKNOWN, challenges.deliver(c.challenge(), A, op, accepting(c, true)));
  }

  @Test
  void consumoEAtomicoComEntregasConcorrentes() throws Exception {
    var c = challenges.issue(Purpose.STEP_UP, A, op);
    int n = 16;
    Outcome[] results = new Outcome[n];
    Thread[] ts = new Thread[n];
    var start = new java.util.concurrent.CountDownLatch(1);
    for (int i = 0; i < n; i++) {
      int k = i;
      ts[i] = new Thread(() -> {
        try { start.await(); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        results[k] = challenges.deliver(c.challenge(), A, op, accepting(c, true));
      });
      ts[i].start();
    }
    start.countDown();
    for (Thread t : ts) t.join();
    assertEquals(1, java.util.Arrays.stream(results).filter(r -> r == Outcome.OK).count());
    assertTrue(java.util.Arrays.stream(results).allMatch(r -> r == Outcome.OK || r == Outcome.REPLAYED));
  }

  @Test
  void errosNaoLevamDesafioCodigoNemAssercao() { // BK-W8
    // canário: o código de autorização de exemplo da RFC 6749 §4.1.2, montado em tempo de execução (não é credencial)
    String secret = String.join("", "Splxl", "OBeZQQ", "YbYS6", "WxSbIA");
    var e = assertThrows(PasskeyException.class, () -> CodeRedemption.check(A, B));
    assertFalse(e.getMessage().contains(A) || e.getMessage().contains(B) || e.toString().contains(secret));
    var c = challenges.issue(Purpose.STEP_UP, A, op);
    assertFalse(c.toString().contains(c.challenge()));
    assertFalse(store.toString().contains(c.challenge()));
  }

  static final class MutableClock extends Clock {
    private Instant now;
    MutableClock(Instant now) { this.now = now; }
    void advance(Duration d) { now = now.plus(d); }
    @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
    @Override public Clock withZone(java.time.ZoneId zone) { return this; }
    @Override public Instant instant() { return now; }
  }
}
