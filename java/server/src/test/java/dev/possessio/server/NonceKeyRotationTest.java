// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

class NonceKeyRotationTest {
  static final NonceKey K1 = new NonceKey("k1", "segredo-1-com-pelo-menos-32-bytes!".getBytes(StandardCharsets.UTF_8));
  static final NonceKey K2 = new NonceKey("k2", "segredo-2-com-pelo-menos-32-bytes!".getBytes(StandardCharsets.UTF_8));
  final AtomicLong now = new AtomicLong(1_000_000);
  final Clock clock = new Clock() {
    public ZoneOffset getZone() { return ZoneOffset.UTC; }
    public Clock withZone(ZoneId z) { return this; }
    public Instant instant() { return Instant.ofEpochSecond(now.get()); }
  };
  final Duration w = Duration.ofMinutes(5);

  @Test
  void nonceCarriesTheKid() {
    String n = new StatelessNonceService(List.of(K1), w, clock).current();
    assertTrue(n.startsWith("k1."), n);
  }

  @Test
  void rotationKeepsNoncesFromThePreviousKeyValid() {
    String old = new StatelessNonceService(List.of(K1), w, clock).current();
    StatelessNonceService rotated = new StatelessNonceService(List.of(K2, K1), w, clock);
    assertTrue(rotated.isValid(old), "nonce em mãos continua válido depois da rotação");
    assertTrue(rotated.current().startsWith("k2."), "nonces novos saem com a chave nova");
    assertTrue(rotated.isValid(rotated.current()));
  }

  @Test
  void retiredKeyStopsValidating() {
    String old = new StatelessNonceService(List.of(K1), w, clock).current();
    assertFalse(new StatelessNonceService(List.of(K2), w, clock).isValid(old));
  }

  @Test
  void previousKeyStillHonoursTheWindow() {
    String old = new StatelessNonceService(List.of(K1), w, clock).current();
    now.addAndGet(600);
    assertFalse(new StatelessNonceService(List.of(K2, K1), w, clock).isValid(old));
  }

  @Test
  void swappingTheKidInvalidatesTheNonce() {
    String n = new StatelessNonceService(List.of(K1), w, clock).current();
    String forged = "k2" + n.substring(2);
    assertFalse(new StatelessNonceService(List.of(K2, K1), w, clock).isValid(forged));
  }

  @Test
  void garbageIsRejected() {
    StatelessNonceService s = new StatelessNonceService(List.of(K2, K1), w, clock);
    for (String g : new String[] {"", "k1", "k1.", "k1..", "x.y.z", "k1.zzzz.abc", "k9.1.aaaaaaaaaaaaaaaaaaaaaa"}) {
      assertFalse(s.isValid(g), g);
    }
  }

  @Test
  void keyRulesAreEnforced() {
    assertThrows(IllegalArgumentException.class, () -> new NonceKey("k1", new byte[8]));
    assertThrows(IllegalArgumentException.class, () -> new NonceKey("k.1", new byte[32]));
    assertThrows(IllegalArgumentException.class, () -> new StatelessNonceService(List.of(), w, clock));
    assertThrows(IllegalArgumentException.class, () -> new StatelessNonceService(List.of(K1, K1), w, clock));
  }
}
