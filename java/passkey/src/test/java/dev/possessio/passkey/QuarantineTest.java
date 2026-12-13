// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.passkey;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Duration;
import org.junit.jupiter.api.Test;

/** BK-W14 e {@code deviceLevel} de formal/PossessioFormal/Suite/Passkey.lean. */
class QuarantineTest {
  static final Duration Q = Duration.ofDays(7);

  @Test
  void passkeyNovaEmAparelhoDesconhecidoFicaReduzida() {
    assertEquals(Quarantine.Level.REDUCED, Quarantine.level(Duration.ofDays(1), Q, false, false));
    assertEquals(Quarantine.Level.REDUCED, Quarantine.level(Duration.ZERO, Q, false, false));
  }

  @Test
  void aparelhoCadastradoPrazoVencidoOuConfirmacaoDaoNivelPleno() {
    assertEquals(Quarantine.Level.FULL, Quarantine.level(Duration.ofDays(1), Q, true, false));
    assertEquals(Quarantine.Level.FULL, Quarantine.level(Q, Q, false, false));
    assertEquals(Quarantine.Level.FULL, Quarantine.level(Duration.ofDays(1), Q, false, true));
  }

  @Test
  void idadeOuPrazoNegativoRecusado() {
    assertThrows(IllegalArgumentException.class, () -> Quarantine.level(Duration.ofDays(-1), Q, false, false));
    assertThrows(IllegalArgumentException.class, () -> Quarantine.level(Duration.ZERO, Duration.ofDays(-1), false, false));
  }
}
