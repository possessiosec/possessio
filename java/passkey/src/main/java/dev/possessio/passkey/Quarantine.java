// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.passkey;

import java.time.Duration;

/**
 * BK-W14: passkey cadastrada há menos que o prazo de quarentena, usada em aparelho não cadastrado
 * para o usuário, dá nível reduzido até o prazo vencer ou o usuário confirmar em outro aparelho
 * ou canal. Igual a {@code deviceLevel} de formal/PossessioFormal/Suite/Passkey.lean.
 */
public final class Quarantine {
  private Quarantine() {}

  public enum Level { FULL, REDUCED }

  public static Level level(Duration passkeyAge, Duration quarantine, boolean deviceRegistered, boolean confirmedElsewhere) {
    if (passkeyAge.isNegative() || quarantine.isNegative()) throw new IllegalArgumentException("duração negativa");
    return !deviceRegistered && passkeyAge.compareTo(quarantine) < 0 && !confirmedElsewhere ? Level.REDUCED : Level.FULL;
  }
}
