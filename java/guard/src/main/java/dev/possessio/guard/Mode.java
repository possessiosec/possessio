// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.util.Locale;

/**
 * Modo do guard por rota (BK-G12 reusa BK-X1..X6). Espelha {@code dev.possessio.server.mode.Mode} do gate; a
 * ponte com o gate converte pelo nome.
 */
public enum Mode {
  OFF, MONITOR, ENFORCE;

  static Mode parse(Object v) {
    if ("off".equals(v)) return OFF;
    if ("monitor".equals(v)) return MONITOR;
    if ("enforce".equals(v)) return ENFORCE;
    throw new IllegalArgumentException("modo inválido");
  }

  /** Nome na forma intermediária. */
  public String wire() { return name().toLowerCase(Locale.ROOT); }
}
