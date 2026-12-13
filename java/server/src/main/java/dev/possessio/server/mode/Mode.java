// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.mode;

import java.util.Locale;

/** Modo de uma rota (BK-X1). Sem configuração, {@link #ENFORCE}. */
public enum Mode {
  OFF, MONITOR, ENFORCE;

  /** Nome na configuração e na asserção: {@code off}, {@code monitor}, {@code enforce}. */
  public String wire() { return name().toLowerCase(Locale.ROOT); }

  /** Lê o nome da configuração; qualquer outro valor é erro (nunca vira modo mais fraco). */
  public static Mode fromWire(String s) {
    return switch (s) {
      case "off" -> OFF;
      case "monitor" -> MONITOR;
      case "enforce" -> ENFORCE;
      default -> throw new IllegalArgumentException("modo desconhecido: " + s);
    };
  }
}
